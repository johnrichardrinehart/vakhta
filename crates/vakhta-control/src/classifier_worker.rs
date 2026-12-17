use std::time::Duration;

use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use vakhta_core::classifier::{
    ClassificationSignals, ClassifierRegistry, CorrectionExample, LearnedRule,
    SessionClassification,
};

/// Lifecycle event that triggers automatic session reclassification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassifierTrigger {
    SessionStart,
    TurnSealed,
    RepoShift,
}

/// Optional OpenAI-compatible HTTP endpoint configuration for LLM-assisted classification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmClassifierConfig {
    pub endpoint_url: String,
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

const fn default_timeout_ms() -> u64 {
    5_000
}

/// Inspectable view of learned deterministic rules and human correction history.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClassifierRulesView {
    pub learned_rules: Vec<LearnedRule>,
    pub corrections: Vec<CorrectionExample>,
}

/// Event-driven classifier combining deterministic signal rules with an optional LLM endpoint.
#[derive(Debug, Clone, Default)]
pub struct EventDrivenClassifier {
    llm: Option<LlmClassifierConfig>,
    http: Option<Client>,
}

#[derive(Debug, Deserialize)]
struct LlmClassificationJson {
    group: String,
    facet: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    progress: f32,
}

impl EventDrivenClassifier {
    /// Create a classifier that runs exclusively on the deterministic signal and learned-rule engine.
    #[must_use]
    pub fn new() -> Self {
        Self {
            llm: None,
            http: None,
        }
    }

    /// Create a classifier backed by an optional OpenAI-compatible HTTP endpoint with local fallback.
    pub fn with_llm(config: LlmClassifierConfig) -> Result<Self, String> {
        if config.endpoint_url.trim().is_empty() || config.model.trim().is_empty() {
            return Err("llm classifier endpoint_url and model must not be empty".to_string());
        }
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let total_timeout = Duration::from_millis(config.timeout_ms.max(250));
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(10).min(total_timeout))
            .read_timeout(total_timeout)
            .timeout(total_timeout)
            .build()
            .map_err(|err| format!("build llm classifier HTTP client: {err}"))?;
        Ok(Self {
            llm: Some(config),
            http: Some(client),
        })
    }

    /// Return true when an external OpenAI-compatible classifier endpoint is configured.
    #[must_use]
    pub fn has_llm_endpoint(&self) -> bool {
        self.llm.is_some()
    }

    /// Extract optional `repo_locator` and touched file paths from a delta JSON payload.
    #[must_use]
    pub fn extract_payload_signals(payload: &Value) -> (Option<String>, Vec<String>) {
        let Some(obj) = payload.as_object() else {
            return (None, Vec::new());
        };

        let repo_locator = obj
            .get("repo_locator")
            .or_else(|| obj.get("repo"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let mut paths = Vec::new();
        for key in ["touched_paths", "paths", "files"] {
            if let Some(arr) = obj.get(key).and_then(Value::as_array) {
                for item in arr {
                    if let Some(p) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        paths.push(p.to_string());
                    }
                }
            }
        }
        if let Some(single) = obj
            .get("path")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            paths.push(single.to_string());
        }

        (repo_locator, paths)
    }

    /// Run deterministic signal and learned-rule classification, preserving sticky overrides.
    pub fn classify_deterministic(
        &self,
        registry: &mut ClassifierRegistry,
        _trigger: ClassifierTrigger,
        signals: &ClassificationSignals,
    ) -> SessionClassification {
        registry.classify_from_signals(signals)
    }

    /// Attempt remote OpenAI-compatible classification when configured and no learned rule matched.
    ///
    /// Returns `None` if no LLM endpoint is configured or if the remote call fails so the caller
    /// can always fall back to the deterministic signal engine.
    pub async fn try_llm_classify(
        &self,
        trigger: ClassifierTrigger,
        signals: &ClassificationSignals,
        corrections: &[CorrectionExample],
    ) -> Option<SessionClassification> {
        let cfg = self.llm.as_ref()?;
        let client = self.http.as_ref()?;

        let few_shot: Vec<Value> = corrections
            .iter()
            .rev()
            .take(5)
            .map(|ex| {
                json!({
                    "context": ex.context_snippet,
                    "before": {
                        "group": ex.automated_before.group,
                        "facet": ex.automated_before.facet,
                    },
                    "after": {
                        "group": ex.human_after.group,
                        "facet": ex.human_after.facet,
                    },
                })
            })
            .collect();

        let body = json!({
            "model": cfg.model,
            "temperature": 0.0,
            "response_format": { "type": "json_object" },
            "messages": [
                {
                    "role": "system",
                    "content": "Classify the coding session into JSON with keys group, facet, description, and progress (0.0..1.0)."
                },
                {
                    "role": "user",
                    "content": serde_json::to_string(&json!({
                        "trigger": trigger,
                        "signals": signals,
                        "recent_corrections": few_shot,
                    })).ok()?
                }
            ]
        });

        let mut req = client.post(&cfg.endpoint_url).json(&body);
        if let Some(ref key) = cfg.api_key {
            if !key.trim().is_empty() {
                req = req.bearer_auth(key.trim());
            }
        }

        let resp = req.send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let raw: Value = resp.json().await.ok()?;
        let content = raw
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|choices| choices.first())
            .and_then(|choice| choice.get("message"))
            .and_then(|msg| msg.get("content"))
            .and_then(Value::as_str)?;

        let parsed: LlmClassificationJson = serde_json::from_str(content.trim()).ok()?;
        if parsed.group.trim().is_empty() || parsed.facet.trim().is_empty() {
            return None;
        }
        Some(SessionClassification {
            group: parsed.group.trim().to_string(),
            facet: parsed.facet.trim().to_string(),
            description: parsed.description.trim().to_string(),
            progress: parsed.progress.clamp(0.0, 1.0),
            related_sessions: Vec::new(),
            updated_at_ms: signals.timestamp_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_repo_and_paths_from_delta_payload() {
        let payload = json!({
            "repo_locator": "github.com/johnrichardrinehart/vakhta",
            "paths": ["crates/vakhta-storage/src/pg.rs", "crates/vakhta-control/src/api.rs"],
            "path": "Cargo.toml"
        });
        let (repo, paths) = EventDrivenClassifier::extract_payload_signals(&payload);
        assert_eq!(
            repo.as_deref(),
            Some("github.com/johnrichardrinehart/vakhta")
        );
        assert_eq!(
            paths,
            vec![
                "crates/vakhta-storage/src/pg.rs",
                "crates/vakhta-control/src/api.rs",
                "Cargo.toml"
            ]
        );
    }
}
