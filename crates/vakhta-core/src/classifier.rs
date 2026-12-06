use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::session::{HostId, SessionId};

/// Classification tags attached to a session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionClassification {
    pub group: String,
    pub facet: String,
    pub description: String,
    pub progress: f32,
    #[serde(default)]
    pub related_sessions: Vec<SessionId>,
    pub updated_at_ms: u64,
}

impl Default for SessionClassification {
    fn default() -> Self {
        Self {
            group: "ungrouped".to_string(),
            facet: "general".to_string(),
            description: String::new(),
            progress: 0.0,
            related_sessions: Vec::new(),
            updated_at_ms: 0,
        }
    }
}

/// Sticky human overrides that automated reclassification must not overwrite.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HumanOverrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub related_sessions: Option<Vec<SessionId>>,
    pub overridden_by: String,
    pub updated_at_ms: u64,
}

impl HumanOverrides {
    /// Merge newer non-empty override fields onto existing sticky overrides.
    pub fn merge_from(&mut self, incoming: Self) {
        if let Some(group) = incoming.group {
            self.group = Some(group);
        }
        if let Some(facet) = incoming.facet {
            self.facet = Some(facet);
        }
        if let Some(description) = incoming.description {
            self.description = Some(description);
        }
        if let Some(progress) = incoming.progress {
            self.progress = Some(progress.clamp(0.0, 1.0));
        }
        if let Some(related) = incoming.related_sessions {
            self.related_sessions = Some(related);
        }
        self.overridden_by = incoming.overridden_by;
        self.updated_at_ms = incoming.updated_at_ms;
    }
}

/// Training record captured whenever a human corrects an automated classification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorrectionExample {
    pub session_id: SessionId,
    pub automated_before: SessionClassification,
    pub human_after: SessionClassification,
    pub context_snippet: String,
    pub timestamp_ms: u64,
}

/// Session signals consumed by the event-driven classifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassificationSignals {
    pub session_id: SessionId,
    pub host_id: HostId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_locator: Option<String>,
    #[serde(default)]
    pub touched_paths: Vec<String>,
    #[serde(default)]
    pub recent_summaries: Vec<String>,
    #[serde(default)]
    pub turn_count: u64,
    #[serde(default)]
    pub timestamp_ms: u64,
}

/// Deterministic rule extracted from a human classification override.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LearnedRule {
    pub signal_key: String,
    pub group: String,
    pub facet: String,
    pub source_session: SessionId,
    pub created_at_ms: u64,
}

/// Incremental signal update merged into a session's stored `ClassificationSignals`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalUpdate {
    pub session_id: SessionId,
    pub host_id: HostId,
    pub repo_locator: Option<String>,
    pub new_paths: Vec<String>,
    pub summary: Option<String>,
    pub increment_turn: bool,
    pub timestamp_ms: u64,
}

/// Registry holding automated classifications, sticky human overrides, corrections, and learned rules.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ClassifierRegistry {
    #[serde(default)]
    pub classifications: BTreeMap<SessionId, SessionClassification>,
    #[serde(default)]
    pub human_overrides: BTreeMap<SessionId, HumanOverrides>,
    #[serde(default)]
    pub corrections: Vec<CorrectionExample>,
    #[serde(default)]
    pub learned_rules: Vec<LearnedRule>,
    #[serde(default)]
    pub session_signals: BTreeMap<SessionId, ClassificationSignals>,
}

/// Normalize a repository URL or locator to a canonical lowercase `host/owner/repo` key.
#[must_use]
pub fn normalize_repo_locator(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("ssh://"))
        .unwrap_or(trimmed);
    let normalized_ssh = if let Some(rest) = without_scheme.strip_prefix("git@") {
        rest.replacen(':', "/", 1)
    } else {
        without_scheme.to_string()
    };
    normalized_ssh
        .strip_suffix(".git")
        .unwrap_or(&normalized_ssh)
        .trim_matches('/')
        .to_ascii_lowercase()
}

/// Normalize a relative repository path for deterministic prefix matching.
#[must_use]
pub fn normalize_signal_path(raw: &str) -> String {
    let cleaned = raw.trim().replace('\\', "/");
    let mut parts = Vec::new();
    for segment in cleaned.split('/') {
        let seg = segment.trim();
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    parts.join("/")
}

/// Derive a reusable directory prefix from a touched file path.
#[must_use]
pub fn path_prefix_for_rule(path: &str) -> Option<String> {
    let normalized = normalize_signal_path(path);
    if normalized.is_empty() {
        return None;
    }
    let parts: Vec<&str> = normalized.split('/').collect();
    match parts.len() {
        0 => None,
        1 => Some(parts[0].to_string()),
        2 => {
            if parts[1].contains('.') {
                Some(parts[0].to_string())
            } else {
                Some(format!("{}/{}", parts[0], parts[1]))
            }
        }
        _ => Some(format!("{}/{}", parts[0], parts[1])),
    }
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let norm_path = normalize_signal_path(path);
    let norm_prefix = normalize_signal_path(prefix);
    if norm_prefix.is_empty() {
        return false;
    }
    norm_path == norm_prefix
        || norm_path
            .strip_prefix(&norm_prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn extract_signal_keys_from_snippet(snippet: &str) -> Vec<String> {
    let mut keys = Vec::new();
    for raw_token in snippet.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        let token = raw_token.trim_matches(|c: char| matches!(c, '(' | ')' | '"' | '\'' | '`'));
        if token.is_empty() {
            continue;
        }
        if let Some(repo) = token.strip_prefix("repo:") {
            let norm = normalize_repo_locator(repo);
            if !norm.is_empty() {
                keys.push(format!("repo:{norm}"));
            }
            continue;
        }
        if let Some(prefix) = token
            .strip_prefix("path_prefix:")
            .or_else(|| token.strip_prefix("path:"))
        {
            let norm = normalize_signal_path(prefix);
            if !norm.is_empty() {
                keys.push(format!("path_prefix:{norm}"));
            }
            continue;
        }
        let lower = token.to_ascii_lowercase();
        if lower.starts_with("github.com/")
            || lower.starts_with("gitlab.com/")
            || lower.starts_with("git.sr.ht/")
            || lower.starts_with("https://github.com/")
            || lower.starts_with("https://gitlab.com/")
            || lower.starts_with("https://git.sr.ht/")
        {
            let norm = normalize_repo_locator(token);
            if !norm.is_empty() {
                keys.push(format!("repo:{norm}"));
            }
        }
    }
    keys
}

fn derive_group_from_signals(signals: &ClassificationSignals) -> String {
    if let Some(ref repo) = signals.repo_locator {
        let norm = normalize_repo_locator(repo);
        if let Some(name) = norm.rsplit('/').next() {
            if !name.is_empty() {
                return name.to_string();
            }
        }
    }
    for path in &signals.touched_paths {
        let norm = normalize_signal_path(path);
        let parts: Vec<&str> = norm.split('/').collect();
        if parts.len() >= 2 && matches!(parts[0], "crates" | "packages" | "services" | "apps") {
            return parts[1].to_ascii_lowercase();
        }
        if let Some(first) = parts.first() {
            if !first.is_empty() {
                return (*first).to_ascii_lowercase();
            }
        }
    }
    "ungrouped".to_string()
}

fn derive_facet_from_signals(signals: &ClassificationSignals) -> String {
    let buckets: [(&str, &[&str]); 7] = [
        (
            "storage",
            &[
                "storage",
                "postgres",
                "pgvector",
                "database",
                "db",
                "cas",
                "s3",
                "snapshot",
                "migration",
            ],
        ),
        (
            "security",
            &[
                "security",
                "auth",
                "openbao",
                "spiffe",
                "cert",
                "broker",
                "trust",
                "landlock",
                "attestation",
            ],
        ),
        (
            "perf",
            &["bench", "perf", "latency", "hillclimb", "profile"],
        ),
        (
            "driver",
            &["driver", "edge", "uz801", "zig", "embedded", "tmpfs"],
        ),
        (
            "nix",
            &["nix", "deploy", "flake", "nixbuild", "infra", "helm"],
        ),
        (
            "compute",
            &["compute", "scheduler", "incus", "cvm", "microvm"],
        ),
        ("ui", &["ui", "cli", "tui", "web", "frontend", "clap"]),
    ];

    let mut scores = [0usize; 7];
    let path_count = signals.touched_paths.len();
    for (idx, path) in signals.touched_paths.iter().enumerate() {
        let lower = path.to_ascii_lowercase();
        let weight = if idx + 1 == path_count { 2 } else { 1 };
        for (bucket_idx, (_, keywords)) in buckets.iter().enumerate() {
            let hits = keywords
                .iter()
                .filter(|kw| contains_keyword(&lower, kw))
                .count();
            scores[bucket_idx] = scores[bucket_idx].saturating_add(hits.saturating_mul(weight));
        }
    }

    let summary_count = signals.recent_summaries.len();
    for (idx, summary) in signals.recent_summaries.iter().enumerate() {
        let lower = summary.to_ascii_lowercase();
        let weight = if idx + 1 == summary_count { 2 } else { 1 };
        for (bucket_idx, (_, keywords)) in buckets.iter().enumerate() {
            let hits = keywords
                .iter()
                .filter(|kw| contains_keyword(&lower, kw))
                .count();
            scores[bucket_idx] = scores[bucket_idx].saturating_add(hits.saturating_mul(weight));
        }
    }

    let mut best_idx = None;
    let mut best_score = 0usize;
    for (idx, &score) in scores.iter().enumerate() {
        if score > best_score {
            best_score = score;
            best_idx = Some(idx);
        }
    }

    best_idx.map_or_else(|| "general".to_string(), |idx| buckets[idx].0.to_string())
}

fn contains_keyword(haystack: &str, keyword: &str) -> bool {
    haystack
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| tok == keyword || (keyword.len() >= 4 && tok.contains(keyword)))
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let cleaned = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = cleaned.chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{prefix}...")
    } else {
        prefix
    }
}

impl ClassifierRegistry {
    /// Apply an automated classification while preserving all sticky human overrides.
    pub fn apply_automated(
        &mut self,
        session_id: SessionId,
        mut auto: SessionClassification,
    ) -> SessionClassification {
        auto.progress = auto.progress.clamp(0.0, 1.0);
        if let Some(overrides) = self.human_overrides.get(&session_id) {
            if let Some(group) = &overrides.group {
                auto.group = group.clone();
            }
            if let Some(facet) = &overrides.facet {
                auto.facet = facet.clone();
            }
            if let Some(description) = &overrides.description {
                auto.description = description.clone();
            }
            if let Some(progress) = overrides.progress {
                auto.progress = progress.clamp(0.0, 1.0);
            }
            if let Some(related) = &overrides.related_sessions {
                auto.related_sessions = related.clone();
            }
        }
        self.classifications.insert(session_id, auto.clone());
        auto
    }

    /// Apply sticky human overrides, record a correction example, and extract deterministic rules.
    pub fn apply_human_override(
        &mut self,
        session_id: SessionId,
        incoming: HumanOverrides,
        context_snippet: impl Into<String>,
    ) -> SessionClassification {
        let before = self
            .classifications
            .get(&session_id)
            .cloned()
            .unwrap_or_default();
        let timestamp_ms = incoming.updated_at_ms;
        let sets_taxonomy = incoming.group.is_some() || incoming.facet.is_some();

        let sticky = self
            .human_overrides
            .entry(session_id.clone())
            .or_insert_with(|| HumanOverrides {
                overridden_by: incoming.overridden_by.clone(),
                updated_at_ms: timestamp_ms,
                ..HumanOverrides::default()
            });
        sticky.merge_from(incoming);

        let mut effective = before.clone();
        if let Some(group) = &sticky.group {
            effective.group = group.clone();
        }
        if let Some(facet) = &sticky.facet {
            effective.facet = facet.clone();
        }
        if let Some(description) = &sticky.description {
            effective.description = description.clone();
        }
        if let Some(progress) = sticky.progress {
            effective.progress = progress.clamp(0.0, 1.0);
        }
        if let Some(related) = &sticky.related_sessions {
            effective.related_sessions = related.clone();
        }
        effective.updated_at_ms = timestamp_ms;

        let snippet = context_snippet.into();
        self.classifications
            .insert(session_id.clone(), effective.clone());
        self.corrections.push(CorrectionExample {
            session_id: session_id.clone(),
            automated_before: before,
            human_after: effective.clone(),
            context_snippet: snippet.clone(),
            timestamp_ms,
        });

        if sets_taxonomy {
            let mut signal_keys = extract_signal_keys_from_snippet(&snippet);
            if let Some(signals) = self.session_signals.get(&session_id).cloned() {
                if let Some(ref repo) = signals.repo_locator {
                    let norm = normalize_repo_locator(repo);
                    if !norm.is_empty() {
                        signal_keys.push(format!("repo:{norm}"));
                    }
                }
                for path in &signals.touched_paths {
                    if let Some(prefix) = path_prefix_for_rule(path) {
                        signal_keys.push(format!("path_prefix:{prefix}"));
                    }
                }
            }
            for signal_key in signal_keys {
                self.record_learned_rule(LearnedRule {
                    signal_key,
                    group: effective.group.clone(),
                    facet: effective.facet.clone(),
                    source_session: session_id.clone(),
                    created_at_ms: timestamp_ms,
                });
            }
        }

        effective
    }

    /// Insert or update a deterministic learned rule keyed by `signal_key`.
    pub fn record_learned_rule(&mut self, rule: LearnedRule) {
        if rule.signal_key.trim().is_empty() {
            return;
        }
        if let Some(existing) = self
            .learned_rules
            .iter_mut()
            .find(|existing| existing.signal_key == rule.signal_key)
        {
            *existing = rule;
        } else {
            self.learned_rules.push(rule);
        }
    }

    /// Merge incoming session signals and report whether the active repository changed.
    pub fn merge_signals(&mut self, update: SignalUpdate) -> (ClassificationSignals, bool) {
        let entry = self
            .session_signals
            .entry(update.session_id.clone())
            .or_insert_with(|| ClassificationSignals {
                session_id: update.session_id.clone(),
                host_id: update.host_id.clone(),
                repo_locator: None,
                touched_paths: Vec::new(),
                recent_summaries: Vec::new(),
                turn_count: 0,
                timestamp_ms: update.timestamp_ms,
            });
        entry.host_id = update.host_id;
        entry.timestamp_ms = update.timestamp_ms;

        let mut repo_shifted = false;
        if let Some(repo) = update.repo_locator {
            let norm = normalize_repo_locator(&repo);
            if !norm.is_empty() {
                if let Some(ref previous) = entry.repo_locator {
                    if normalize_repo_locator(previous) != norm {
                        repo_shifted = true;
                    }
                }
                entry.repo_locator = Some(norm);
            }
        }

        if repo_shifted {
            entry.touched_paths.clear();
        }

        for path in &update.new_paths {
            let norm = normalize_signal_path(path);
            if !norm.is_empty() && !entry.touched_paths.contains(&norm) {
                entry.touched_paths.push(norm);
            }
        }

        if let Some(text) = update.summary {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                entry.recent_summaries.push(trimmed.to_string());
                if entry.recent_summaries.len() > 8 {
                    let drop_count = entry.recent_summaries.len() - 8;
                    entry.recent_summaries.drain(0..drop_count);
                }
            }
        }

        if update.increment_turn {
            entry.turn_count = entry.turn_count.saturating_add(1);
        }

        (entry.clone(), repo_shifted)
    }

    /// Find the highest-specificity learned rule matching `signals`, if any.
    #[must_use]
    pub fn match_learned_rule(&self, signals: &ClassificationSignals) -> Option<&LearnedRule> {
        let mut best_path_rule: Option<(usize, u64, &LearnedRule)> = None;
        for rule in &self.learned_rules {
            if let Some(prefix) = rule.signal_key.strip_prefix("path_prefix:") {
                if signals
                    .touched_paths
                    .iter()
                    .any(|path| path_matches_prefix(path, prefix))
                {
                    let key = (prefix.len(), rule.created_at_ms);
                    let replace = best_path_rule
                        .as_ref()
                        .is_none_or(|(best_len, best_ts, _)| key > (*best_len, *best_ts));
                    if replace {
                        best_path_rule = Some((prefix.len(), rule.created_at_ms, rule));
                    }
                }
            }
        }
        if let Some((_, _, rule)) = best_path_rule {
            return Some(rule);
        }

        let norm_repo = signals
            .repo_locator
            .as_deref()
            .map(normalize_repo_locator)
            .filter(|s| !s.is_empty())?;
        let repo_key = format!("repo:{norm_repo}");
        self.learned_rules
            .iter()
            .filter(|rule| rule.signal_key == repo_key)
            .max_by_key(|rule| rule.created_at_ms)
    }

    /// Classify a session from deterministic signals and learned rules while preserving sticky overrides.
    pub fn classify_from_signals(
        &mut self,
        signals: &ClassificationSignals,
    ) -> SessionClassification {
        self.session_signals
            .insert(signals.session_id.clone(), signals.clone());

        let (group, facet) = if let Some(rule) = self.match_learned_rule(signals) {
            (rule.group.clone(), rule.facet.clone())
        } else {
            (
                derive_group_from_signals(signals),
                derive_facet_from_signals(signals),
            )
        };

        let progress = if signals.turn_count == 0 {
            0.05
        } else {
            let turns = signals.turn_count as f32;
            (turns / (turns + 4.0)).clamp(0.05, 0.95)
        };

        let description = signals
            .recent_summaries
            .iter()
            .rev()
            .find(|s| !s.trim().is_empty())
            .map_or_else(
                || {
                    if signals.host_id.is_unassigned() {
                        "Queued in pool — waiting for runner".to_string()
                    } else {
                        format!("Ready on {} ({group}/{facet})", signals.host_id)
                    }
                },
                |latest| truncate_chars(latest, 120),
            );

        let related_sessions = self
            .classifications
            .get(&signals.session_id)
            .map(|existing| existing.related_sessions.clone())
            .unwrap_or_default();

        self.apply_automated(
            signals.session_id.clone(),
            SessionClassification {
                group,
                facet,
                description,
                progress,
                related_sessions,
                updated_at_ms: signals.timestamp_ms,
            },
        )
    }

    /// Refresh a session's host signal after runner claim or pool release while preserving overrides.
    pub fn update_host(
        &mut self,
        session_id: &SessionId,
        host_id: HostId,
        timestamp_ms: u64,
    ) -> SessionClassification {
        let mut signals = self
            .session_signals
            .get(session_id)
            .cloned()
            .unwrap_or_else(|| ClassificationSignals {
                session_id: session_id.clone(),
                host_id: host_id.clone(),
                repo_locator: None,
                touched_paths: Vec::new(),
                recent_summaries: Vec::new(),
                turn_count: 0,
                timestamp_ms,
            });
        signals.host_id = host_id;
        signals.timestamp_ms = timestamp_ms;
        self.classify_from_signals(&signals)
    }

    /// Remove all per-session classifier state when a session is deleted.
    pub fn remove_session(&mut self, session_id: &SessionId) {
        self.classifications.remove(session_id);
        self.human_overrides.remove(session_id);
        self.session_signals.remove(session_id);
    }

    /// Return the effective classification for `session_id`, or default tags.
    #[must_use]
    pub fn effective(&self, session_id: &SessionId) -> SessionClassification {
        self.classifications
            .get(session_id)
            .cloned()
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automated_reclassification_never_overwrites_sticky_human_overrides() {
        let mut reg = ClassifierRegistry::default();
        let sid = SessionId::new("sess-alpha");

        reg.apply_automated(
            sid.clone(),
            SessionClassification {
                group: "misc".to_string(),
                facet: "triage".to_string(),
                description: "initial guess".to_string(),
                progress: 0.2,
                related_sessions: vec![],
                updated_at_ms: 100,
            },
        );

        let after_human = reg.apply_human_override(
            sid.clone(),
            HumanOverrides {
                group: Some("control-plane".to_string()),
                facet: Some("security".to_string()),
                description: None,
                progress: None,
                related_sessions: None,
                overridden_by: "john".to_string(),
                updated_at_ms: 200,
            },
            "broker capability rules",
        );
        assert_eq!(after_human.group, "control-plane");
        assert_eq!(after_human.facet, "security");
        assert_eq!(reg.corrections.len(), 1);

        let after_reclassify = reg.apply_automated(
            sid.clone(),
            SessionClassification {
                group: "wrong-auto-group".to_string(),
                facet: "wrong-auto-facet".to_string(),
                description: "updated auto description".to_string(),
                progress: 0.75,
                related_sessions: vec![SessionId::new("sess-beta")],
                updated_at_ms: 300,
            },
        );
        assert_eq!(after_reclassify.group, "control-plane");
        assert_eq!(after_reclassify.facet, "security");
        assert_eq!(after_reclassify.description, "updated auto description");
        assert!((after_reclassify.progress - 0.75).abs() < f32::EPSILON);
        assert_eq!(
            after_reclassify.related_sessions,
            vec![SessionId::new("sess-beta")]
        );
    }

    #[test]
    fn classify_from_signals_learns_human_rules_and_preserves_sticky_overrides() {
        let mut reg = ClassifierRegistry::default();
        let s1 = SessionId::new("sess-1");
        let h1 = HostId::new("host-1");

        let signals1 = ClassificationSignals {
            session_id: s1.clone(),
            host_id: h1.clone(),
            repo_locator: Some("https://github.com/acme/neocache.git".to_string()),
            touched_paths: vec!["crates/vakhta-storage/src/pg.rs".to_string()],
            recent_summaries: vec!["Add pgvector index migration".to_string()],
            turn_count: 2,
            timestamp_ms: 100,
        };
        let initial = reg.classify_from_signals(&signals1);
        assert_eq!(initial.group, "neocache");
        assert_eq!(initial.facet, "storage");
        assert!(initial.progress > 0.0 && initial.progress < 1.0);

        // Human teaches a custom group/facet for this repo and path prefix.
        let overridden = reg.apply_human_override(
            s1.clone(),
            HumanOverrides {
                group: Some("data-platform".to_string()),
                facet: Some("indexing".to_string()),
                description: None,
                progress: None,
                related_sessions: None,
                overridden_by: "john".to_string(),
                updated_at_ms: 200,
            },
            "path_prefix:crates/vakhta-storage repo:github.com/acme/neocache",
        );
        assert_eq!(overridden.group, "data-platform");
        assert_eq!(overridden.facet, "indexing");
        assert!(
            reg.learned_rules
                .iter()
                .any(|r| r.signal_key == "repo:github.com/acme/neocache")
        );
        assert!(
            reg.learned_rules
                .iter()
                .any(|r| r.signal_key == "path_prefix:crates/vakhta-storage")
        );

        // Reclassifying s1 with a different repo signal still preserves sticky human overrides.
        let shifted = ClassificationSignals {
            session_id: s1.clone(),
            host_id: h1.clone(),
            repo_locator: Some("github.com/other/repo".to_string()),
            touched_paths: vec!["ui/app.tsx".to_string()],
            recent_summaries: vec!["Update frontend button".to_string()],
            turn_count: 5,
            timestamp_ms: 300,
        };
        let after_shift = reg.classify_from_signals(&shifted);
        assert_eq!(after_shift.group, "data-platform");
        assert_eq!(after_shift.facet, "indexing");
        assert_eq!(after_shift.description, "Update frontend button");

        // A brand-new session touching the same path inherits the human-taught rule automatically.
        let s2 = SessionId::new("sess-2");
        let signals2 = ClassificationSignals {
            session_id: s2,
            host_id: h1,
            repo_locator: Some("github.com/acme/neocache".to_string()),
            touched_paths: vec!["crates/vakhta-storage/src/cas.rs".to_string()],
            recent_summaries: vec!["Tune S3 retry logic".to_string()],
            turn_count: 1,
            timestamp_ms: 400,
        };
        let inherited = reg.classify_from_signals(&signals2);
        assert_eq!(inherited.group, "data-platform");
        assert_eq!(inherited.facet, "indexing");
    }
}
