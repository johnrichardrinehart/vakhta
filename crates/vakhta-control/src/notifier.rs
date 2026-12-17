use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::Duration;

use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use vakhta_core::broker::{ApprovalRequest, Capability, TrustMode};
use vakhta_core::escalation::{EscalationTier, format_opaque_escalation_message};
use vakhta_core::stepup::StepUpChallenge;

use crate::openbao::OpenBaoClient;

/// Payload dispatched to operators when a capability request requires approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalNotification {
    pub approval_id: String,
    pub awakeable_id: String,
    pub session_id: String,
    pub host_id: String,
    pub capability: Capability,
    pub resource: String,
    pub justification: String,
    pub trust_mode: TrustMode,
}

impl From<&ApprovalRequest> for ApprovalNotification {
    fn from(req: &ApprovalRequest) -> Self {
        Self {
            approval_id: req.approval_id.clone(),
            awakeable_id: req.awakeable_id.clone(),
            session_id: req.request.session_id.to_string(),
            host_id: req.request.host_id.to_string(),
            capability: req.request.capability,
            resource: req.request.resource.clone(),
            justification: req.request.justification.clone(),
            trust_mode: req.effective_trust_mode,
        }
    }
}

impl ApprovalNotification {
    /// Build an operator alert for a pending guest step-up challenge.
    #[must_use]
    pub fn for_stepup(challenge: &StepUpChallenge, justification: Option<&str>) -> Self {
        let detail = justification
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(
                || {
                    format!(
                        "Guest {} requested step-up for {} on {} (nonce {})",
                        challenge.guest_spiffe_id.to_uri(),
                        challenge.action.as_str(),
                        challenge.resource,
                        challenge.nonce
                    )
                },
                |reason| {
                    format!(
                        "Guest {} requested step-up for {} on {} (nonce {}): {reason}",
                        challenge.guest_spiffe_id.to_uri(),
                        challenge.action.as_str(),
                        challenge.resource,
                        challenge.nonce
                    )
                },
            );
        Self {
            approval_id: challenge.challenge_id.clone(),
            awakeable_id: format!("stepup-nonce-{}", challenge.nonce),
            session_id: challenge.guest_spiffe_id.to_uri(),
            host_id: "guest-edge".to_string(),
            capability: Capability::EphemeralLeaseFallback,
            resource: format!("{}:{}", challenge.action.as_str(), challenge.resource),
            justification: detail,
            trust_mode: TrustMode::Untrusted,
        }
    }
}

/// Payload dispatched to operators when an agent needs human input or asks a question.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentQuestionNotification {
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    pub source: String,
    pub question: String,
    #[serde(default)]
    pub options: Vec<String>,
}

/// Async notification adapter for operator approval alerts and agent question notifications.
pub trait ApprovalNotifier: Send + Sync {
    fn notify<'a>(
        &'a self,
        notification: ApprovalNotification,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

    fn notify_question<'a>(
        &'a self,
        _notification: AgentQuestionNotification,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

/// Recording notifier for deterministic integration tests.
#[derive(Debug, Default)]
pub struct RecordingNotifier {
    sent: Mutex<Vec<ApprovalNotification>>,
    questions: Mutex<Vec<AgentQuestionNotification>>,
}

impl RecordingNotifier {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn notifications(&self) -> Vec<ApprovalNotification> {
        self.sent.lock().expect("lock poisoned").clone()
    }

    #[must_use]
    pub fn questions(&self) -> Vec<AgentQuestionNotification> {
        self.questions.lock().expect("lock poisoned").clone()
    }
}

impl ApprovalNotifier for RecordingNotifier {
    fn notify<'a>(
        &'a self,
        notification: ApprovalNotification,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.sent.lock().expect("lock poisoned").push(notification);
            Ok(())
        })
    }

    fn notify_question<'a>(
        &'a self,
        notification: AgentQuestionNotification,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.questions
                .lock()
                .expect("lock poisoned")
                .push(notification);
            Ok(())
        })
    }
}

/// Authentication method used by `vakhtad` when publishing to `ntfy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NtfyAuth {
    Basic { username: String, password: String },
    Bearer(String),
}

/// Dynamic OpenBao KV v2 source for `vakhtad`'s own `ntfy` publisher credentials.
#[derive(Debug, Clone)]
pub struct OpenBaoNtfySource {
    pub client: OpenBaoClient,
    pub token: String,
    pub mount: String,
    pub path: String,
}

#[derive(Debug, Clone)]
struct ResolvedNtfyTarget {
    url: String,
    auth: Option<NtfyAuth>,
}

async fn resolve_ntfy_target(
    fallback_url: &str,
    static_auth: Option<&NtfyAuth>,
    openbao_source: Option<&OpenBaoNtfySource>,
) -> ResolvedNtfyTarget {
    if let Some(src) = openbao_source {
        if let Ok(map) = src
            .client
            .read_kv_v2_data(&src.token, &src.mount, &src.path)
            .await
        {
            let url = map
                .get("url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| fallback_url.to_string());
            let token = map
                .get("token")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let username = map
                .get("username")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let password = map
                .get("password")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let auth = if let Some(tok) = token {
                Some(NtfyAuth::Bearer(tok))
            } else if let (Some(u), Some(p)) = (username, password) {
                Some(NtfyAuth::Basic {
                    username: u,
                    password: p,
                })
            } else {
                static_auth.cloned()
            };
            return ResolvedNtfyTarget { url, auth };
        }
    }
    ResolvedNtfyTarget {
        url: fallback_url.to_string(),
        auth: static_auth.cloned(),
    }
}

fn apply_ntfy_auth(
    req: reqwest::RequestBuilder,
    auth: Option<&NtfyAuth>,
) -> reqwest::RequestBuilder {
    match auth {
        Some(NtfyAuth::Basic { username, password }) => req.basic_auth(username, Some(password)),
        Some(NtfyAuth::Bearer(token)) => req.bearer_auth(token),
        None => req,
    }
}

fn format_question_body(notification: &AgentQuestionNotification) -> String {
    let mut lines = Vec::new();
    let host_part = notification
        .host_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|h| format!(" on {h}"))
        .unwrap_or_default();
    lines.push(format!(
        "Session {}{} ({})",
        notification.session_id, host_part, notification.source
    ));
    lines.push(String::new());
    lines.push(notification.question.trim().to_string());
    if !notification.options.is_empty() {
        lines.push(String::new());
        lines.push("Options:".to_string());
        for (idx, opt) in notification.options.iter().enumerate() {
            lines.push(format!("{}. {}", idx + 1, opt.trim()));
        }
    }
    lines.join("\n")
}

/// HTTP/HTTPS `ntfy` webhook notifier posting approval and agent-question alerts.
#[derive(Debug, Clone)]
pub struct HttpNtfyNotifier {
    topic_url: String,
    auth: Option<NtfyAuth>,
    openbao_source: Option<OpenBaoNtfySource>,
    click_url: Option<String>,
    http: Client,
}

impl HttpNtfyNotifier {
    #[must_use]
    pub fn new(topic_url: impl Into<String>) -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| Client::new());
        Self {
            topic_url: topic_url.into(),
            auth: None,
            openbao_source: None,
            click_url: Some("https://vakhta.johnrinehart.dev/".to_string()),
            http,
        }
    }

    #[must_use]
    pub fn with_auth(mut self, auth: NtfyAuth) -> Self {
        self.auth = Some(auth);
        self
    }

    #[must_use]
    pub fn with_openbao_source(mut self, source: OpenBaoNtfySource) -> Self {
        self.openbao_source = Some(source);
        self
    }

    #[must_use]
    pub fn with_click_url(mut self, url: impl Into<String>) -> Self {
        let trimmed = url.into().trim().to_string();
        self.click_url = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        };
        self
    }

    fn validate_url(url: &str) -> Result<(), String> {
        if url.starts_with("http://") || url.starts_with("https://") {
            Ok(())
        } else {
            Err(format!(
                "unsupported ntfy URL scheme (expected http:// or https://): {url}"
            ))
        }
    }
}

impl ApprovalNotifier for HttpNtfyNotifier {
    fn notify<'a>(
        &'a self,
        notification: ApprovalNotification,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let target = resolve_ntfy_target(
                &self.topic_url,
                self.auth.as_ref(),
                self.openbao_source.as_ref(),
            )
            .await;
            Self::validate_url(&target.url)?;
            let body = serde_json::to_vec(&notification)
                .map_err(|err| format!("ntfy encode failed: {err}"))?;
            let title = format!(
                "vakhta approval {} ({:?})",
                notification.approval_id, notification.capability
            );
            let mut req = self
                .http
                .post(&target.url)
                .header("content-type", "application/json")
                .header("title", title)
                .header("priority", "high")
                .header("tags", "shield,vakhta")
                .body(body);
            if let Some(ref click) = self.click_url {
                req = req.header("click", click);
            }
            req = apply_ntfy_auth(req, target.auth.as_ref());

            let resp = req
                .send()
                .await
                .map_err(|err| format!("ntfy send failed: {err}"))?;
            if !resp.status().is_success() {
                return Err(format!("ntfy returned HTTP {}", resp.status()));
            }
            Ok(())
        })
    }

    fn notify_question<'a>(
        &'a self,
        notification: AgentQuestionNotification,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let target = resolve_ntfy_target(
                &self.topic_url,
                self.auth.as_ref(),
                self.openbao_source.as_ref(),
            )
            .await;
            Self::validate_url(&target.url)?;
            let title = format!("vakhta question: {}", notification.session_id);
            let body = format_question_body(&notification);
            let mut req = self
                .http
                .post(&target.url)
                .header("content-type", "text/plain; charset=utf-8")
                .header("title", title)
                .header("priority", "high")
                .header("tags", "question,robot,vakhta")
                .body(body);
            if let Some(ref click) = self.click_url {
                req = req.header("click", click);
            }
            req = apply_ntfy_auth(req, target.auth.as_ref());

            let resp = req
                .send()
                .await
                .map_err(|err| format!("ntfy question send failed: {err}"))?;
            if !resp.status().is_success() {
                return Err(format!("ntfy returned HTTP {}", resp.status()));
            }
            Ok(())
        })
    }
}

/// Configured webhook channel for one tier of the 3-tier approval escalation ladder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EscalationChannel {
    Ntfy { topic_url: String },
    SmsEmailWebhook { webhook_url: String },
    VoiceWebhook { webhook_url: String },
}

impl EscalationChannel {
    /// Return the canonical channel name recorded in escalation audit events.
    #[must_use]
    pub const fn channel_name(&self) -> &'static str {
        match self {
            Self::Ntfy { .. } => "ntfy",
            Self::SmsEmailWebhook { .. } => "sms_email",
            Self::VoiceWebhook { .. } => "voice",
        }
    }

    /// Return the target webhook URL for this channel.
    #[must_use]
    pub fn url(&self) -> &str {
        match self {
            Self::Ntfy { topic_url } => topic_url,
            Self::SmsEmailWebhook { webhook_url } | Self::VoiceWebhook { webhook_url } => {
                webhook_url
            }
        }
    }
}

/// Opaque escalation notification carrying only request identifiers and a safe alert summary.
///
/// Approval tokens, capability leases, and raw secrets are never serialized into this struct.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalationAlert {
    pub request_id: String,
    pub awakeable_id: String,
    pub tier: EscalationTier,
    pub session_id: String,
    pub summary: String,
}

impl EscalationAlert {
    /// Build a strictly opaque escalation alert for `approval` at `tier`.
    #[must_use]
    pub fn opaque_from_approval(approval: &ApprovalRequest, tier: EscalationTier) -> Self {
        Self {
            request_id: approval.approval_id.clone(),
            awakeable_id: approval.awakeable_id.clone(),
            tier,
            session_id: approval.request.session_id.to_string(),
            summary: format_opaque_escalation_message(&approval.approval_id, tier),
        }
    }
}

/// Async multi-channel notification adapter for the 3-tier approval escalation ladder.
pub trait TieredNotifier: Send + Sync {
    /// Deliver an opaque escalation alert and return the channel name that accepted it.
    fn send_escalation<'a>(
        &'a self,
        alert: EscalationAlert,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>>;
}

/// Recording multi-tier notifier for deterministic escalation integration tests.
#[derive(Debug, Default)]
pub struct RecordingTieredNotifier {
    sent: Mutex<Vec<EscalationAlert>>,
}

impl RecordingTieredNotifier {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn alerts(&self) -> Vec<EscalationAlert> {
        self.sent.lock().expect("lock poisoned").clone()
    }

    #[must_use]
    pub fn alerts_for(&self, request_id: &str) -> Vec<EscalationAlert> {
        self.sent
            .lock()
            .expect("lock poisoned")
            .iter()
            .filter(|a| a.request_id == request_id)
            .cloned()
            .collect()
    }
}

impl TieredNotifier for RecordingTieredNotifier {
    fn send_escalation<'a>(
        &'a self,
        alert: EscalationAlert,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
        Box::pin(async move {
            let channel = alert.tier.default_channel().to_string();
            self.sent.lock().expect("lock poisoned").push(alert);
            Ok(channel)
        })
    }
}

/// HTTP webhook notifier dispatching Tier 1 (`ntfy`), Tier 2 (SMS/email), and Tier 3 (voice).
#[derive(Debug, Clone)]
pub struct HttpTieredNotifier {
    ntfy: Option<EscalationChannel>,
    ntfy_auth: Option<NtfyAuth>,
    ntfy_openbao_source: Option<OpenBaoNtfySource>,
    sms_email: Option<EscalationChannel>,
    voice: Option<EscalationChannel>,
    http: Client,
}

impl Default for HttpTieredNotifier {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpTieredNotifier {
    #[must_use]
    pub fn new() -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| Client::new());
        Self {
            ntfy: None,
            ntfy_auth: None,
            ntfy_openbao_source: None,
            sms_email: None,
            voice: None,
            http,
        }
    }

    #[must_use]
    pub fn with_ntfy_url(mut self, topic_url: impl Into<String>) -> Self {
        self.ntfy = Some(EscalationChannel::Ntfy {
            topic_url: topic_url.into(),
        });
        self
    }

    #[must_use]
    pub fn with_ntfy_auth(mut self, auth: NtfyAuth) -> Self {
        self.ntfy_auth = Some(auth);
        self
    }

    #[must_use]
    pub fn with_ntfy_openbao_source(mut self, source: OpenBaoNtfySource) -> Self {
        self.ntfy_openbao_source = Some(source);
        self
    }

    #[must_use]
    pub fn with_sms_email_webhook(mut self, webhook_url: impl Into<String>) -> Self {
        self.sms_email = Some(EscalationChannel::SmsEmailWebhook {
            webhook_url: webhook_url.into(),
        });
        self
    }

    #[must_use]
    pub fn with_voice_webhook(mut self, webhook_url: impl Into<String>) -> Self {
        self.voice = Some(EscalationChannel::VoiceWebhook {
            webhook_url: webhook_url.into(),
        });
        self
    }

    fn channel_for_tier(&self, tier: EscalationTier) -> Option<&EscalationChannel> {
        match tier {
            EscalationTier::Tier1Ntfy => self.ntfy.as_ref(),
            EscalationTier::Tier2SmsEmail => self.sms_email.as_ref(),
            EscalationTier::Tier3Voice => self.voice.as_ref(),
            EscalationTier::DefaultDenyTimeout => None,
        }
    }
}

impl TieredNotifier for HttpTieredNotifier {
    fn send_escalation<'a>(
        &'a self,
        alert: EscalationAlert,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
        Box::pin(async move {
            let Some(channel) = self.channel_for_tier(alert.tier) else {
                return Ok(alert.tier.default_channel().to_string());
            };
            let req = if matches!(channel, EscalationChannel::Ntfy { .. }) {
                let target = resolve_ntfy_target(
                    channel.url(),
                    self.ntfy_auth.as_ref(),
                    self.ntfy_openbao_source.as_ref(),
                )
                .await;
                apply_ntfy_auth(
                    self.http.post(&target.url).json(&alert),
                    target.auth.as_ref(),
                )
            } else {
                self.http.post(channel.url()).json(&alert)
            };
            let resp = req.send().await.map_err(|err| {
                format!(
                    "escalation {} webhook failed: {err}",
                    channel.channel_name()
                )
            })?;
            if !resp.status().is_success() {
                return Err(format!(
                    "escalation {} webhook returned HTTP {}",
                    channel.channel_name(),
                    resp.status()
                ));
            }
            Ok(channel.channel_name().to_string())
        })
    }
}
