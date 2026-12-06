use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::Duration;

use http::{Method, Request};
use http_body_util::Full;
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use vakhta_core::broker::{ApprovalRequest, Capability, TrustMode};
use vakhta_core::escalation::{EscalationTier, format_opaque_escalation_message};
use vakhta_core::stepup::StepUpChallenge;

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

/// Async notification adapter for operator approval alerts.
pub trait ApprovalNotifier: Send + Sync {
    fn notify<'a>(
        &'a self,
        notification: ApprovalNotification,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;
}

/// Recording notifier for deterministic integration tests.
#[derive(Debug, Default)]
pub struct RecordingNotifier {
    sent: Mutex<Vec<ApprovalNotification>>,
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
}

/// HTTP `ntfy` webhook notifier posting approval alerts to a configured topic URL.
#[derive(Debug, Clone)]
pub struct HttpNtfyNotifier {
    topic_url: String,
}

impl HttpNtfyNotifier {
    #[must_use]
    pub fn new(topic_url: impl Into<String>) -> Self {
        Self {
            topic_url: topic_url.into(),
        }
    }

    fn parse_http_url(url: &str) -> Result<(String, u16, String), String> {
        let stripped = url
            .strip_prefix("http://")
            .ok_or_else(|| format!("unsupported ntfy URL scheme (expected http://): {url}"))?;
        let (host_port, path) = match stripped.split_once('/') {
            Some((hp, p)) => (hp, format!("/{p}")),
            None => (stripped, "/".to_string()),
        };
        let (host, port) = match host_port.rsplit_once(':') {
            Some((h, p)) => {
                let port_num = p
                    .parse::<u16>()
                    .map_err(|_| format!("invalid port in ntfy URL: {url}"))?;
                (h.to_string(), port_num)
            }
            None => (host_port.to_string(), 80),
        };
        Ok((host, port, path))
    }
}

impl ApprovalNotifier for HttpNtfyNotifier {
    fn notify<'a>(
        &'a self,
        notification: ApprovalNotification,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let (host, port, path) = Self::parse_http_url(&self.topic_url)?;
            let stream = TcpStream::connect((host.as_str(), port))
                .await
                .map_err(|err| format!("ntfy connect failed: {err}"))?;
            let io = TokioIo::new(stream);
            let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
                .await
                .map_err(|err| format!("ntfy handshake failed: {err}"))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });

            let body = serde_json::to_vec(&notification)
                .map_err(|err| format!("ntfy encode failed: {err}"))?;
            let title = format!(
                "vakhta approval {} ({:?})",
                notification.approval_id, notification.capability
            );
            let req = Request::builder()
                .method(Method::POST)
                .uri(path)
                .header("host", format!("{host}:{port}"))
                .header("content-type", "application/json")
                .header("title", title)
                .header("priority", "high")
                .header("tags", "shield,vakhta")
                .body(Full::new(Bytes::from(body)))
                .map_err(|err| format!("ntfy request build failed: {err}"))?;

            let resp = sender
                .send_request(req)
                .await
                .map_err(|err| format!("ntfy send failed: {err}"))?;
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
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| Client::new());
        Self {
            ntfy: None,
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
            let resp = self
                .http
                .post(channel.url())
                .json(&alert)
                .send()
                .await
                .map_err(|err| {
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
