use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

use c2_core::broker::{ApprovalRequest, Capability, TrustMode};
use http::{Method, Request};
use http_body_util::Full;
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;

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
                "c2-fabric approval {} ({:?})",
                notification.approval_id, notification.capability
            );
            let req = Request::builder()
                .method(Method::POST)
                .uri(path)
                .header("host", format!("{host}:{port}"))
                .header("content-type", "application/json")
                .header("title", title)
                .header("priority", "high")
                .header("tags", "shield,c2-fabric")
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
