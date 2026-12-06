use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::broker::TrustMode;
use crate::memory::Provenance;
use crate::session::{HostId, SessionId};

/// Default maximum number of messages retained per topic in the snapshot ring.
pub const DEFAULT_TOPIC_RETENTION_LIMIT: usize = 500;

/// Maximum permitted length of a topic name in bytes.
pub const MAX_TOPIC_LEN: usize = 128;

/// Provenance-tagged cross-agent message published to a topic.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TopicMessage {
    pub message_id: String,
    pub topic: String,
    pub seq: u64,
    pub publisher_session: SessionId,
    pub publisher_host: HostId,
    pub summary: String,
    #[serde(default)]
    pub payload: Value,
    pub provenance: Provenance,
    pub untrusted_publisher: bool,
    pub timestamp_ms: u64,
}

/// Durable topic subscription binding a session to a topic name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopicSubscription {
    pub session_id: SessionId,
    pub topic: String,
    pub subscribed_at_ms: u64,
}

/// Errors produced by pub-sub topic validation, publishing, and subscription operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PubSubError {
    #[error("invalid topic name '{0}'")]
    InvalidTopic(String),
    #[error("publisher_session cannot be empty")]
    EmptySessionId,
    #[error("publisher_host cannot be empty")]
    EmptyHostId,
    #[error("message summary cannot be empty")]
    EmptySummary,
}

/// Per-topic monotonic sequence counter and bounded message ring.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TopicLog {
    #[serde(default = "default_next_seq")]
    pub next_seq: u64,
    #[serde(default)]
    pub messages: Vec<TopicMessage>,
}

const fn default_next_seq() -> u64 {
    1
}

impl Default for TopicLog {
    fn default() -> Self {
        Self {
            next_seq: 1,
            messages: Vec::new(),
        }
    }
}

/// Stateful cross-agent topic pub-sub registry with provenance tagging and bounded retention.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PubSubRegistry {
    #[serde(default = "default_retention_limit")]
    pub retention_limit: usize,
    #[serde(default = "default_next_seq")]
    pub next_message_seq: u64,
    #[serde(default)]
    pub topics: BTreeMap<String, TopicLog>,
    #[serde(default)]
    pub subscriptions: BTreeMap<String, BTreeMap<SessionId, TopicSubscription>>,
}

const fn default_retention_limit() -> usize {
    DEFAULT_TOPIC_RETENTION_LIMIT
}

impl Default for PubSubRegistry {
    fn default() -> Self {
        Self {
            retention_limit: DEFAULT_TOPIC_RETENTION_LIMIT,
            next_message_seq: 1,
            topics: BTreeMap::new(),
            subscriptions: BTreeMap::new(),
        }
    }
}

/// Validate a pub-sub topic name.
///
/// Topic names must be non-empty, at most 128 bytes, use only ASCII alphanumeric characters
/// plus `/`, `.`, `_`, and `-`, and must not contain empty segments or `.` / `..` path traversal.
pub fn validate_topic_name(raw: &str) -> Result<String, PubSubError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_TOPIC_LEN
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.contains("..")
        || !trimmed.bytes().all(
            |b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'/' | b'.' | b'_' | b'-'),
        )
    {
        return Err(PubSubError::InvalidTopic(raw.to_string()));
    }

    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(PubSubError::InvalidTopic(raw.to_string()));
        }
    }

    Ok(trimmed.to_string())
}

impl PubSubRegistry {
    /// Create a pub-sub registry with a custom per-topic message retention bound.
    #[must_use]
    pub fn with_retention_limit(retention_limit: usize) -> Self {
        Self {
            retention_limit: retention_limit.max(1),
            ..Self::default()
        }
    }

    fn alloc_message_seq(&mut self) -> u64 {
        let seq = self.next_message_seq.max(1);
        self.next_message_seq = seq.saturating_add(1);
        seq
    }

    /// Publish a provenance-tagged message to `topic`.
    ///
    /// When `trust_mode` is `TrustMode::Untrusted`, `untrusted_publisher` is forced to `true`
    /// and `provenance` is forced to `Provenance::UntrustedExternal` regardless of what the
    /// publisher requested.
    #[allow(clippy::too_many_arguments)]
    pub fn publish(
        &mut self,
        topic: &str,
        publisher_session: SessionId,
        publisher_host: HostId,
        summary: impl Into<String>,
        payload: Value,
        requested_provenance: Provenance,
        trust_mode: TrustMode,
        timestamp_ms: u64,
    ) -> Result<TopicMessage, PubSubError> {
        let topic = validate_topic_name(topic)?;
        if publisher_session.as_str().trim().is_empty() {
            return Err(PubSubError::EmptySessionId);
        }
        if publisher_host.as_str().trim().is_empty() {
            return Err(PubSubError::EmptyHostId);
        }
        let summary = summary.into();
        if summary.trim().is_empty() {
            return Err(PubSubError::EmptySummary);
        }

        let (provenance, untrusted_publisher) = if trust_mode == TrustMode::Untrusted {
            (Provenance::UntrustedExternal, true)
        } else {
            let untrusted = matches!(
                requested_provenance,
                Provenance::UntrustedSource | Provenance::UntrustedExternal
            );
            (requested_provenance, untrusted)
        };

        let global_seq = self.alloc_message_seq();
        let message_id = format!("msg-{global_seq:06}");
        let retention = self.retention_limit.max(1);

        let log = self.topics.entry(topic.clone()).or_default();
        let seq = log.next_seq.max(1);
        log.next_seq = seq.saturating_add(1);

        let message = TopicMessage {
            message_id,
            topic,
            seq,
            publisher_session,
            publisher_host,
            summary,
            payload,
            provenance,
            untrusted_publisher,
            timestamp_ms,
        };
        log.messages.push(message.clone());
        if log.messages.len() > retention {
            let overflow = log.messages.len() - retention;
            log.messages.drain(..overflow);
        }

        Ok(message)
    }

    /// Return up to `limit` messages on `topic` with sequence strictly greater than `since_seq`.
    pub fn messages_since(
        &self,
        topic: &str,
        since_seq: u64,
        limit: usize,
    ) -> Result<Vec<TopicMessage>, PubSubError> {
        let topic = validate_topic_name(topic)?;
        if limit == 0 {
            return Ok(Vec::new());
        }
        let Some(log) = self.topics.get(&topic) else {
            return Ok(Vec::new());
        };
        Ok(log
            .messages
            .iter()
            .filter(|m| m.seq > since_seq)
            .take(limit)
            .cloned()
            .collect())
    }

    /// Register or refresh a session's subscription to `topic`.
    pub fn subscribe(
        &mut self,
        session_id: SessionId,
        topic: &str,
        timestamp_ms: u64,
    ) -> Result<TopicSubscription, PubSubError> {
        let topic = validate_topic_name(topic)?;
        if session_id.as_str().trim().is_empty() {
            return Err(PubSubError::EmptySessionId);
        }
        let sub = TopicSubscription {
            session_id: session_id.clone(),
            topic: topic.clone(),
            subscribed_at_ms: timestamp_ms,
        };
        self.subscriptions
            .entry(topic)
            .or_default()
            .insert(session_id, sub.clone());
        Ok(sub)
    }

    /// Return all subscriptions registered for a specific `topic`.
    pub fn subscriptions_for(&self, topic: &str) -> Result<Vec<TopicSubscription>, PubSubError> {
        let topic = validate_topic_name(topic)?;
        Ok(self
            .subscriptions
            .get(&topic)
            .map(|by_session| by_session.values().cloned().collect())
            .unwrap_or_default())
    }

    /// Return all subscriptions across every topic in deterministic order.
    #[must_use]
    pub fn all_subscriptions(&self) -> Vec<TopicSubscription> {
        self.subscriptions
            .values()
            .flat_map(|by_session| by_session.values().cloned())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn validates_topic_names_and_rejects_traversal() {
        assert_eq!(
            validate_topic_name("build/uz801.v3_rc-1").expect("valid topic"),
            "build/uz801.v3_rc-1"
        );
        for bad in [
            "",
            "   ",
            "/leading",
            "trailing/",
            "double//slash",
            "build/../secret",
            "build/./current",
            "space in topic",
            "topic?query=1",
        ] {
            assert!(
                matches!(validate_topic_name(bad), Err(PubSubError::InvalidTopic(_))),
                "expected invalid topic for {bad:?}"
            );
        }
    }

    #[test]
    fn enforces_untrusted_provenance_boundary_and_bounded_retention() {
        let mut reg = PubSubRegistry::with_retention_limit(3);

        for i in 1..=5 {
            let msg = reg
                .publish(
                    "build/uz801",
                    SessionId::new("sess-a"),
                    HostId::new("host-a"),
                    format!("artifact {i}"),
                    json!({ "step": i }),
                    Provenance::TrustedAgent,
                    TrustMode::Trusted,
                    1_000 + i,
                )
                .expect("publish trusted");
            assert_eq!(msg.seq, i);
            assert_eq!(msg.provenance, Provenance::TrustedAgent);
            assert!(!msg.untrusted_publisher);
        }

        // Only the last 3 messages remain in the bounded ring.
        let retained = reg
            .messages_since("build/uz801", 0, 10)
            .expect("messages_since");
        let seqs: Vec<u64> = retained.iter().map(|m| m.seq).collect();
        assert_eq!(seqs, vec![3, 4, 5]);

        // Untrusted publisher cannot spoof TrustedAgent or HumanAuthored provenance.
        let untrusted_msg = reg
            .publish(
                "build/uz801",
                SessionId::new("sess-ext"),
                HostId::new("host-ext"),
                "external build webhook",
                json!({ "note": "data only" }),
                Provenance::HumanAuthored,
                TrustMode::Untrusted,
                2_000,
            )
            .expect("publish untrusted");
        assert_eq!(untrusted_msg.seq, 6);
        assert_eq!(untrusted_msg.provenance, Provenance::UntrustedExternal);
        assert!(untrusted_msg.untrusted_publisher);
    }

    #[test]
    fn tracks_subscriptions_per_topic_and_globally() {
        let mut reg = PubSubRegistry::default();
        reg.subscribe(SessionId::new("sess-b"), "build/uz801", 100)
            .expect("sub 1");
        reg.subscribe(SessionId::new("sess-c"), "build/uz801", 200)
            .expect("sub 2");
        reg.subscribe(SessionId::new("sess-b"), "alerts/security", 300)
            .expect("sub 3");

        assert_eq!(reg.subscriptions_for("build/uz801").expect("for").len(), 2);
        assert_eq!(reg.all_subscriptions().len(), 3);
    }
}
