use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Stable identifier for a managed agent session.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SessionId(pub String);

impl SessionId {
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Stable identifier for an execution host.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct HostId(pub String);

impl HostId {
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HostId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Monotonic fencing token that prevents stale hosts from mutating a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Epoch(pub u64);

impl Epoch {
    pub const INITIAL: Self = Self(1);

    #[must_use]
    pub const fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }

    #[must_use]
    pub const fn value(self) -> u64 {
        self.0
    }
}

/// Lifecycle state of a managed session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    Active,
    Idle,
    Migrating,
    Suspended,
    Terminated,
    Failed,
}

/// Classification of an append-only semantic delta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeltaKind {
    TurnDigest,
    ToolCall,
    ToolResult,
    SteeringApplied,
    StatusChanged,
    Migrated,
    ArtifactStored,
}

/// Ordered semantic delta emitted by a session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SemanticDelta {
    pub session_id: SessionId,
    pub epoch: Epoch,
    pub seq: u64,
    pub timestamp_ms: u64,
    pub kind: DeltaKind,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_digest: Option<String>,
    #[serde(default)]
    pub payload: Value,
}

/// Idempotent steering command addressed to a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SteeringIntent {
    pub request_id: String,
    pub session_id: SessionId,
    pub prompt: String,
    pub requested_by: String,
    pub timestamp_ms: u64,
}

/// Result of applying a steering intent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SteeringReceipt {
    pub request_id: String,
    pub deduplicated: bool,
    pub delta: Option<SemanticDelta>,
}

/// Errors produced by session state transitions.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SessionError {
    #[error("stale epoch {provided} for session {session_id}; current epoch is {current}")]
    StaleEpoch {
        session_id: SessionId,
        provided: u64,
        current: u64,
    },
    #[error("steering session mismatch: expected {expected}, got {got}")]
    SessionMismatch { expected: SessionId, got: SessionId },
    #[error("steering request_id cannot be empty")]
    EmptyRequestId,
    #[error("steering prompt cannot be empty")]
    EmptyPrompt,
    #[error("session {0} is terminated")]
    Terminated(SessionId),
}

/// Authoritative control-plane state for a single session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionState {
    pub session_id: SessionId,
    pub host_id: HostId,
    pub epoch: Epoch,
    pub status: SessionStatus,
    pub next_seq: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_cas_digest: Option<String>,
    #[serde(default)]
    pub applied_steering_ids: BTreeSet<String>,
    #[serde(default)]
    pub deltas: Vec<SemanticDelta>,
}

impl SessionState {
    /// Create a new active session on `host_id` at the initial fencing epoch.
    #[must_use]
    pub fn new(session_id: SessionId, host_id: HostId, now_ms: u64) -> Self {
        Self {
            session_id,
            host_id,
            epoch: Epoch::INITIAL,
            status: SessionStatus::Active,
            next_seq: 1,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            checkpoint_cas_digest: None,
            applied_steering_ids: BTreeSet::new(),
            deltas: Vec::new(),
        }
    }

    /// Verify that a writer holds the current fencing epoch.
    pub fn check_epoch(&self, epoch: Epoch) -> Result<(), SessionError> {
        if epoch != self.epoch {
            return Err(SessionError::StaleEpoch {
                session_id: self.session_id.clone(),
                provided: epoch.value(),
                current: self.epoch.value(),
            });
        }
        Ok(())
    }

    /// Append a semantic delta if `epoch` matches the current fencing token.
    pub fn append_delta(
        &mut self,
        epoch: Epoch,
        kind: DeltaKind,
        summary: impl Into<String>,
        cas_digest: Option<String>,
        payload: Value,
        timestamp_ms: u64,
    ) -> Result<SemanticDelta, SessionError> {
        if self.status == SessionStatus::Terminated {
            return Err(SessionError::Terminated(self.session_id.clone()));
        }
        self.check_epoch(epoch)?;

        let delta = SemanticDelta {
            session_id: self.session_id.clone(),
            epoch: self.epoch,
            seq: self.next_seq,
            timestamp_ms,
            kind,
            summary: summary.into(),
            cas_digest,
            payload,
        };
        self.next_seq = self.next_seq.saturating_add(1);
        self.updated_at_ms = timestamp_ms;
        self.deltas.push(delta.clone());
        Ok(delta)
    }

    /// Apply a steering intent exactly once per `request_id`.
    pub fn apply_steering(
        &mut self,
        intent: &SteeringIntent,
    ) -> Result<SteeringReceipt, SessionError> {
        if self.status == SessionStatus::Terminated {
            return Err(SessionError::Terminated(self.session_id.clone()));
        }
        if intent.session_id != self.session_id {
            return Err(SessionError::SessionMismatch {
                expected: self.session_id.clone(),
                got: intent.session_id.clone(),
            });
        }
        if intent.request_id.trim().is_empty() {
            return Err(SessionError::EmptyRequestId);
        }
        if intent.prompt.trim().is_empty() {
            return Err(SessionError::EmptyPrompt);
        }

        if self.applied_steering_ids.contains(&intent.request_id) {
            return Ok(SteeringReceipt {
                request_id: intent.request_id.clone(),
                deduplicated: true,
                delta: None,
            });
        }

        self.applied_steering_ids.insert(intent.request_id.clone());
        let delta = self.append_delta(
            self.epoch,
            DeltaKind::SteeringApplied,
            format!("steering from {}: {}", intent.requested_by, intent.prompt),
            None,
            serde_json::json!({
                "request_id": intent.request_id,
                "requested_by": intent.requested_by,
                "prompt": intent.prompt,
            }),
            intent.timestamp_ms,
        )?;

        Ok(SteeringReceipt {
            request_id: intent.request_id.clone(),
            deduplicated: false,
            delta: Some(delta),
        })
    }

    /// Migrate the session to `target_host`, advancing the fencing epoch.
    pub fn migrate(
        &mut self,
        target_host: HostId,
        checkpoint_cas_digest: Option<String>,
        reason: impl Into<String>,
        timestamp_ms: u64,
    ) -> Result<SemanticDelta, SessionError> {
        if self.status == SessionStatus::Terminated {
            return Err(SessionError::Terminated(self.session_id.clone()));
        }

        let previous_host = self.host_id.clone();
        self.epoch = self.epoch.next();
        self.host_id = target_host.clone();
        self.status = SessionStatus::Active;
        if let Some(digest) = checkpoint_cas_digest.clone() {
            self.checkpoint_cas_digest = Some(digest);
        }

        let reason_text = reason.into();
        self.append_delta(
            self.epoch,
            DeltaKind::Migrated,
            format!(
                "migrated from {} to {} at epoch {} ({})",
                previous_host,
                target_host,
                self.epoch.value(),
                reason_text
            ),
            checkpoint_cas_digest,
            serde_json::json!({
                "from_host": previous_host,
                "to_host": target_host,
                "epoch": self.epoch.value(),
                "reason": reason_text,
            }),
            timestamp_ms,
        )
    }

    /// Return all semantic deltas with sequence number strictly greater than `since_seq`.
    #[must_use]
    pub fn deltas_since(&self, since_seq: u64) -> Vec<SemanticDelta> {
        self.deltas
            .iter()
            .filter(|delta| delta.seq > since_seq)
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_fencing_blocks_stale_host_after_migration() {
        let mut session = SessionState::new(SessionId::new("sess-1"), HostId::new("host-a"), 100);
        let initial_epoch = session.epoch;

        let d1 = session
            .append_delta(
                initial_epoch,
                DeltaKind::TurnDigest,
                "turn 1",
                None,
                serde_json::json!({"tokens": 120}),
                110,
            )
            .expect("delta at current epoch succeeds");
        assert_eq!(d1.seq, 1);

        let mig = session
            .migrate(
                HostId::new("host-b"),
                Some("deadbeef".to_string()),
                "host-a crash",
                120,
            )
            .expect("migration succeeds");
        assert_eq!(mig.epoch, Epoch(2));
        assert_eq!(session.host_id, HostId::new("host-b"));

        let err = session
            .append_delta(
                initial_epoch,
                DeltaKind::TurnDigest,
                "stale write",
                None,
                Value::Null,
                130,
            )
            .expect_err("stale epoch must fail");
        assert_eq!(
            err,
            SessionError::StaleEpoch {
                session_id: SessionId::new("sess-1"),
                provided: 1,
                current: 2,
            }
        );
    }

    #[test]
    fn steering_is_idempotent_by_request_id() {
        let mut session = SessionState::new(SessionId::new("sess-2"), HostId::new("host-a"), 100);
        let intent = SteeringIntent {
            request_id: "steer-req-42".to_string(),
            session_id: SessionId::new("sess-2"),
            prompt: "focus on tests".to_string(),
            requested_by: "operator".to_string(),
            timestamp_ms: 200,
        };

        let first = session.apply_steering(&intent).expect("first steer");
        assert!(!first.deduplicated);
        assert!(first.delta.is_some());

        let second = session.apply_steering(&intent).expect("duplicate steer");
        assert!(second.deduplicated);
        assert!(second.delta.is_none());
        assert_eq!(session.deltas.len(), 1);
    }
}
