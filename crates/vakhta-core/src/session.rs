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
    pub const UNASSIGNED: &'static str = "unassigned";

    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    #[must_use]
    pub fn unassigned() -> Self {
        Self(Self::UNASSIGNED.to_string())
    }

    #[must_use]
    pub fn is_unassigned(&self) -> bool {
        let trimmed = self.0.trim();
        trimmed.is_empty() || trimmed == Self::UNASSIGNED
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
    Pending,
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

/// Classification of an ephemeral real-time streaming chunk emitted during an active turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamChunkKind {
    TurnStart,
    ThinkingDelta,
    AssistantTextDelta,
    ToolCallDelta,
    ToolOutputDelta,
    TurnEnd,
}

/// Ephemeral real-time stream chunk broadcast to live SSE subscribers during a turn.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionStreamChunk {
    pub session_id: SessionId,
    pub epoch: Epoch,
    pub request_id: String,
    pub timestamp_ms: u64,
    pub kind: StreamChunkKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    #[serde(default)]
    pub payload: Value,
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
    #[error("session {session_id} is pinned to host {pinned_host} and cannot run on {target_host}")]
    PinnedToHost {
        session_id: SessionId,
        pinned_host: HostId,
        target_host: HostId,
    },
    #[error(
        "session {session_id} is active on host {current_host}; pass force_migrate to move it to {target_host}"
    )]
    ActiveOnDifferentHost {
        session_id: SessionId,
        current_host: HostId,
        target_host: HostId,
    },
}

/// Authoritative control-plane state for a single session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionState {
    pub session_id: SessionId,
    pub host_id: HostId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_host_id: Option<HostId>,
    pub epoch: Epoch,
    pub status: SessionStatus,
    pub next_seq: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner_spiffe_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_session_id: Option<SessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_session_id: Option<SessionId>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub origin_owner_spiffe_id: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub halted_by_revocation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub halted_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_cas_digest: Option<String>,
    #[serde(default)]
    pub applied_steering_ids: BTreeSet<String>,
    #[serde(default)]
    pub deltas: Vec<SemanticDelta>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl SessionState {
    /// Create a new active session on `host_id` at the initial fencing epoch.
    #[must_use]
    pub fn new(session_id: SessionId, host_id: HostId, now_ms: u64) -> Self {
        Self {
            session_id,
            host_id,
            pinned_host_id: None,
            epoch: Epoch::INITIAL,
            status: SessionStatus::Active,
            next_seq: 1,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            owner_spiffe_id: String::new(),
            parent_session_id: None,
            root_session_id: None,
            origin_owner_spiffe_id: String::new(),
            halted_by_revocation: false,
            halted_reason: None,
            checkpoint_cas_digest: None,
            applied_steering_ids: BTreeSet::new(),
            deltas: Vec::new(),
        }
    }

    /// Create a new unassigned session waiting for a live runner to claim it.
    #[must_use]
    pub fn new_pending(session_id: SessionId, now_ms: u64) -> Self {
        Self {
            session_id,
            host_id: HostId::unassigned(),
            pinned_host_id: None,
            epoch: Epoch::INITIAL,
            status: SessionStatus::Pending,
            next_seq: 1,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            owner_spiffe_id: String::new(),
            parent_session_id: None,
            root_session_id: None,
            origin_owner_spiffe_id: String::new(),
            halted_by_revocation: false,
            halted_reason: None,
            checkpoint_cas_digest: None,
            applied_steering_ids: BTreeSet::new(),
            deltas: Vec::new(),
        }
    }

    /// Return the originating owner SPIFFE ID for fork lineage governance.
    #[must_use]
    pub fn effective_origin_owner(&self) -> &str {
        if !self.origin_owner_spiffe_id.is_empty() {
            &self.origin_owner_spiffe_id
        } else {
            &self.owner_spiffe_id
        }
    }

    /// Return the root session ID for fork lineage governance.
    #[must_use]
    pub fn effective_root_session_id(&self) -> &SessionId {
        self.root_session_id.as_ref().unwrap_or(&self.session_id)
    }

    /// Assign or transfer this session to `new_host`, advancing the fencing epoch on re-claims.
    pub fn claim_by_host(
        &mut self,
        new_host: HostId,
        now_ms: u64,
    ) -> Result<SemanticDelta, SessionError> {
        if self.status == SessionStatus::Terminated {
            return Err(SessionError::Terminated(self.session_id.clone()));
        }
        if let Some(ref pinned) = self.pinned_host_id {
            if pinned != &new_host {
                return Err(SessionError::PinnedToHost {
                    session_id: self.session_id.clone(),
                    pinned_host: pinned.clone(),
                    target_host: new_host,
                });
            }
        }
        if self.host_id == new_host && self.status == SessionStatus::Active {
            if let Some(last) = self.deltas.last() {
                return Ok(last.clone());
            }
            return Ok(SemanticDelta {
                session_id: self.session_id.clone(),
                epoch: self.epoch,
                seq: self.next_seq.saturating_sub(1),
                timestamp_ms: now_ms,
                kind: DeltaKind::Migrated,
                summary: format!(
                    "session already claimed by {} at epoch {}",
                    self.host_id,
                    self.epoch.value()
                ),
                cas_digest: None,
                payload: serde_json::json!({
                    "from_host": self.host_id,
                    "to_host": self.host_id,
                    "new_epoch": self.epoch.value(),
                    "reason": "runner_claim",
                }),
            });
        }

        let from_host = self.host_id.clone();
        // Keep Epoch::INITIAL only for the first host claim of an unassigned session.
        let is_first_claim = from_host.is_unassigned() && self.epoch == Epoch::INITIAL;
        if !is_first_claim {
            self.epoch = self.epoch.next();
        }
        self.host_id = new_host;
        self.status = SessionStatus::Active;

        let summary = format!(
            "claimed by {} from {} at epoch {}",
            self.host_id,
            from_host,
            self.epoch.value()
        );
        let payload = serde_json::json!({
            "from_host": from_host,
            "to_host": self.host_id,
            "new_epoch": self.epoch.value(),
            "reason": "runner_claim",
        });
        self.append_delta(
            self.epoch,
            DeltaKind::Migrated,
            summary,
            None,
            payload,
            now_ms,
        )
    }

    /// Release this session back to the runner pool and advance the fencing epoch immediately.
    pub fn release_to_pool(
        &mut self,
        reason: &str,
        now_ms: u64,
    ) -> Result<SemanticDelta, SessionError> {
        if self.status == SessionStatus::Terminated {
            return Err(SessionError::Terminated(self.session_id.clone()));
        }

        let prev_host = self.host_id.clone();
        self.host_id = HostId::unassigned();
        self.status = SessionStatus::Pending;
        self.epoch = self.epoch.next();

        let summary = format!(
            "released from {} to runner pool at epoch {} ({reason})",
            prev_host,
            self.epoch.value()
        );
        let payload = serde_json::json!({
            "from_host": prev_host,
            "status": "pending",
            "reason": reason,
            "new_epoch": self.epoch.value(),
        });
        self.append_delta(
            self.epoch,
            DeltaKind::StatusChanged,
            summary,
            None,
            payload,
            now_ms,
        )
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
        if let Some(ref pinned) = self.pinned_host_id {
            if pinned != &target_host {
                return Err(SessionError::PinnedToHost {
                    session_id: self.session_id.clone(),
                    pinned_host: pinned.clone(),
                    target_host,
                });
            }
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
                "pinned_host_id": self.pinned_host_id,
            }),
            timestamp_ms,
        )
    }

    /// Pin this session to `target_host`, optionally forcing migration when the session is
    /// currently assigned to a different host.
    ///
    /// Returns `(migrated, optional_delta)`.
    pub fn pin_to_host(
        &mut self,
        target_host: HostId,
        force_migrate: bool,
        checkpoint_cas_digest: Option<String>,
        reason: impl Into<String>,
        timestamp_ms: u64,
    ) -> Result<(bool, Option<SemanticDelta>), SessionError> {
        if self.status == SessionStatus::Terminated {
            return Err(SessionError::Terminated(self.session_id.clone()));
        }

        // Already assigned to target_host: apply pin in place without advancing epoch.
        if self.host_id == target_host {
            if self.pinned_host_id.as_ref() == Some(&target_host) {
                return Ok((false, None));
            }
            self.pinned_host_id = Some(target_host.clone());
            let delta = self.append_delta(
                self.epoch,
                DeltaKind::StatusChanged,
                format!("pinned to host {target_host}"),
                None,
                serde_json::json!({
                    "pinned_host_id": target_host,
                    "host_id": self.host_id,
                    "reason": reason.into(),
                }),
                timestamp_ms,
            )?;
            return Ok((false, Some(delta)));
        }

        // Pending / unassigned: restrict pool claiming exclusively to target_host.
        if self.host_id.is_unassigned() {
            if self.pinned_host_id.as_ref() == Some(&target_host) {
                return Ok((false, None));
            }
            self.pinned_host_id = Some(target_host.clone());
            let delta = self.append_delta(
                self.epoch,
                DeltaKind::StatusChanged,
                format!("pinned to host {target_host} (pending claim)"),
                None,
                serde_json::json!({
                    "pinned_host_id": target_host,
                    "host_id": self.host_id,
                    "reason": reason.into(),
                }),
                timestamp_ms,
            )?;
            return Ok((false, Some(delta)));
        }

        // Assigned to a different host: require explicit force_migrate to fence and move.
        if !force_migrate {
            return Err(SessionError::ActiveOnDifferentHost {
                session_id: self.session_id.clone(),
                current_host: self.host_id.clone(),
                target_host,
            });
        }

        self.pinned_host_id = Some(target_host.clone());
        let delta = self.migrate(target_host, checkpoint_cas_digest, reason, timestamp_ms)?;
        Ok((true, Some(delta)))
    }

    /// Remove any host pin so the session may float across eligible runners.
    pub fn unpin(&mut self, timestamp_ms: u64) -> Result<Option<SemanticDelta>, SessionError> {
        if self.status == SessionStatus::Terminated {
            return Err(SessionError::Terminated(self.session_id.clone()));
        }
        let Some(prev) = self.pinned_host_id.take() else {
            return Ok(None);
        };
        let delta = self.append_delta(
            self.epoch,
            DeltaKind::StatusChanged,
            format!("unpinned from host {prev}"),
            None,
            serde_json::json!({
                "previous_pinned_host_id": prev,
                "pinned_host_id": Value::Null,
            }),
            timestamp_ms,
        )?;
        Ok(Some(delta))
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

    #[test]
    fn pending_claim_release_fences_dead_host_and_reclaims() {
        let mut session = SessionState::new_pending(SessionId::new("sess-pool"), 100);
        assert_eq!(session.status, SessionStatus::Pending);
        assert!(session.host_id.is_unassigned());
        assert_eq!(session.host_id.as_str(), HostId::UNASSIGNED);
        assert_eq!(session.epoch, Epoch::INITIAL);
        assert_eq!(
            serde_json::to_value(session.status).expect("serialize status"),
            serde_json::json!("pending")
        );

        // Steering works on a Pending session before any runner claims it.
        let steer = SteeringIntent {
            request_id: "init-100".to_string(),
            session_id: SessionId::new("sess-pool"),
            prompt: "boot task".to_string(),
            requested_by: "operator".to_string(),
            timestamp_ms: 101,
        };
        let steer_receipt = session
            .apply_steering(&steer)
            .expect("steering on pending session succeeds");
        assert!(!steer_receipt.deduplicated);
        assert_eq!(session.status, SessionStatus::Pending);

        // First claim keeps Epoch::INITIAL and activates the session.
        let claim_a = session
            .claim_by_host(HostId::new("runner-a"), 110)
            .expect("first claim succeeds");
        assert_eq!(claim_a.kind, DeltaKind::Migrated);
        assert_eq!(claim_a.epoch, Epoch::INITIAL);
        assert_eq!(session.epoch, Epoch::INITIAL);
        assert_eq!(session.host_id, HostId::new("runner-a"));
        assert_eq!(session.status, SessionStatus::Active);
        assert_eq!(claim_a.payload["from_host"], HostId::UNASSIGNED);
        assert_eq!(claim_a.payload["to_host"], "runner-a");
        assert_eq!(claim_a.payload["new_epoch"], 1);
        assert_eq!(claim_a.payload["reason"], "runner_claim");

        // Re-claiming by the same active host is a no-op.
        let seq_before_noop = session.next_seq;
        let noop = session
            .claim_by_host(HostId::new("runner-a"), 115)
            .expect("idempotent claim succeeds");
        assert_eq!(noop.seq, claim_a.seq);
        assert_eq!(session.next_seq, seq_before_noop);

        // Releasing to the pool fences out runner-a immediately by bumping epoch.
        let released = session
            .release_to_pool("runner_lease_expired", 200)
            .expect("release succeeds");
        assert_eq!(released.kind, DeltaKind::StatusChanged);
        assert_eq!(session.status, SessionStatus::Pending);
        assert!(session.host_id.is_unassigned());
        assert_eq!(session.epoch, Epoch(2));
        assert_eq!(released.payload["from_host"], "runner-a");
        assert_eq!(released.payload["status"], "pending");
        assert_eq!(released.payload["reason"], "runner_lease_expired");
        assert_eq!(released.payload["new_epoch"], 2);

        // Stale delta from dead runner-a at epoch 1 must be rejected.
        let stale_err = session
            .append_delta(
                Epoch::INITIAL,
                DeltaKind::TurnDigest,
                "stale turn from runner-a",
                None,
                Value::Null,
                205,
            )
            .expect_err("dead host epoch must be fenced");
        assert_eq!(
            stale_err,
            SessionError::StaleEpoch {
                session_id: SessionId::new("sess-pool"),
                provided: 1,
                current: 2,
            }
        );

        // Runner B claims the released session at a strictly higher epoch.
        let claim_b = session
            .claim_by_host(HostId::new("runner-b"), 210)
            .expect("re-claim by runner-b succeeds");
        assert_eq!(claim_b.kind, DeltaKind::Migrated);
        assert_eq!(session.host_id, HostId::new("runner-b"));
        assert_eq!(session.status, SessionStatus::Active);
        assert!(session.epoch.value() > 1);
        assert_eq!(claim_b.epoch, session.epoch);
        assert_eq!(claim_b.payload["to_host"], "runner-b");
        assert_eq!(claim_b.payload["new_epoch"], session.epoch.value());

        // Runner B can write at its current epoch; runner A remains fenced.
        let b_delta = session
            .append_delta(
                session.epoch,
                DeltaKind::TurnDigest,
                "runner-b resumed",
                None,
                Value::Null,
                220,
            )
            .expect("runner-b write succeeds");
        assert_eq!(b_delta.epoch, session.epoch);

        // Terminated sessions reject claim and release.
        session.status = SessionStatus::Terminated;
        assert_eq!(
            session.claim_by_host(HostId::new("runner-c"), 230),
            Err(SessionError::Terminated(SessionId::new("sess-pool")))
        );
        assert_eq!(
            session.release_to_pool("cleanup", 231),
            Err(SessionError::Terminated(SessionId::new("sess-pool")))
        );
    }

    #[test]
    fn host_pin_blocks_other_hosts_and_force_migrates_active_session() {
        let mut pending = SessionState::new_pending(SessionId::new("sess-pin"), 100);
        let (migrated, delta) = pending
            .pin_to_host(HostId::new("host-a"), false, None, "gpu_required", 110)
            .expect("pin pending");
        assert!(!migrated);
        assert!(delta.is_some());
        assert_eq!(pending.pinned_host_id, Some(HostId::new("host-a")));

        // Wrong host cannot claim a pinned session.
        assert_eq!(
            pending.claim_by_host(HostId::new("host-b"), 120),
            Err(SessionError::PinnedToHost {
                session_id: SessionId::new("sess-pin"),
                pinned_host: HostId::new("host-a"),
                target_host: HostId::new("host-b"),
            })
        );

        // Pinned host claims cleanly.
        pending
            .claim_by_host(HostId::new("host-a"), 130)
            .expect("host-a claim succeeds");
        assert_eq!(pending.host_id, HostId::new("host-a"));
        assert_eq!(pending.epoch, Epoch(1));

        // Pinning an active session to another host without force_migrate fails cleanly.
        assert_eq!(
            pending.pin_to_host(HostId::new("host-b"), false, None, "move", 140),
            Err(SessionError::ActiveOnDifferentHost {
                session_id: SessionId::new("sess-pin"),
                current_host: HostId::new("host-a"),
                target_host: HostId::new("host-b"),
            })
        );

        // Passing force_migrate=true re-pins, advances epoch, and migrates immediately.
        let (migrated, mig_delta) = pending
            .pin_to_host(
                HostId::new("host-b"),
                true,
                Some("sha256-ckpt".to_string()),
                "operator_force_pin",
                150,
            )
            .expect("force pin migrates");
        assert!(migrated);
        assert_eq!(pending.host_id, HostId::new("host-b"));
        assert_eq!(pending.pinned_host_id, Some(HostId::new("host-b")));
        assert_eq!(pending.epoch, Epoch(2));
        assert_eq!(mig_delta.expect("delta").kind, DeltaKind::Migrated);

        // Unpin clears the pin and allows migration to another host.
        let unpin_delta = pending.unpin(160).expect("unpin");
        assert!(unpin_delta.is_some());
        assert_eq!(pending.pinned_host_id, None);
        pending
            .migrate(HostId::new("host-c"), None, "floating", 170)
            .expect("migrate after unpin");
        assert_eq!(pending.host_id, HostId::new("host-c"));
    }
}
