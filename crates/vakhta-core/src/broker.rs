use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::session::{HostId, SessionId};

/// Execution trust level for capability requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustMode {
    Trusted,
    Untrusted,
}

impl TrustMode {
    /// Return the more restrictive of two trust modes.
    #[must_use]
    pub const fn most_restrictive(self, other: Self) -> Self {
        match (self, other) {
            (Self::Untrusted, _) | (_, Self::Untrusted) => Self::Untrusted,
            (Self::Trusted, Self::Trusted) => Self::Trusted,
        }
    }
}

/// Scope at which a trust mode override applies.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "scope", content = "target", rename_all = "snake_case")]
pub enum TrustScope {
    Global,
    Host(HostId),
    Session(SessionId),
}

/// Scoped trust policy where the most restrictive applicable scope wins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustPolicy {
    pub global: TrustMode,
    #[serde(default)]
    pub hosts: BTreeMap<HostId, TrustMode>,
    #[serde(default)]
    pub sessions: BTreeMap<SessionId, TrustMode>,
}

impl Default for TrustPolicy {
    fn default() -> Self {
        Self {
            global: TrustMode::Trusted,
            hosts: BTreeMap::new(),
            sessions: BTreeMap::new(),
        }
    }
}

impl TrustPolicy {
    /// Set a trust mode override at the specified scope.
    pub fn set(&mut self, scope: TrustScope, mode: TrustMode) {
        match scope {
            TrustScope::Global => self.global = mode,
            TrustScope::Host(host) => {
                self.hosts.insert(host, mode);
            }
            TrustScope::Session(session) => {
                self.sessions.insert(session, mode);
            }
        }
    }

    /// Resolve the effective trust mode for `(host, session)`.
    ///
    /// The most restrictive setting across global, host, and session scopes wins.
    #[must_use]
    pub fn effective_mode(&self, host: &HostId, session: &SessionId) -> TrustMode {
        let mut mode = self.global;
        if let Some(host_mode) = self.hosts.get(host) {
            mode = mode.most_restrictive(*host_mode);
        }
        if let Some(session_mode) = self.sessions.get(session) {
            mode = mode.most_restrictive(*session_mode);
        }
        mode
    }
}

/// Brokered capability requested by an agent session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    GitRead,
    GitPush,
    ProvisionCompute,
    NixBuild,
    LlmCompletion,
    DbQuery,
    CertSign,
    EphemeralLeaseFallback,
    McpToolCall,
    TailscaleLease,
    ProdAuditRead,
}

impl Capability {
    /// Return true if this capability always requires human approval even in `Trusted` mode.
    #[must_use]
    pub const fn always_requires_approval(self) -> bool {
        matches!(self, Self::ProvisionCompute | Self::EphemeralLeaseFallback)
    }

    /// Default lease lifetime in milliseconds when granted.
    #[must_use]
    pub const fn default_lease_ttl_ms(self) -> u64 {
        match self {
            Self::GitRead | Self::LlmCompletion | Self::DbQuery | Self::CertSign => 5 * 60 * 1000,
            Self::NixBuild | Self::ProdAuditRead => 15 * 60 * 1000,
            Self::TailscaleLease => 30 * 60 * 1000,
            Self::GitPush | Self::McpToolCall => 2 * 60 * 1000,
            Self::ProvisionCompute | Self::EphemeralLeaseFallback => 60 * 1000,
        }
    }
}

/// Request submitted to the OpenBao capability broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityRequest {
    pub request_id: String,
    pub deployment: String,
    pub host_id: HostId,
    pub session_id: SessionId,
    pub capability: Capability,
    pub resource: String,
    pub justification: String,
    #[serde(default)]
    pub estimated_cost_units: u64,
    pub timestamp_ms: u64,
}

/// Per-session and global cost-unit budget ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetLedger {
    pub global_limit: u64,
    pub global_spent: u64,
    pub default_session_limit: u64,
    #[serde(default)]
    pub session_limits: BTreeMap<SessionId, u64>,
    #[serde(default)]
    pub session_spent: BTreeMap<SessionId, u64>,
}

impl Default for BudgetLedger {
    fn default() -> Self {
        Self {
            global_limit: 100_000,
            global_spent: 0,
            default_session_limit: 10_000,
            session_limits: BTreeMap::new(),
            session_spent: BTreeMap::new(),
        }
    }
}

impl BudgetLedger {
    /// Check if `cost` fits within both session and global limits.
    pub fn check(&self, session: &SessionId, cost: u64) -> Result<(), String> {
        let session_limit = self
            .session_limits
            .get(session)
            .copied()
            .unwrap_or(self.default_session_limit);
        let session_used = self.session_spent.get(session).copied().unwrap_or(0);
        if session_used.saturating_add(cost) > session_limit {
            return Err(format!(
                "session budget exceeded: used {session_used} + {cost} > limit {session_limit}"
            ));
        }
        if self.global_spent.saturating_add(cost) > self.global_limit {
            return Err(format!(
                "global budget exceeded: used {} + {cost} > limit {}",
                self.global_spent, self.global_limit
            ));
        }
        Ok(())
    }

    /// Charge `cost` to both the session and global ledgers.
    pub fn charge(&mut self, session: &SessionId, cost: u64) -> Result<(), String> {
        self.check(session, cost)?;
        self.global_spent = self.global_spent.saturating_add(cost);
        let entry = self.session_spent.entry(session.clone()).or_insert(0);
        *entry = entry.saturating_add(cost);
        Ok(())
    }
}

/// Resolution status of a human approval request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved {
        actor: String,
        timestamp_ms: u64,
        lease_id: String,
        expires_at_ms: u64,
    },
    Rejected {
        actor: String,
        reason: String,
        timestamp_ms: u64,
    },
}

/// Pending or resolved approval bound to a Restate awakeable handle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub approval_id: String,
    pub awakeable_id: String,
    pub request: CapabilityRequest,
    pub effective_trust_mode: TrustMode,
    pub status: ApprovalStatus,
    pub created_at_ms: u64,
}

/// Outcome of evaluating a capability request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum BrokerDecision {
    Allow {
        lease_id: String,
        expires_at_ms: u64,
    },
    RequireApproval(Box<ApprovalRequest>),
    Deny {
        reason: String,
    },
}

/// Immutable audit record emitted for every broker decision and approval resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub deployment: String,
    pub host: HostId,
    pub session: SessionId,
    pub capability: Capability,
    pub resource: String,
    pub justification: String,
    pub trust_mode: TrustMode,
    pub decision: String,
    pub timestamp_ms: u64,
}

/// Errors returned by capability broker operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum BrokerError {
    #[error("approval request {0} not found")]
    ApprovalNotFound(String),
    #[error("approval request {0} is already resolved")]
    AlreadyResolved(String),
}

/// Stateful OpenBao capability broker policy engine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityBroker {
    pub trust_policy: TrustPolicy,
    pub budget: BudgetLedger,
    pub approval_cost_threshold: u64,
    pub next_sequence: u64,
    #[serde(default)]
    pub approvals: BTreeMap<String, ApprovalRequest>,
    #[serde(default)]
    pub audit_log: Vec<AuditEntry>,
}

impl CapabilityBroker {
    #[must_use]
    pub fn new(budget: BudgetLedger, approval_cost_threshold: u64) -> Self {
        Self {
            trust_policy: TrustPolicy::default(),
            budget,
            approval_cost_threshold,
            next_sequence: 1,
            approvals: BTreeMap::new(),
            audit_log: Vec::new(),
        }
    }

    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_sequence.max(1);
        self.next_sequence = seq.saturating_add(1);
        seq
    }

    /// Record a control-plane audit entry directly in the immutable audit log.
    pub fn record_audit(
        &mut self,
        request: &CapabilityRequest,
        trust_mode: TrustMode,
        decision: impl Into<String>,
        timestamp_ms: u64,
    ) {
        self.push_audit(request, trust_mode, decision.into(), timestamp_ms);
    }

    fn push_audit(
        &mut self,
        request: &CapabilityRequest,
        trust_mode: TrustMode,
        decision: String,
        timestamp_ms: u64,
    ) {
        let seq = self.alloc_seq();
        self.audit_log.push(AuditEntry {
            seq,
            deployment: request.deployment.clone(),
            host: request.host_id.clone(),
            session: request.session_id.clone(),
            capability: request.capability,
            resource: request.resource.clone(),
            justification: request.justification.clone(),
            trust_mode,
            decision,
            timestamp_ms,
        });
    }

    /// Evaluate a capability request against trust policy, justification, and budgets.
    pub fn evaluate(&mut self, request: CapabilityRequest) -> BrokerDecision {
        let trust_mode = self
            .trust_policy
            .effective_mode(&request.host_id, &request.session_id);

        if request.justification.trim().is_empty() {
            let reason = "explicit justification is required".to_string();
            self.push_audit(
                &request,
                trust_mode,
                format!("deny: {reason}"),
                request.timestamp_ms,
            );
            return BrokerDecision::Deny { reason };
        }

        if let Err(reason) = self
            .budget
            .check(&request.session_id, request.estimated_cost_units)
        {
            self.push_audit(
                &request,
                trust_mode,
                format!("deny: {reason}"),
                request.timestamp_ms,
            );
            return BrokerDecision::Deny { reason };
        }

        let requires_approval = trust_mode == TrustMode::Untrusted
            || request.capability.always_requires_approval()
            || (self.approval_cost_threshold > 0
                && request.estimated_cost_units > self.approval_cost_threshold);

        if requires_approval {
            let id_num = self.alloc_seq();
            let approval_id = format!("apr-{id_num:06}");
            let awakeable_id = format!("restate-awk-{id_num:06}");
            let approval = ApprovalRequest {
                approval_id: approval_id.clone(),
                awakeable_id: awakeable_id.clone(),
                request: request.clone(),
                effective_trust_mode: trust_mode,
                status: ApprovalStatus::Pending,
                created_at_ms: request.timestamp_ms,
            };
            self.approvals.insert(approval_id.clone(), approval.clone());
            self.push_audit(
                &request,
                trust_mode,
                format!("require_approval:{approval_id}:{awakeable_id}"),
                request.timestamp_ms,
            );
            return BrokerDecision::RequireApproval(Box::new(approval));
        }

        let _ = self
            .budget
            .charge(&request.session_id, request.estimated_cost_units);
        let lease_seq = self.alloc_seq();
        let lease_id = format!("openbao-lease-{lease_seq:06}");
        let expires_at_ms = request
            .timestamp_ms
            .saturating_add(request.capability.default_lease_ttl_ms());

        self.push_audit(
            &request,
            trust_mode,
            format!("allow:{lease_id}"),
            request.timestamp_ms,
        );
        BrokerDecision::Allow {
            lease_id,
            expires_at_ms,
        }
    }

    /// Resolve a pending approval request and record the outcome in the immutable audit log.
    pub fn resolve_approval(
        &mut self,
        approval_id: &str,
        approved: bool,
        actor: impl Into<String>,
        reason: Option<String>,
        timestamp_ms: u64,
    ) -> Result<ApprovalRequest, BrokerError> {
        let existing = self
            .approvals
            .get(approval_id)
            .cloned()
            .ok_or_else(|| BrokerError::ApprovalNotFound(approval_id.to_string()))?;

        if existing.status != ApprovalStatus::Pending {
            return Err(BrokerError::AlreadyResolved(approval_id.to_string()));
        }

        let actor_name = actor.into();
        let mut updated = existing.clone();

        let audit_label = if approved {
            if let Err(budget_err) = self.budget.charge(
                &existing.request.session_id,
                existing.request.estimated_cost_units,
            ) {
                updated.status = ApprovalStatus::Rejected {
                    actor: actor_name,
                    reason: budget_err.clone(),
                    timestamp_ms,
                };
                format!("approval_rejected:{approval_id}:{budget_err}")
            } else {
                let lease_seq = self.alloc_seq();
                let lease_id = format!("openbao-lease-{lease_seq:06}");
                let expires_at_ms =
                    timestamp_ms.saturating_add(existing.request.capability.default_lease_ttl_ms());
                updated.status = ApprovalStatus::Approved {
                    actor: actor_name.clone(),
                    timestamp_ms,
                    lease_id: lease_id.clone(),
                    expires_at_ms,
                };
                format!("approval_granted:{approval_id}:{lease_id}:by={actor_name}")
            }
        } else {
            let reject_reason = reason.unwrap_or_else(|| "rejected by operator".to_string());
            updated.status = ApprovalStatus::Rejected {
                actor: actor_name.clone(),
                reason: reject_reason.clone(),
                timestamp_ms,
            };
            format!("approval_rejected:{approval_id}:by={actor_name}:{reject_reason}")
        };

        self.approvals
            .insert(approval_id.to_string(), updated.clone());
        self.push_audit(
            &existing.request,
            existing.effective_trust_mode,
            audit_label,
            timestamp_ms,
        );
        Ok(updated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_request(cap: Capability, justification: &str, cost: u64) -> CapabilityRequest {
        CapabilityRequest {
            request_id: "req-1".to_string(),
            deployment: "prod-us".to_string(),
            host_id: HostId::new("host-1"),
            session_id: SessionId::new("sess-1"),
            capability: cap,
            resource: "repo/vakhta".to_string(),
            justification: justification.to_string(),
            estimated_cost_units: cost,
            timestamp_ms: 1_000,
        }
    }

    #[test]
    fn most_restrictive_trust_scope_wins() {
        let mut policy = TrustPolicy::default();
        policy.set(TrustScope::Global, TrustMode::Trusted);
        policy.set(
            TrustScope::Host(HostId::new("host-1")),
            TrustMode::Untrusted,
        );
        policy.set(
            TrustScope::Session(SessionId::new("sess-1")),
            TrustMode::Trusted,
        );

        assert_eq!(
            policy.effective_mode(&HostId::new("host-1"), &SessionId::new("sess-1")),
            TrustMode::Untrusted
        );
        assert_eq!(
            policy.effective_mode(&HostId::new("host-2"), &SessionId::new("sess-1")),
            TrustMode::Trusted
        );
    }

    #[test]
    fn empty_justification_is_denied_and_audited() {
        let mut broker = CapabilityBroker::new(BudgetLedger::default(), 5_000);
        let decision = broker.evaluate(sample_request(Capability::GitRead, "   ", 10));
        assert!(matches!(decision, BrokerDecision::Deny { .. }));
        assert_eq!(broker.audit_log.len(), 1);
    }

    #[test]
    fn untrusted_mode_forces_approval_and_charges_budget_on_grant() {
        let mut broker = CapabilityBroker::new(BudgetLedger::default(), 5_000);
        broker.trust_policy.set(
            TrustScope::Session(SessionId::new("sess-1")),
            TrustMode::Untrusted,
        );

        let decision = broker.evaluate(sample_request(
            Capability::GitPush,
            "push verified patch",
            250,
        ));
        let approval = match decision {
            BrokerDecision::RequireApproval(req) => req,
            other => panic!("expected approval requirement, got {other:?}"),
        };
        assert_eq!(broker.budget.global_spent, 0);

        let resolved = broker
            .resolve_approval(&approval.approval_id, true, "admin", None, 2_000)
            .expect("approval resolves");
        assert!(matches!(resolved.status, ApprovalStatus::Approved { .. }));
        assert_eq!(broker.budget.global_spent, 250);
        assert_eq!(broker.audit_log.len(), 2);
    }

    #[test]
    fn budget_limit_denies_excessive_request() {
        let budget = BudgetLedger {
            global_limit: 500,
            default_session_limit: 300,
            ..BudgetLedger::default()
        };
        let mut broker = CapabilityBroker::new(budget, 5_000);
        let decision = broker.evaluate(sample_request(
            Capability::LlmCompletion,
            "run synthesis",
            301,
        ));
        assert!(matches!(decision, BrokerDecision::Deny { .. }));
    }
}
