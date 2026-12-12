use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::session::{HostId, SessionId};

/// Default TTL for direct builder or audit SSH leases (30 minutes).
pub const DEFAULT_COMPUTE_LEASE_TTL_MS: u64 = 30 * 60 * 1000;

/// Maximum permitted TTL for direct builder or audit leases (4 hours).
pub const MAX_COMPUTE_LEASE_TTL_MS: u64 = 4 * 60 * 60 * 1000;

/// Tier of a brokered compute or audit target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComputeLeaseTier {
    /// Tier 0: Owned Mycelium Nebula hosts trusting OpenBao SSH CA.
    Mycelium,
    /// Tier 1: Shared Tailscale builders reached via ephemeral auth key + scoped ACL.
    Tailscale,
    /// Tier 2: Metered nixbuild.net remote Nix builder gated by budget.
    Nixbuild,
    /// Tier 3: Ephemeral cloud compute (GCE Confidential VM / exe.dev).
    Cloud,
    /// Dedicated read-only or escalated production audit target (e.g. k8s.neocache.io).
    ProdAudit,
}

impl ComputeLeaseTier {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mycelium => "mycelium",
            Self::Tailscale => "tailscale",
            Self::Nixbuild => "nixbuild",
            Self::Cloud => "cloud",
            Self::ProdAudit => "prod_audit",
        }
    }
}

/// Registered preexisting builder or audit target advertised by `vakhta_list_compute`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeTargetDescriptor {
    pub target_id: String,
    pub tier: ComputeLeaseTier,
    pub endpoint: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    pub arch: String,
    pub default_principal: String,
    #[serde(default)]
    pub allowed_principals: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_pubkey: Option<String>,
    #[serde(default)]
    pub nix_features: Vec<String>,
    #[serde(default = "default_max_jobs")]
    pub max_jobs: u16,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

const fn default_ssh_port() -> u16 {
    22
}

const fn default_max_jobs() -> u16 {
    4
}

const fn default_true() -> bool {
    true
}

/// Active or revoked direct-access compute lease minted by `vakhtad`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeLease {
    pub lease_id: String,
    pub session_id: SessionId,
    pub spawning_host_id: HostId,
    pub tier: ComputeLeaseTier,
    pub target_id: String,
    pub endpoint: String,
    pub port: u16,
    pub ssh_principal: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_cert_serial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nebula_overlay_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailscale_key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailscale_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailscale_acl_rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    pub justification: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoke_reason: Option<String>,
}

impl ComputeLease {
    #[must_use]
    pub fn is_active(&self, now_ms: u64) -> bool {
        self.revoked_at_ms.is_none() && now_ms < self.expires_at_ms
    }
}

/// Immutable audit event category for compute provisioning, overlays, SSH CA, and Tailscale ACLs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComputeAuditKind {
    TailscaleAuthKeyCreated,
    TailscaleAuthKeyRevoked,
    TailscaleDeviceDeleted,
    TailscaleAclRuleCreated,
    TailscaleAclRuleDestroyed,
    OpenBaoSshCertIssued,
    EphemeralNebulaCaCreated,
    EphemeralNebulaOverlayDestroyed,
    CloudProvisionRequested,
    CloudProvisionApproved,
    CloudInstanceBooted,
    CloudInstanceAttested,
    CloudInstanceDestroyed,
    ComputeLeaseGranted,
    ComputeLeaseRevoked,
    SessionArtifactStored,
}

/// Append-only audit entry recorded by `vakhtad` and protected by Cedar `AuditRead` authorization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeAuditEvent {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub kind: ComputeAuditKind,
    pub session_id: SessionId,
    pub actor: String,
    pub target_id: String,
    pub summary: String,
    #[serde(default)]
    pub details: serde_json::Value,
}

/// Kind of durable session artifact stored in `vakhtad` CAS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    AuditReport,
    GitPatch,
    GitBundle,
    BuildLog,
    Other,
}

/// Durable session artifact backed by `/v1/cas/<cas_digest>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionArtifact {
    pub artifact_id: String,
    pub session_id: SessionId,
    pub name: String,
    pub kind: ArtifactKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    pub cas_digest: String,
    pub blob_ref: String,
    pub bytes: u64,
    pub created_at_ms: u64,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

/// Errors returned by compute broker target/lease/artifact operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ComputeBrokerError {
    #[error("invalid compute broker request: {0}")]
    InvalidRequest(String),
    #[error("compute target '{0}' not found or disabled")]
    TargetNotFound(String),
    #[error("compute lease '{0}' not found")]
    LeaseNotFound(String),
    #[error("SSH principal '{principal}' is not permitted on target '{target_id}'")]
    DisallowedPrincipal {
        target_id: String,
        principal: String,
    },
    #[error("requested lease TTL {requested_ms}ms must be between 1ms and {max_ms}ms")]
    InvalidTtl { requested_ms: u64, max_ms: u64 },
}

/// Persisted state for compute target catalog, active direct-access leases, audit events, and CAS artifacts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeBrokerState {
    #[serde(default)]
    pub next_lease_seq: u64,
    #[serde(default)]
    pub next_audit_seq: u64,
    #[serde(default)]
    pub next_artifact_seq: u64,
    #[serde(default)]
    pub targets: BTreeMap<String, ComputeTargetDescriptor>,
    #[serde(default)]
    pub leases: BTreeMap<String, ComputeLease>,
    #[serde(default)]
    pub audit_events: Vec<ComputeAuditEvent>,
    #[serde(default)]
    pub artifacts: BTreeMap<String, SessionArtifact>,
    /// Sessions explicitly pre-authorized by an operator for Tailscale ACL-mutating leases.
    #[serde(default)]
    pub tailscale_preapproved_sessions: BTreeSet<SessionId>,
}

impl Default for ComputeBrokerState {
    fn default() -> Self {
        Self {
            next_lease_seq: 1,
            next_audit_seq: 1,
            next_artifact_seq: 1,
            targets: BTreeMap::new(),
            leases: BTreeMap::new(),
            audit_events: Vec::new(),
            artifacts: BTreeMap::new(),
            tailscale_preapproved_sessions: BTreeSet::new(),
        }
    }
}

impl ComputeBrokerState {
    fn alloc_lease_id(&mut self) -> String {
        let seq = self.next_lease_seq.max(1);
        self.next_lease_seq = seq.saturating_add(1);
        format!("cl-{seq:06}")
    }

    fn alloc_audit_seq(&mut self) -> u64 {
        let seq = self.next_audit_seq.max(1);
        self.next_audit_seq = seq.saturating_add(1);
        seq
    }

    fn alloc_artifact_id(&mut self) -> String {
        let seq = self.next_artifact_seq.max(1);
        self.next_artifact_seq = seq.saturating_add(1);
        format!("art-{seq:06}")
    }

    /// Register or update a preexisting compute or prod-audit target.
    pub fn upsert_target(
        &mut self,
        target: ComputeTargetDescriptor,
    ) -> Result<ComputeTargetDescriptor, ComputeBrokerError> {
        if target.target_id.trim().is_empty()
            || target.endpoint.trim().is_empty()
            || target.default_principal.trim().is_empty()
        {
            return Err(ComputeBrokerError::InvalidRequest(
                "target_id, endpoint, and default_principal are required".to_string(),
            ));
        }
        self.targets
            .insert(target.target_id.clone(), target.clone());
        Ok(target)
    }

    /// Return all enabled targets, optionally filtered by tier.
    #[must_use]
    pub fn list_targets(&self, tier: Option<ComputeLeaseTier>) -> Vec<ComputeTargetDescriptor> {
        self.targets
            .values()
            .filter(|t| t.enabled && tier.is_none_or(|wanted| t.tier == wanted))
            .cloned()
            .collect()
    }

    /// Look up an enabled target and verify whether `principal` is permitted.
    pub fn resolve_target_and_principal(
        &self,
        target_id: &str,
        requested_principal: Option<&str>,
    ) -> Result<(&ComputeTargetDescriptor, String), ComputeBrokerError> {
        let target = self
            .targets
            .get(target_id)
            .filter(|t| t.enabled)
            .ok_or_else(|| ComputeBrokerError::TargetNotFound(target_id.to_string()))?;

        let principal = requested_principal
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .unwrap_or(&target.default_principal)
            .to_string();

        let allowed = principal == target.default_principal
            || target.allowed_principals.iter().any(|p| p == &principal);
        if !allowed {
            return Err(ComputeBrokerError::DisallowedPrincipal {
                target_id: target.target_id.clone(),
                principal,
            });
        }
        Ok((target, principal))
    }

    /// Determine whether requesting `tier` + `principal` for `session_id` requires interactive
    /// human approval under the tiered policy matrix (ADR 0002):
    ///
    /// - `Mycelium`: auto-approve (audited).
    /// - `Nixbuild`: auto-approve within budget (caller also checks `BudgetLedger` + `NixBuildPolicy`).
    /// - `ProdAudit`: auto-approve for read-only principals (`neocache-audit`), ALWAYS require
    ///   approval for `root` or any non-audit principal.
    /// - `Tailscale`: require human approval unless `session_id` is in `tailscale_preapproved_sessions`.
    /// - `Cloud`: ALWAYS require human approval.
    #[must_use]
    pub fn requires_human_approval(
        &self,
        tier: ComputeLeaseTier,
        session_id: &SessionId,
        principal: &str,
    ) -> bool {
        match tier {
            ComputeLeaseTier::Mycelium | ComputeLeaseTier::Nixbuild => false,
            ComputeLeaseTier::ProdAudit => principal != "neocache-audit",
            ComputeLeaseTier::Tailscale => {
                !self.tailscale_preapproved_sessions.contains(session_id)
            }
            ComputeLeaseTier::Cloud => true,
        }
    }

    /// Validate a requested lease TTL against policy bounds.
    pub fn resolve_lease_ttl_ms(requested_ms: Option<u64>) -> Result<u64, ComputeBrokerError> {
        let ttl = requested_ms.unwrap_or(DEFAULT_COMPUTE_LEASE_TTL_MS);
        if ttl == 0 || ttl > MAX_COMPUTE_LEASE_TTL_MS {
            return Err(ComputeBrokerError::InvalidTtl {
                requested_ms: ttl,
                max_ms: MAX_COMPUTE_LEASE_TTL_MS,
            });
        }
        Ok(ttl)
    }

    /// Insert a newly granted direct-access compute lease.
    #[allow(clippy::too_many_arguments)]
    pub fn record_lease(
        &mut self,
        session_id: SessionId,
        spawning_host_id: HostId,
        tier: ComputeLeaseTier,
        target_id: String,
        endpoint: String,
        port: u16,
        ssh_principal: String,
        ssh_cert_serial: Option<String>,
        nebula_overlay_id: Option<String>,
        tailscale_key_id: Option<String>,
        tailscale_tag: Option<String>,
        tailscale_acl_rule_id: Option<String>,
        approval_id: Option<String>,
        justification: String,
        now_ms: u64,
        ttl_ms: u64,
    ) -> ComputeLease {
        let lease_id = self.alloc_lease_id();
        let lease = ComputeLease {
            lease_id: lease_id.clone(),
            session_id,
            spawning_host_id,
            tier,
            target_id,
            endpoint,
            port,
            ssh_principal,
            ssh_cert_serial,
            nebula_overlay_id,
            tailscale_key_id,
            tailscale_tag,
            tailscale_acl_rule_id,
            approval_id,
            justification,
            created_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(ttl_ms),
            revoked_at_ms: None,
            revoke_reason: None,
        };
        self.leases.insert(lease_id, lease.clone());
        lease
    }

    /// Revoke an active lease and record the revocation timestamp and reason.
    pub fn revoke_lease(
        &mut self,
        lease_id: &str,
        reason: impl Into<String>,
        now_ms: u64,
    ) -> Result<ComputeLease, ComputeBrokerError> {
        let lease = self
            .leases
            .get_mut(lease_id)
            .ok_or_else(|| ComputeBrokerError::LeaseNotFound(lease_id.to_string()))?;
        if lease.revoked_at_ms.is_none() {
            lease.revoked_at_ms = Some(now_ms);
            lease.revoke_reason = Some(reason.into());
        }
        Ok(lease.clone())
    }

    /// Return all non-revoked leases whose TTL has elapsed at `now_ms`.
    #[must_use]
    pub fn expired_unrevoked_leases(&self, now_ms: u64) -> Vec<ComputeLease> {
        self.leases
            .values()
            .filter(|l| l.revoked_at_ms.is_none() && now_ms >= l.expires_at_ms)
            .cloned()
            .collect()
    }

    /// Return all non-revoked leases belonging to `session_id`.
    #[must_use]
    pub fn active_leases_for_session(
        &self,
        session_id: &SessionId,
        now_ms: u64,
    ) -> Vec<ComputeLease> {
        self.leases
            .values()
            .filter(|l| &l.session_id == session_id && l.is_active(now_ms))
            .cloned()
            .collect()
    }

    /// Append an immutable compute audit event.
    #[allow(clippy::too_many_arguments)]
    pub fn push_audit(
        &mut self,
        kind: ComputeAuditKind,
        session_id: SessionId,
        actor: impl Into<String>,
        target_id: impl Into<String>,
        summary: impl Into<String>,
        details: serde_json::Value,
        timestamp_ms: u64,
    ) -> ComputeAuditEvent {
        let seq = self.alloc_audit_seq();
        let ev = ComputeAuditEvent {
            seq,
            timestamp_ms,
            kind,
            session_id,
            actor: actor.into(),
            target_id: target_id.into(),
            summary: summary.into(),
            details,
        };
        self.audit_events.push(ev.clone());
        ev
    }

    /// Record a durable session artifact pointing to a `/v1/cas/<digest>` blob.
    #[allow(clippy::too_many_arguments)]
    pub fn record_artifact(
        &mut self,
        session_id: SessionId,
        name: String,
        kind: ArtifactKind,
        repo: Option<String>,
        cas_digest: String,
        bytes: u64,
        metadata: BTreeMap<String, String>,
        created_at_ms: u64,
    ) -> SessionArtifact {
        let artifact_id = self.alloc_artifact_id();
        let blob_ref = format!("blob:sha256:{cas_digest}");
        let art = SessionArtifact {
            artifact_id: artifact_id.clone(),
            session_id,
            name,
            kind,
            repo,
            cas_digest,
            blob_ref,
            bytes,
            created_at_ms,
            metadata,
        };
        self.artifacts.insert(artifact_id, art.clone());
        art
    }

    /// List durable session artifacts for `session_id` in deterministic ID order.
    #[must_use]
    pub fn list_artifacts_for_session(&self, session_id: &SessionId) -> Vec<SessionArtifact> {
        self.artifacts
            .values()
            .filter(|a| &a.session_id == session_id)
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiered_approval_policy_matches_adr_0002() {
        let mut state = ComputeBrokerState::default();
        let sid = SessionId::new("sess-neocache-1");

        // Tier 0 Mycelium and Tier 2 Nixbuild auto-approve (budget/policy checked separately).
        assert!(!state.requires_human_approval(ComputeLeaseTier::Mycelium, &sid, "vakhta-builder"));
        assert!(!state.requires_human_approval(ComputeLeaseTier::Nixbuild, &sid, "root"));

        // ProdAudit auto-approves read-only neocache-audit, requires approval for root.
        assert!(!state.requires_human_approval(
            ComputeLeaseTier::ProdAudit,
            &sid,
            "neocache-audit"
        ));
        assert!(state.requires_human_approval(ComputeLeaseTier::ProdAudit, &sid, "root"));

        // Tailscale requires approval until session is explicitly pre-authorized.
        assert!(state.requires_human_approval(ComputeLeaseTier::Tailscale, &sid, "john"));
        state.tailscale_preapproved_sessions.insert(sid.clone());
        assert!(!state.requires_human_approval(ComputeLeaseTier::Tailscale, &sid, "john"));

        // Cloud always requires approval.
        assert!(state.requires_human_approval(ComputeLeaseTier::Cloud, &sid, "vakhta-builder"));
    }

    #[test]
    fn target_principal_validation_lease_lifecycle_and_audit() {
        let mut state = ComputeBrokerState::default();
        state
            .upsert_target(ComputeTargetDescriptor {
                target_id: "k8s-neocache".to_string(),
                tier: ComputeLeaseTier::ProdAudit,
                endpoint: "10.100.0.1".to_string(),
                port: 22,
                arch: "aarch64-linux".to_string(),
                default_principal: "neocache-audit".to_string(),
                allowed_principals: vec!["neocache-audit".to_string(), "root".to_string()],
                host_pubkey: None,
                nix_features: vec![],
                max_jobs: 1,
                enabled: true,
                description: "Production OCI Ampere node for neocache".to_string(),
                labels: BTreeMap::new(),
            })
            .expect("register target");

        let (t, p) = state
            .resolve_target_and_principal("k8s-neocache", None)
            .expect("default principal");
        assert_eq!(t.endpoint, "10.100.0.1");
        assert_eq!(p, "neocache-audit");

        assert!(matches!(
            state.resolve_target_and_principal("k8s-neocache", Some("admin")),
            Err(ComputeBrokerError::DisallowedPrincipal { .. })
        ));

        let sid = SessionId::new("sess-1");
        let lease = state.record_lease(
            sid.clone(),
            HostId::new("uz801-0"),
            ComputeLeaseTier::ProdAudit,
            "k8s-neocache".to_string(),
            "10.100.0.1".to_string(),
            22,
            "neocache-audit".to_string(),
            Some("ssh-serial-1".to_string()),
            None,
            None,
            None,
            None,
            None,
            "routine prod audit".to_string(),
            1_000,
            60_000,
        );
        assert!(lease.is_active(30_000));
        assert!(!lease.is_active(61_000));
        assert_eq!(state.expired_unrevoked_leases(61_000).len(), 1);

        let revoked = state
            .revoke_lease(&lease.lease_id, "session_ended", 40_000)
            .expect("revoke");
        assert!(!revoked.is_active(40_000));
        assert!(state.expired_unrevoked_leases(61_000).is_empty());

        let ev = state.push_audit(
            ComputeAuditKind::OpenBaoSshCertIssued,
            sid.clone(),
            "vakhtad",
            "k8s-neocache",
            "issued neocache-audit cert",
            serde_json::json!({"serial": "ssh-serial-1"}),
            1_000,
        );
        assert_eq!(ev.seq, 1);

        let art = state.record_artifact(
            sid.clone(),
            "report.md".to_string(),
            ArtifactKind::AuditReport,
            Some("git.sr.ht/~fuzzybear3965/neocache".to_string()),
            "a".repeat(64),
            1024,
            BTreeMap::new(),
            2_000,
        );
        assert_eq!(art.blob_ref, format!("blob:sha256:{}", "a".repeat(64)));
        assert_eq!(state.list_artifacts_for_session(&sid).len(), 1);
    }
}
