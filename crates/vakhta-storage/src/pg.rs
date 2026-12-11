use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::str::FromStr;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{Mutex, MutexGuard};
use tokio_postgres::{Client, Config, NoTls, Row};
use vakhta_core::broker::{
    ApprovalRequest, ApprovalStatus, AuditEntry, Capability, TrustMode, TrustPolicy, TrustScope,
};
use vakhta_core::classifier::{CorrectionExample, HumanOverrides, SessionClassification};
use vakhta_core::memory::{
    EvidenceEntry, EvidenceKey, FeedbackDimension, FeedbackKind, MemoryNote, MemoryQuery, NoteId,
    Opinion, Provenance, QuarantineStatus, RankedMemory, ReputationEvent, ReputationEventKey,
    Scope, Tombstone, TombstoneReason, cosine_similarity_unit, decay_evidence,
};
use vakhta_core::session::{
    DeltaKind, Epoch, HostId, SemanticDelta, SessionId, SessionState, SessionStatus, SteeringIntent,
};

use crate::cas::StorageError;
use crate::{
    MIGRATION_001_INIT, MIGRATION_002_HYBRID_RRF, MIGRATION_003_LLM_BUDGETS,
    MIGRATION_004_LLM_DYNAMIC_CONFIG, MIGRATION_005_LLM_OAUTH_TOKENS,
    MIGRATION_006_LLM_CREDENTIAL_ACCOUNT_FINGERPRINT, MIGRATION_007_MULTI_USER_AUTHZ,
    MIGRATION_008_SESSION_HOST_PIN, MIGRATION_009_SESSION_TAGS_AND_DEFAULT_SHARES,
    MIGRATION_010_HARDWARE_DEVICES,
};

/// Fixed embedding dimension stored in PostgreSQL `halfvec(384)` columns.
pub const EMBEDDING_DIM: usize = 384;

/// Default half-life (7 days) for Subjective Logic evidence decay in Postgres queries.
pub const DEFAULT_HALF_LIFE_MS: u64 = 7 * 24 * 60 * 60 * 1000;

/// Tunable parameters for two-branch Hybrid Weighted Reciprocal Rank Fusion (RRF).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct HybridRrfConfig {
    /// RRF smoothing constant (`60.0` by default).
    pub k: f64,
    /// Weight applied to the full-text `tsvector` branch (`1.2` by default).
    pub w_fts: f64,
    /// Weight applied to the `pgvector` HNSW branch (`1.0` by default).
    pub w_vec: f64,
    /// Per-branch candidate cap before `FULL OUTER JOIN` fusion (`100` by default).
    pub candidate_limit: i64,
    /// Evidence decay half-life in milliseconds for Subjective Logic scoring.
    pub half_life_ms: u64,
}

impl Default for HybridRrfConfig {
    fn default() -> Self {
        Self {
            k: 60.0,
            w_fts: 1.2,
            w_vec: 1.0,
            candidate_limit: 100,
            half_life_ms: DEFAULT_HALF_LIFE_MS,
        }
    }
}

/// Ranked turn digest hit returned by PostgreSQL full-text search.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TurnDigestSearchHit {
    pub delta: SemanticDelta,
    pub rank: f64,
}

/// Single LLM gateway request usage and estimated USD cost entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmUsageRecord {
    pub route_name: String,
    pub model_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub caller_spiffe_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_spiffe_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub billed_owner_spiffe_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split_agreement_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split_allocations_json: Option<Value>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub estimated_cost_usd: f64,
    pub http_status: u16,
    pub created_at_ms: u64,
}

/// Aggregated LLM usage and spend per `(route_name, model_id)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmUsageAggregate {
    pub route_name: String,
    pub model_id: String,
    pub requests: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub spent_usd: f64,
}

/// Aggregated LLM usage and spend per `(route_name, credential_id)`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmCredentialUsageAggregate {
    pub route_name: String,
    pub credential_id: String,
    pub requests: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub spent_usd: f64,
}

/// Dynamic provider configuration stored in PostgreSQL `llm_providers`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmProviderRecord {
    pub name: String,
    pub plugin_kind: String,
    pub upstream_base_url: String,
    pub enabled: bool,
    /// `"all"` (default: expose all discovered/enabled models) or `"selected"` (explicit allowlist).
    pub model_selection_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_requests: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_secs: Option<u64>,
    #[serde(default)]
    pub extra_headers: BTreeMap<String, String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

fn default_credential_scope() -> String {
    "personal".to_string()
}

/// Dynamic provider credential account stored in PostgreSQL `llm_provider_credentials`.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmCredentialRecord {
    pub id: String,
    pub provider_name: String,
    pub label: String,
    pub auth_kind: String,
    #[serde(default)]
    pub owner_spiffe_id: String,
    #[serde(default = "default_credential_scope")]
    pub scope: String,
    pub priority: i32,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openbao_mount: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openbao_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openbao_field: Option<String>,
    #[serde(default)]
    pub extra_headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_requests: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_secs: Option<u64>,
    pub cooldown_until_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at_ms: Option<u64>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl std::fmt::Debug for LlmCredentialRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LlmCredentialRecord")
            .field("id", &self.id)
            .field("provider_name", &self.provider_name)
            .field("label", &self.label)
            .field("auth_kind", &self.auth_kind)
            .field("priority", &self.priority)
            .field("enabled", &self.enabled)
            .field(
                "secret_value",
                &self.secret_value.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("expires_at_ms", &self.expires_at_ms)
            .field("account_fingerprint", &self.account_fingerprint)
            .field("openbao_mount", &self.openbao_mount)
            .field("openbao_path", &self.openbao_path)
            .field("openbao_field", &self.openbao_field)
            .field("budget_usd", &self.budget_usd)
            .field("max_requests", &self.max_requests)
            .field("cooldown_until_ms", &self.cooldown_until_ms)
            .finish()
    }
}

/// Discovered or configured model entry stored in PostgreSQL `llm_provider_models`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LlmProviderModelRecord {
    pub provider_name: String,
    pub model_id: String,
    pub tier: String,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_thinking: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_cost_per_mtok_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_cost_per_mtok_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_read_cost_per_mtok_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_requests: Option<u64>,
    pub discovered_at_ms: u64,
}

/// Registered principal identity and attributes stored in PostgreSQL `authz_principals`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthzPrincipalRecord {
    pub spiffe_id: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default)]
    pub attributes: BTreeMap<String, Value>,
    pub active: bool,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Operator-defined bundle of atomic permissions stored in PostgreSQL `authz_permission_bundles`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionBundleRecord {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub actions: Vec<String>,
    pub resource_selector: String,
    pub effect: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Atomic permission or bundle grant attached to a principal in PostgreSQL `authz_principal_grants`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrincipalGrantRecord {
    pub grant_id: String,
    pub principal_spiffe_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_name: Option<String>,
    pub resource_selector: String,
    pub effect: String,
    #[serde(default)]
    pub conditions: Value,
    pub granted_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at_ms: Option<u64>,
    pub created_at_ms: u64,
}

/// Dynamic Cedar policy stored in PostgreSQL `authz_cedar_policies`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CedarPolicyRecord {
    pub policy_id: String,
    #[serde(default)]
    pub description: String,
    pub cedar_src: String,
    pub enabled: bool,
    pub updated_by: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Consent-gated session share and billing agreement stored in PostgreSQL `session_shares`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionShareRecord {
    pub share_id: String,
    pub session_id: String,
    pub owner_spiffe_id: String,
    pub grantee_spiffe_id: String,
    /// `"read_only"` or `"collaborative"`.
    pub mode: String,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_brief: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_goal: Option<String>,
    /// `"none"`, `"entire_session_split"`, `"marginal_split"`, or `"per_turn_actor"`.
    pub billing_mode: String,
    /// Grantee share percentage (`0..=100`).
    pub grantee_cost_pct: u8,
    pub sunk_cost_usd_at_invite: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_turn_seq: Option<u64>,
    /// `"pending"`, `"accepted"`, `"declined"`, or `"revoked"`.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoke_reason: Option<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Tag-based default sharing rule stored in PostgreSQL `session_tag_share_rules`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagShareRuleRecord {
    pub rule_id: String,
    pub owner_spiffe_id: String,
    pub tag: String,
    pub grantee_spiffe_id: String,
    /// `"read_only"` or `"collaborative"`.
    pub mode: String,
    #[serde(default)]
    pub permissions: Vec<String>,
    /// `"none"`, `"entire_session_split"`, `"marginal_split"`, or `"per_turn_actor"`.
    pub billing_mode: String,
    /// Grantee share percentage (`0..=100`).
    pub grantee_cost_pct: u8,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Hardware-backed device identity (TPM 2.0, Android StrongBox/TEE, FIDO2/PIV) stored in `hardware_devices`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HardwareDeviceRecord {
    pub device_id: String,
    pub owner_spiffe_id: String,
    pub label: String,
    pub key_kind: String,
    pub algorithm: String,
    pub public_key_pem: String,
    pub public_key_fingerprint: String,
    #[serde(default)]
    pub attestation: Value,
    #[serde(default)]
    pub default_permissions: Vec<String>,
    pub max_cert_ttl_secs: u64,
    pub enabled: bool,
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at_ms: Option<u64>,
}

/// Runner ownership and isolation tier metadata stored in PostgreSQL `runner_registry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerRegistryRecord {
    pub host_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_spiffe_id: Option<String>,
    /// `"fleet"` or `"personal"`.
    pub tenancy: String,
    /// `"host_process"`, `"os_user"`, `"container"`, or `"microvm"`.
    pub isolation_tier: String,
    pub allow_collaborators: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_kind: Option<String>,
    pub updated_at_ms: u64,
}

/// Encode a dense `f32` embedding as a pgvector `halfvec(384)` text literal.
///
/// Vectors shorter than 384 dimensions are right-padded with zeros, which preserves exact cosine
/// distance while supporting compact test vectors alongside full 384-dimensional embeddings.
pub fn encode_halfvec(embedding: &[f32]) -> Result<Option<String>, StorageError> {
    if embedding.is_empty() {
        return Ok(None);
    }
    if embedding.len() > EMBEDDING_DIM {
        return Err(StorageError::InvalidEmbeddingDimension {
            len: embedding.len(),
            max: EMBEDDING_DIM,
        });
    }
    let mut out = String::with_capacity(EMBEDDING_DIM * 6);
    out.push('[');
    for idx in 0..EMBEDDING_DIM {
        if idx > 0 {
            out.push(',');
        }
        let val = embedding.get(idx).copied().unwrap_or(0.0);
        if !val.is_finite() {
            return Err(StorageError::Database(format!(
                "non-finite embedding value at index {idx}"
            )));
        }
        let _ = write!(out, "{val}");
    }
    out.push(']');
    Ok(Some(out))
}

fn pg_err(err: tokio_postgres::Error) -> StorageError {
    StorageError::Database(err.to_string())
}

fn to_i64(val: u64) -> Result<i64, StorageError> {
    i64::try_from(val).map_err(|_| StorageError::Database(format!("integer overflow: {val}")))
}

fn to_u64(val: i64) -> Result<u64, StorageError> {
    u64::try_from(val)
        .map_err(|_| StorageError::Database(format!("negative unsigned value: {val}")))
}

fn session_status_str(status: SessionStatus) -> &'static str {
    match status {
        SessionStatus::Pending => "pending",
        SessionStatus::Active => "active",
        SessionStatus::Idle => "idle",
        SessionStatus::Migrating => "migrating",
        SessionStatus::Suspended => "suspended",
        SessionStatus::Terminated => "terminated",
        SessionStatus::Failed => "failed",
    }
}

fn parse_session_status(raw: &str) -> Result<SessionStatus, StorageError> {
    match raw {
        "pending" => Ok(SessionStatus::Pending),
        "active" => Ok(SessionStatus::Active),
        "idle" => Ok(SessionStatus::Idle),
        "migrating" => Ok(SessionStatus::Migrating),
        "suspended" => Ok(SessionStatus::Suspended),
        "terminated" => Ok(SessionStatus::Terminated),
        "failed" => Ok(SessionStatus::Failed),
        other => Err(StorageError::Database(format!(
            "unknown session status: {other}"
        ))),
    }
}

fn delta_kind_str(kind: DeltaKind) -> &'static str {
    match kind {
        DeltaKind::TurnDigest => "turn_digest",
        DeltaKind::ToolCall => "tool_call",
        DeltaKind::ToolResult => "tool_result",
        DeltaKind::SteeringApplied => "steering_applied",
        DeltaKind::StatusChanged => "status_changed",
        DeltaKind::Migrated => "migrated",
        DeltaKind::ArtifactStored => "artifact_stored",
    }
}

fn parse_delta_kind(raw: &str) -> Result<DeltaKind, StorageError> {
    match raw {
        "turn_digest" => Ok(DeltaKind::TurnDigest),
        "tool_call" => Ok(DeltaKind::ToolCall),
        "tool_result" => Ok(DeltaKind::ToolResult),
        "steering_applied" => Ok(DeltaKind::SteeringApplied),
        "status_changed" => Ok(DeltaKind::StatusChanged),
        "migrated" => Ok(DeltaKind::Migrated),
        "artifact_stored" => Ok(DeltaKind::ArtifactStored),
        other => Err(StorageError::Database(format!(
            "unknown delta kind: {other}"
        ))),
    }
}

fn scope_parts(scope: &Scope) -> (&'static str, Option<&str>) {
    match scope {
        Scope::Global => ("global", None),
        Scope::Project(target) => ("project", Some(target.as_str())),
        Scope::TaskGroup(target) => ("task_group", Some(target.as_str())),
    }
}

fn parse_scope(kind: &str, target: Option<String>) -> Result<Scope, StorageError> {
    match kind {
        "global" => Ok(Scope::Global),
        "project" => Ok(Scope::Project(target.unwrap_or_default())),
        "task_group" => Ok(Scope::TaskGroup(target.unwrap_or_default())),
        other => Err(StorageError::Database(format!(
            "unknown memory scope kind: {other}"
        ))),
    }
}

fn provenance_str(prov: Provenance) -> &'static str {
    match prov {
        Provenance::HumanAuthored => "human_authored",
        Provenance::VerifiedTool => "verified_tool",
        Provenance::TrustedAgent => "trusted_agent",
        Provenance::UntrustedSource => "untrusted_source",
        Provenance::UntrustedExternal => "untrusted_external",
    }
}

fn parse_provenance(raw: &str) -> Result<Provenance, StorageError> {
    match raw {
        "human_authored" => Ok(Provenance::HumanAuthored),
        "verified_tool" => Ok(Provenance::VerifiedTool),
        "trusted_agent" => Ok(Provenance::TrustedAgent),
        "untrusted_source" => Ok(Provenance::UntrustedSource),
        "untrusted_external" => Ok(Provenance::UntrustedExternal),
        other => Err(StorageError::Database(format!(
            "unknown memory provenance: {other}"
        ))),
    }
}

fn quarantine_str(status: QuarantineStatus) -> &'static str {
    match status {
        QuarantineStatus::Clear => "clear",
        QuarantineStatus::Quarantined => "quarantined",
        QuarantineStatus::Tombstoned => "tombstoned",
    }
}

fn parse_quarantine(raw: &str) -> Result<QuarantineStatus, StorageError> {
    match raw {
        "clear" => Ok(QuarantineStatus::Clear),
        "quarantined" => Ok(QuarantineStatus::Quarantined),
        "tombstoned" => Ok(QuarantineStatus::Tombstoned),
        other => Err(StorageError::Database(format!(
            "unknown quarantine status: {other}"
        ))),
    }
}

fn tombstone_reason_str(reason: TombstoneReason) -> &'static str {
    match reason {
        TombstoneReason::Retracted => "retracted",
        TombstoneReason::AdminDangerous => "admin_dangerous",
    }
}

fn feedback_kind_str(kind: FeedbackKind) -> &'static str {
    match kind {
        FeedbackKind::Useful => "useful",
        FeedbackKind::Unhelpful => "unhelpful",
        FeedbackKind::VerifiedSafe => "verified_safe",
        FeedbackKind::Dangerous => "dangerous",
    }
}

fn parse_feedback_kind(raw: &str) -> Result<FeedbackKind, StorageError> {
    match raw {
        "useful" => Ok(FeedbackKind::Useful),
        "unhelpful" => Ok(FeedbackKind::Unhelpful),
        "verified_safe" => Ok(FeedbackKind::VerifiedSafe),
        "dangerous" => Ok(FeedbackKind::Dangerous),
        other => Err(StorageError::Database(format!(
            "unknown feedback kind: {other}"
        ))),
    }
}

fn trust_mode_str(mode: TrustMode) -> &'static str {
    match mode {
        TrustMode::Trusted => "trusted",
        TrustMode::Untrusted => "untrusted",
    }
}

fn parse_trust_mode(raw: &str) -> Result<TrustMode, StorageError> {
    match raw {
        "trusted" => Ok(TrustMode::Trusted),
        "untrusted" => Ok(TrustMode::Untrusted),
        other => Err(StorageError::Database(format!(
            "unknown trust mode: {other}"
        ))),
    }
}

fn trust_scope_parts(scope: &TrustScope) -> (&'static str, String) {
    match scope {
        TrustScope::Global => ("global", String::new()),
        TrustScope::Host(host) => ("host", host.as_str().to_string()),
        TrustScope::Session(sess) => ("session", sess.as_str().to_string()),
    }
}

fn capability_str(cap: Capability) -> &'static str {
    match cap {
        Capability::GitRead => "git_read",
        Capability::GitPush => "git_push",
        Capability::ProvisionCompute => "provision_compute",
        Capability::NixBuild => "nix_build",
        Capability::LlmCompletion => "llm_completion",
        Capability::DbQuery => "db_query",
        Capability::CertSign => "cert_sign",
        Capability::EphemeralLeaseFallback => "ephemeral_lease_fallback",
        Capability::McpToolCall => "mcp_tool_call",
        Capability::TailscaleLease => "tailscale_lease",
        Capability::ProdAuditRead => "prod_audit_read",
    }
}

fn parse_capability(raw: &str) -> Result<Capability, StorageError> {
    match raw {
        "git_read" => Ok(Capability::GitRead),
        "git_push" => Ok(Capability::GitPush),
        "provision_compute" => Ok(Capability::ProvisionCompute),
        "nix_build" => Ok(Capability::NixBuild),
        "llm_completion" => Ok(Capability::LlmCompletion),
        "db_query" => Ok(Capability::DbQuery),
        "cert_sign" => Ok(Capability::CertSign),
        "ephemeral_lease_fallback" => Ok(Capability::EphemeralLeaseFallback),
        "mcp_tool_call" => Ok(Capability::McpToolCall),
        "tailscale_lease" => Ok(Capability::TailscaleLease),
        "prod_audit_read" => Ok(Capability::ProdAuditRead),
        other => Err(StorageError::Database(format!(
            "unknown capability: {other}"
        ))),
    }
}

const HYBRID_RRF_CLEAR_SQL: &str = r#"
WITH
  fts_raw AS (
    SELECT
      m.hlc_ms,
      m.session_id,
      m.seq,
      ts_rank_cd(
        m.search_tsv,
        websearch_to_tsquery('simple', $1) || websearch_to_tsquery('english', $1)
      ) AS fts_rank
    FROM memory_notes m
    WHERE m.tombstone_reason IS NULL
      AND m.quarantine_status = 'clear'
      AND m.valid_from_ms <= $3
      AND (m.valid_until_ms IS NULL OR m.valid_until_ms > $3)
      AND (m.scope_kind = 'global' OR (m.scope_kind = $4 AND m.scope_target = $5))
      AND m.search_tsv @@ (websearch_to_tsquery('simple', $1) || websearch_to_tsquery('english', $1))
    ORDER BY fts_rank DESC, m.hlc_ms DESC, m.seq DESC
    LIMIT $6
  ),
  fts AS (
    SELECT hlc_ms, session_id, seq, ROW_NUMBER() OVER () AS r
    FROM fts_raw
  ),
  vec_raw AS (
    SELECT
      m.hlc_ms,
      m.session_id,
      m.seq,
      (1.0 - (m.embedding_vec <=> $2::text::halfvec(384)))::double precision AS vec_sim
    FROM memory_notes m
    WHERE m.tombstone_reason IS NULL
      AND m.quarantine_status = 'clear'
      AND m.embedding_vec IS NOT NULL
      AND m.valid_from_ms <= $3
      AND (m.valid_until_ms IS NULL OR m.valid_until_ms > $3)
      AND (m.scope_kind = 'global' OR (m.scope_kind = $4 AND m.scope_target = $5))
    ORDER BY m.embedding_vec <=> $2::text::halfvec(384) ASC
    LIMIT $6
  ),
  vec AS (
    SELECT hlc_ms, session_id, seq, vec_sim, ROW_NUMBER() OVER () AS r
    FROM vec_raw
  ),
  fused AS (
    SELECT
      COALESCE(fts.hlc_ms, vec.hlc_ms) AS hlc_ms,
      COALESCE(fts.session_id, vec.session_id) AS session_id,
      COALESCE(fts.seq, vec.seq) AS seq,
      (COALESCE($7::double precision / ($9::double precision + fts.r::double precision), 0.0)
       + COALESCE($8::double precision / ($9::double precision + vec.r::double precision), 0.0)) AS rrf_score,
      vec.vec_sim
    FROM fts
    FULL OUTER JOIN vec
      ON fts.hlc_ms = vec.hlc_ms
     AND fts.session_id = vec.session_id
     AND fts.seq = vec.seq
  )
SELECT
  m.hlc_ms, m.session_id, m.seq, m.author_session,
  m.scope_kind, m.scope_target, m.provenance, m.content,
  m.embedding, m.valid_from_ms, m.valid_until_ms,
  m.supersedes_hlc_ms, m.supersedes_session_id, m.supersedes_seq,
  m.summary_block_id, m.cas_digest, m.quarantine_status,
  fused.rrf_score,
  fused.vec_sim
FROM fused
JOIN memory_notes m
  ON m.hlc_ms = fused.hlc_ms
 AND m.session_id = fused.session_id
 AND m.seq = fused.seq
WHERE NOT EXISTS (
  SELECT 1 FROM memory_notes s
  WHERE s.tombstone_reason IS NULL
    AND s.quarantine_status = 'clear'
    AND s.supersedes_hlc_ms = m.hlc_ms
    AND s.supersedes_session_id = m.session_id
    AND s.supersedes_seq = m.seq
)
ORDER BY fused.rrf_score DESC
"#;

const HYBRID_RRF_INCLUDE_QUARANTINED_SQL: &str = r#"
WITH
  fts_raw AS (
    SELECT
      m.hlc_ms,
      m.session_id,
      m.seq,
      ts_rank_cd(
        m.search_tsv,
        websearch_to_tsquery('simple', $1) || websearch_to_tsquery('english', $1)
      ) AS fts_rank
    FROM memory_notes m
    WHERE m.tombstone_reason IS NULL
      AND m.quarantine_status <> 'tombstoned'
      AND m.valid_from_ms <= $3
      AND (m.valid_until_ms IS NULL OR m.valid_until_ms > $3)
      AND (m.scope_kind = 'global' OR (m.scope_kind = $4 AND m.scope_target = $5))
      AND m.search_tsv @@ (websearch_to_tsquery('simple', $1) || websearch_to_tsquery('english', $1))
    ORDER BY fts_rank DESC, m.hlc_ms DESC, m.seq DESC
    LIMIT $6
  ),
  fts AS (
    SELECT hlc_ms, session_id, seq, ROW_NUMBER() OVER () AS r
    FROM fts_raw
  ),
  vec_raw AS (
    SELECT
      m.hlc_ms,
      m.session_id,
      m.seq,
      (1.0 - (m.embedding_vec <=> $2::text::halfvec(384)))::double precision AS vec_sim
    FROM memory_notes m
    WHERE m.tombstone_reason IS NULL
      AND m.quarantine_status <> 'tombstoned'
      AND m.embedding_vec IS NOT NULL
      AND m.valid_from_ms <= $3
      AND (m.valid_until_ms IS NULL OR m.valid_until_ms > $3)
      AND (m.scope_kind = 'global' OR (m.scope_kind = $4 AND m.scope_target = $5))
    ORDER BY m.embedding_vec <=> $2::text::halfvec(384) ASC
    LIMIT $6
  ),
  vec AS (
    SELECT hlc_ms, session_id, seq, vec_sim, ROW_NUMBER() OVER () AS r
    FROM vec_raw
  ),
  fused AS (
    SELECT
      COALESCE(fts.hlc_ms, vec.hlc_ms) AS hlc_ms,
      COALESCE(fts.session_id, vec.session_id) AS session_id,
      COALESCE(fts.seq, vec.seq) AS seq,
      (COALESCE($7::double precision / ($9::double precision + fts.r::double precision), 0.0)
       + COALESCE($8::double precision / ($9::double precision + vec.r::double precision), 0.0)) AS rrf_score,
      vec.vec_sim
    FROM fts
    FULL OUTER JOIN vec
      ON fts.hlc_ms = vec.hlc_ms
     AND fts.session_id = vec.session_id
     AND fts.seq = vec.seq
  )
SELECT
  m.hlc_ms, m.session_id, m.seq, m.author_session,
  m.scope_kind, m.scope_target, m.provenance, m.content,
  m.embedding, m.valid_from_ms, m.valid_until_ms,
  m.supersedes_hlc_ms, m.supersedes_session_id, m.supersedes_seq,
  m.summary_block_id, m.cas_digest, m.quarantine_status,
  fused.rrf_score,
  fused.vec_sim
FROM fused
JOIN memory_notes m
  ON m.hlc_ms = fused.hlc_ms
 AND m.session_id = fused.session_id
 AND m.seq = fused.seq
WHERE NOT EXISTS (
  SELECT 1 FROM memory_notes s
  WHERE s.tombstone_reason IS NULL
    AND s.quarantine_status = 'clear'
    AND s.supersedes_hlc_ms = m.hlc_ms
    AND s.supersedes_session_id = m.session_id
    AND s.supersedes_seq = m.seq
)
ORDER BY fused.rrf_score DESC
"#;

const FTS_ONLY_CLEAR_SQL: &str = r#"
WITH
  fts_raw AS (
    SELECT
      m.hlc_ms,
      m.session_id,
      m.seq,
      ts_rank_cd(
        m.search_tsv,
        websearch_to_tsquery('simple', $1) || websearch_to_tsquery('english', $1)
      ) AS fts_rank
    FROM memory_notes m
    WHERE m.tombstone_reason IS NULL
      AND m.quarantine_status = 'clear'
      AND m.valid_from_ms <= $2
      AND (m.valid_until_ms IS NULL OR m.valid_until_ms > $2)
      AND (m.scope_kind = 'global' OR (m.scope_kind = $3 AND m.scope_target = $4))
      AND m.search_tsv @@ (websearch_to_tsquery('simple', $1) || websearch_to_tsquery('english', $1))
    ORDER BY fts_rank DESC, m.hlc_ms DESC, m.seq DESC
    LIMIT $5
  ),
  fts AS (
    SELECT hlc_ms, session_id, seq, ROW_NUMBER() OVER () AS r
    FROM fts_raw
  )
SELECT
  m.hlc_ms, m.session_id, m.seq, m.author_session,
  m.scope_kind, m.scope_target, m.provenance, m.content,
  m.embedding, m.valid_from_ms, m.valid_until_ms,
  m.supersedes_hlc_ms, m.supersedes_session_id, m.supersedes_seq,
  m.summary_block_id, m.cas_digest, m.quarantine_status,
  ($6::double precision / ($7::double precision + fts.r::double precision)) AS rrf_score,
  NULL::double precision AS vec_sim
FROM fts
JOIN memory_notes m
  ON m.hlc_ms = fts.hlc_ms
 AND m.session_id = fts.session_id
 AND m.seq = fts.seq
WHERE NOT EXISTS (
  SELECT 1 FROM memory_notes s
  WHERE s.tombstone_reason IS NULL
    AND s.quarantine_status = 'clear'
    AND s.supersedes_hlc_ms = m.hlc_ms
    AND s.supersedes_session_id = m.session_id
    AND s.supersedes_seq = m.seq
)
ORDER BY rrf_score DESC
"#;

const VEC_ONLY_CLEAR_SQL: &str = r#"
WITH
  vec_raw AS (
    SELECT
      m.hlc_ms,
      m.session_id,
      m.seq,
      (1.0 - (m.embedding_vec <=> $1::text::halfvec(384)))::double precision AS vec_sim
    FROM memory_notes m
    WHERE m.tombstone_reason IS NULL
      AND m.quarantine_status = 'clear'
      AND m.embedding_vec IS NOT NULL
      AND m.valid_from_ms <= $2
      AND (m.valid_until_ms IS NULL OR m.valid_until_ms > $2)
      AND (m.scope_kind = 'global' OR (m.scope_kind = $3 AND m.scope_target = $4))
    ORDER BY m.embedding_vec <=> $1::text::halfvec(384) ASC
    LIMIT $5
  ),
  vec AS (
    SELECT hlc_ms, session_id, seq, vec_sim, ROW_NUMBER() OVER () AS r
    FROM vec_raw
  )
SELECT
  m.hlc_ms, m.session_id, m.seq, m.author_session,
  m.scope_kind, m.scope_target, m.provenance, m.content,
  m.embedding, m.valid_from_ms, m.valid_until_ms,
  m.supersedes_hlc_ms, m.supersedes_session_id, m.supersedes_seq,
  m.summary_block_id, m.cas_digest, m.quarantine_status,
  ($6::double precision / ($7::double precision + vec.r::double precision)) AS rrf_score,
  vec.vec_sim
FROM vec
JOIN memory_notes m
  ON m.hlc_ms = vec.hlc_ms
 AND m.session_id = vec.session_id
 AND m.seq = vec.seq
WHERE NOT EXISTS (
  SELECT 1 FROM memory_notes s
  WHERE s.tombstone_reason IS NULL
    AND s.quarantine_status = 'clear'
    AND s.supersedes_hlc_ms = m.hlc_ms
    AND s.supersedes_session_id = m.session_id
    AND s.supersedes_seq = m.seq
)
ORDER BY rrf_score DESC
"#;

/// Authoritative PostgreSQL projection store supporting sessions, FTS turn digests, CRDT memory
/// with Hybrid Weighted RRF (`tsvector` + `pgvector` `halfvec(384)` HNSW), classifier records,
/// and capability broker persistence.
#[derive(Clone)]
pub struct PgProjectionStore {
    client: Arc<Mutex<Client>>,
}

impl std::fmt::Debug for PgProjectionStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgProjectionStore").finish_non_exhaustive()
    }
}

impl PgProjectionStore {
    /// Connect to PostgreSQL using a libpq DSN (`postgres://...` or `host=/tmp/... user=...`).
    pub async fn connect(dsn: &str) -> Result<Self, StorageError> {
        let cfg = Config::from_str(dsn).map_err(pg_err)?;
        let (client, connection) = cfg.connect(NoTls).await.map_err(pg_err)?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(Self {
            client: Arc::new(Mutex::new(client)),
        })
    }

    /// Lock the underlying `tokio_postgres::Client` for advanced diagnostics.
    pub async fn client(&self) -> MutexGuard<'_, Client> {
        self.client.lock().await
    }

    /// Run idempotent initial schema, hybrid RRF (`pgvector`), and LLM budget ledger migrations.
    pub async fn migrate(&self) -> Result<(), StorageError> {
        let client = self.client.lock().await;
        client
            .batch_execute(MIGRATION_001_INIT)
            .await
            .map_err(pg_err)?;
        client
            .batch_execute(MIGRATION_002_HYBRID_RRF)
            .await
            .map_err(pg_err)?;
        client
            .batch_execute(MIGRATION_003_LLM_BUDGETS)
            .await
            .map_err(pg_err)?;
        client
            .batch_execute(MIGRATION_004_LLM_DYNAMIC_CONFIG)
            .await
            .map_err(pg_err)?;
        client
            .batch_execute(MIGRATION_005_LLM_OAUTH_TOKENS)
            .await
            .map_err(pg_err)?;
        client
            .batch_execute(MIGRATION_006_LLM_CREDENTIAL_ACCOUNT_FINGERPRINT)
            .await
            .map_err(pg_err)?;
        client
            .batch_execute(MIGRATION_007_MULTI_USER_AUTHZ)
            .await
            .map_err(pg_err)?;
        client
            .batch_execute(MIGRATION_008_SESSION_HOST_PIN)
            .await
            .map_err(pg_err)?;
        client
            .batch_execute(MIGRATION_009_SESSION_TAGS_AND_DEFAULT_SHARES)
            .await
            .map_err(pg_err)?;
        client
            .batch_execute(MIGRATION_010_HARDWARE_DEVICES)
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    /// Insert or update a session row and its semantic affinity embedding.
    pub async fn upsert_session(
        &self,
        session: &SessionState,
        embedding: &[f32],
    ) -> Result<(), StorageError> {
        let emb_json = serde_json::to_value(embedding)?;
        let tags_json = serde_json::to_value(&session.tags)?;
        let parent_id = session.parent_session_id.as_ref().map(SessionId::as_str);
        let root_id = session.root_session_id.as_ref().map(SessionId::as_str);
        let pinned_host = session.pinned_host_id.as_ref().map(HostId::as_str);
        self.client
            .lock()
            .await
            .execute(
                r#"
                INSERT INTO sessions (
                    session_id, host_id, epoch, status, next_seq,
                    checkpoint_cas_digest, embedding, created_at_ms, updated_at_ms,
                    owner_spiffe_id, parent_session_id, root_session_id,
                    origin_owner_spiffe_id, halted_by_revocation, halted_reason,
                    pinned_host_id, tags
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
                ON CONFLICT (session_id) DO UPDATE SET
                    host_id = EXCLUDED.host_id,
                    epoch = EXCLUDED.epoch,
                    status = EXCLUDED.status,
                    next_seq = EXCLUDED.next_seq,
                    checkpoint_cas_digest = EXCLUDED.checkpoint_cas_digest,
                    embedding = CASE
                        WHEN jsonb_array_length(EXCLUDED.embedding) > 0 THEN EXCLUDED.embedding
                        ELSE sessions.embedding
                    END,
                    updated_at_ms = EXCLUDED.updated_at_ms,
                    owner_spiffe_id = CASE
                        WHEN EXCLUDED.owner_spiffe_id <> '' THEN EXCLUDED.owner_spiffe_id
                        ELSE sessions.owner_spiffe_id
                    END,
                    parent_session_id = COALESCE(EXCLUDED.parent_session_id, sessions.parent_session_id),
                    root_session_id = COALESCE(EXCLUDED.root_session_id, sessions.root_session_id),
                    origin_owner_spiffe_id = CASE
                        WHEN EXCLUDED.origin_owner_spiffe_id <> '' THEN EXCLUDED.origin_owner_spiffe_id
                        ELSE sessions.origin_owner_spiffe_id
                    END,
                    halted_by_revocation = EXCLUDED.halted_by_revocation,
                    halted_reason = EXCLUDED.halted_reason,
                    pinned_host_id = EXCLUDED.pinned_host_id,
                    tags = EXCLUDED.tags
                "#,
                &[
                    &session.session_id.as_str(),
                    &session.host_id.as_str(),
                    &to_i64(session.epoch.value())?,
                    &session_status_str(session.status),
                    &to_i64(session.next_seq)?,
                    &session.checkpoint_cas_digest,
                    &emb_json,
                    &to_i64(session.created_at_ms)?,
                    &to_i64(session.updated_at_ms)?,
                    &session.owner_spiffe_id,
                    &parent_id,
                    &root_id,
                    &session.origin_owner_spiffe_id,
                    &session.halted_by_revocation,
                    &session.halted_reason,
                    &pinned_host,
                    &tags_json,
                ],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    /// Delete a session row and cascade-delete its turn digests, steering intents, and tags.
    pub async fn delete_session(&self, session_id: &SessionId) -> Result<bool, StorageError> {
        let affected = self
            .client
            .lock()
            .await
            .execute(
                "DELETE FROM sessions WHERE session_id = $1",
                &[&session_id.as_str()],
            )
            .await
            .map_err(pg_err)?;
        Ok(affected > 0)
    }

    /// Fetch a session with its ordered turn digests and applied steering IDs.
    pub async fn get_session(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<SessionState>, StorageError> {
        let row = self
            .client
            .lock()
            .await
            .query_opt(
                r#"
                SELECT session_id, host_id, epoch, status, next_seq,
                       checkpoint_cas_digest, created_at_ms, updated_at_ms,
                       owner_spiffe_id, parent_session_id, root_session_id,
                       origin_owner_spiffe_id, halted_by_revocation, halted_reason,
                       pinned_host_id, tags
                FROM sessions
                WHERE session_id = $1
                "#,
                &[&session_id.as_str()],
            )
            .await
            .map_err(pg_err)?;

        let Some(row) = row else {
            return Ok(None);
        };
        let mut state = row_to_session(&row)?;

        let delta_rows = self
            .client
            .lock()
            .await
            .query(
                r#"
                SELECT session_id, epoch, seq, timestamp_ms, kind, summary, cas_digest, payload
                FROM session_turn_digests
                WHERE session_id = $1
                ORDER BY seq ASC
                "#,
                &[&session_id.as_str()],
            )
            .await
            .map_err(pg_err)?;
        for drow in &delta_rows {
            state.deltas.push(row_to_delta(drow)?);
        }

        let steer_rows = self
            .client
            .lock()
            .await
            .query(
                "SELECT request_id FROM steering_intents WHERE session_id = $1",
                &[&session_id.as_str()],
            )
            .await
            .map_err(pg_err)?;
        for srow in steer_rows {
            let req_id: String = srow.get(0);
            state.applied_steering_ids.insert(req_id);
        }

        Ok(Some(state))
    }

    /// List all sessions ordered by session identifier.
    pub async fn list_sessions(&self) -> Result<Vec<SessionState>, StorageError> {
        let rows = self
            .client
            .lock()
            .await
            .query(
                r#"
                SELECT session_id, host_id, epoch, status, next_seq,
                       checkpoint_cas_digest, created_at_ms, updated_at_ms,
                       owner_spiffe_id, parent_session_id, root_session_id,
                       origin_owner_spiffe_id, halted_by_revocation, halted_reason,
                       pinned_host_id, tags
                FROM sessions
                ORDER BY session_id ASC
                "#,
                &[],
            )
            .await
            .map_err(pg_err)?;

        let mut sessions = Vec::with_capacity(rows.len());
        for row in &rows {
            sessions.push(row_to_session(row)?);
        }
        Ok(sessions)
    }

    /// Atomically advance a session's fencing epoch and transfer host ownership.
    ///
    /// Fails with `StorageError::Conflict` if `expected_epoch` does not match the current row.
    pub async fn update_epoch_and_host(
        &self,
        session_id: &SessionId,
        expected_epoch: Epoch,
        new_host: &HostId,
        checkpoint_cas_digest: Option<&str>,
        updated_at_ms: u64,
    ) -> Result<Epoch, StorageError> {
        let row = self
            .client
            .lock()
            .await
            .query_opt(
                r#"
                UPDATE sessions
                SET epoch = epoch + 1,
                    host_id = $3,
                    status = 'active',
                    checkpoint_cas_digest = COALESCE($4, checkpoint_cas_digest),
                    updated_at_ms = $5
                WHERE session_id = $1 AND epoch = $2
                RETURNING epoch
                "#,
                &[
                    &session_id.as_str(),
                    &to_i64(expected_epoch.value())?,
                    &new_host.as_str(),
                    &checkpoint_cas_digest,
                    &to_i64(updated_at_ms)?,
                ],
            )
            .await
            .map_err(pg_err)?;

        match row {
            Some(r) => {
                let next_epoch: i64 = r.get(0);
                Ok(Epoch(to_u64(next_epoch)?))
            }
            None => Err(StorageError::Conflict(format!(
                "session {} not found or stale epoch {}",
                session_id,
                expected_epoch.value()
            ))),
        }
    }

    /// Persist an idempotent steering intent record.
    pub async fn record_steering_intent(
        &self,
        intent: &SteeringIntent,
        applied_seq: Option<u64>,
    ) -> Result<(), StorageError> {
        let seq_i64 = applied_seq.map(to_i64).transpose()?;
        self.client
            .lock()
            .await
            .execute(
                r#"
                INSERT INTO steering_intents (
                    request_id, session_id, prompt, requested_by, applied_seq, timestamp_ms
                )
                VALUES ($1, $2, $3, $4, $5, $6)
                ON CONFLICT (request_id) DO NOTHING
                "#,
                &[
                    &intent.request_id,
                    &intent.session_id.as_str(),
                    &intent.prompt,
                    &intent.requested_by,
                    &seq_i64,
                    &to_i64(intent.timestamp_ms)?,
                ],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    /// Append a compact turn digest with optional `halfvec(384)` embedding.
    pub async fn append_turn_digest(
        &self,
        delta: &SemanticDelta,
        embedding: Option<&[f32]>,
    ) -> Result<(), StorageError> {
        let emb_json = embedding.map(serde_json::to_value).transpose()?;
        let halfvec_lit = match embedding {
            Some(vec) => encode_halfvec(vec)?,
            None => None,
        };
        self.client
            .lock()
            .await
            .execute(
                r#"
                INSERT INTO session_turn_digests (
                    session_id, seq, epoch, kind, summary, cas_digest,
                    payload, embedding, embedding_vec, timestamp_ms
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::text::halfvec(384), $10)
                ON CONFLICT (session_id, seq) DO UPDATE SET
                    epoch = EXCLUDED.epoch,
                    kind = EXCLUDED.kind,
                    summary = EXCLUDED.summary,
                    cas_digest = EXCLUDED.cas_digest,
                    payload = EXCLUDED.payload,
                    embedding = EXCLUDED.embedding,
                    embedding_vec = EXCLUDED.embedding_vec,
                    timestamp_ms = EXCLUDED.timestamp_ms
                "#,
                &[
                    &delta.session_id.as_str(),
                    &to_i64(delta.seq)?,
                    &to_i64(delta.epoch.value())?,
                    &delta_kind_str(delta.kind),
                    &delta.summary,
                    &delta.cas_digest,
                    &delta.payload,
                    &emb_json,
                    &halfvec_lit,
                    &to_i64(delta.timestamp_ms)?,
                ],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    /// Search turn digests using dual-config (`'simple'` weight A + `'english'` weight B) FTS.
    pub async fn search_digests_fts(
        &self,
        query_text: &str,
        session_id: Option<&SessionId>,
        limit: usize,
    ) -> Result<Vec<TurnDigestSearchHit>, StorageError> {
        if query_text.trim().is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let sid = session_id.map(SessionId::as_str);
        let limit_i64 = i64::try_from(limit).unwrap_or(100);
        let rows = self
            .client
            .lock()
            .await
            .query(
                r#"
                SELECT
                    session_id, epoch, seq, timestamp_ms, kind, summary, cas_digest, payload,
                    ts_rank_cd(
                        search_tsv,
                        websearch_to_tsquery('simple', $1) || websearch_to_tsquery('english', $1)
                    )::double precision AS rank
                FROM session_turn_digests
                WHERE search_tsv @@ (
                    websearch_to_tsquery('simple', $1) || websearch_to_tsquery('english', $1)
                )
                  AND ($2::text IS NULL OR session_id = $2)
                ORDER BY rank DESC, timestamp_ms DESC, seq DESC
                LIMIT $3
                "#,
                &[&query_text, &sid, &limit_i64],
            )
            .await
            .map_err(pg_err)?;

        let mut hits = Vec::with_capacity(rows.len());
        for row in &rows {
            hits.push(TurnDigestSearchHit {
                delta: row_to_delta(row)?,
                rank: row.get(8),
            });
        }
        Ok(hits)
    }

    /// Insert or merge a CRDT shared-memory note, keeping `halfvec(384)` synced with scrub rules.
    pub async fn upsert_memory_note(&self, note: &MemoryNote) -> Result<(), StorageError> {
        let (scope_kind, scope_target) = scope_parts(&note.scope);
        let scrubbed = note.tombstone.is_some() || note.quarantine == QuarantineStatus::Tombstoned;
        let content = if scrubbed { "" } else { note.content.as_str() };
        let emb_json = if scrubbed {
            serde_json::json!([])
        } else {
            serde_json::to_value(&note.embedding)?
        };
        let halfvec_lit = if scrubbed {
            None
        } else {
            encode_halfvec(&note.embedding)?
        };
        let cas_digest = if scrubbed {
            None
        } else {
            note.cas_digest.as_deref()
        };

        let (sup_hlc, sup_sid, sup_seq) = match &note.supersedes {
            Some(s) => (
                Some(to_i64(s.hlc_ms)?),
                Some(s.session_id.as_str()),
                Some(to_i64(s.seq)?),
            ),
            None => (None, None, None),
        };
        let (tomb_reason, tomb_actor, tomb_at, tomb_note) = match &note.tombstone {
            Some(t) => (
                Some(tombstone_reason_str(t.reason)),
                Some(t.actor.as_str()),
                Some(to_i64(t.timestamp_ms)?),
                t.note.as_deref(),
            ),
            None => (None, None, None, None),
        };
        let quarantine = if scrubbed {
            QuarantineStatus::Tombstoned
        } else {
            note.quarantine
        };

        self.client
            .lock()
            .await
            .execute(
                r#"
                INSERT INTO memory_notes (
                    hlc_ms, session_id, seq, author_session, scope_kind, scope_target,
                    provenance, content, embedding, embedding_vec, valid_from_ms, valid_until_ms,
                    supersedes_hlc_ms, supersedes_session_id, supersedes_seq,
                    summary_block_id, cas_digest, quarantine_status,
                    tombstone_reason, tombstone_actor, tombstone_at_ms, tombstone_note
                )
                VALUES (
                    $1, $2, $3, $4, $5, $6,
                    $7, $8, $9, $10::text::halfvec(384), $11, $12,
                    $13, $14, $15,
                    $16, $17, $18,
                    $19, $20, $21, $22
                )
                ON CONFLICT (hlc_ms, session_id, seq) DO UPDATE SET
                    content = CASE
                        WHEN memory_notes.tombstone_reason IS NOT NULL OR EXCLUDED.tombstone_reason IS NOT NULL THEN ''
                        ELSE EXCLUDED.content
                    END,
                    embedding = CASE
                        WHEN memory_notes.tombstone_reason IS NOT NULL OR EXCLUDED.tombstone_reason IS NOT NULL THEN '[]'::jsonb
                        ELSE EXCLUDED.embedding
                    END,
                    embedding_vec = CASE
                        WHEN memory_notes.tombstone_reason IS NOT NULL OR EXCLUDED.tombstone_reason IS NOT NULL THEN NULL
                        ELSE EXCLUDED.embedding_vec
                    END,
                    cas_digest = CASE
                        WHEN memory_notes.tombstone_reason IS NOT NULL OR EXCLUDED.tombstone_reason IS NOT NULL THEN NULL
                        ELSE EXCLUDED.cas_digest
                    END,
                    valid_until_ms = LEAST(memory_notes.valid_until_ms, EXCLUDED.valid_until_ms),
                    quarantine_status = CASE
                        WHEN memory_notes.quarantine_status = 'tombstoned' OR EXCLUDED.quarantine_status = 'tombstoned' THEN 'tombstoned'
                        WHEN memory_notes.quarantine_status = 'quarantined' OR EXCLUDED.quarantine_status = 'quarantined' THEN 'quarantined'
                        ELSE 'clear'
                    END,
                    tombstone_reason = COALESCE(memory_notes.tombstone_reason, EXCLUDED.tombstone_reason),
                    tombstone_actor = COALESCE(memory_notes.tombstone_actor, EXCLUDED.tombstone_actor),
                    tombstone_at_ms = COALESCE(memory_notes.tombstone_at_ms, EXCLUDED.tombstone_at_ms),
                    tombstone_note = COALESCE(memory_notes.tombstone_note, EXCLUDED.tombstone_note)
                "#,
                &[
                    &to_i64(note.id.hlc_ms)?,
                    &note.id.session_id.as_str(),
                    &to_i64(note.id.seq)?,
                    &note.author_session.as_str(),
                    &scope_kind,
                    &scope_target,
                    &provenance_str(note.provenance),
                    &content,
                    &emb_json,
                    &halfvec_lit,
                    &to_i64(note.valid_from_ms)?,
                    &note.valid_until_ms.map(to_i64).transpose()?,
                    &sup_hlc,
                    &sup_sid,
                    &sup_seq,
                    &note.summary_block_id.as_deref(),
                    &cas_digest,
                    &quarantine_str(quarantine),
                    &tomb_reason,
                    &tomb_actor,
                    &tomb_at,
                    &tomb_note,
                ],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    /// Record immutable CRDT feedback evidence; a `Dangerous` report immediately quarantines the note.
    pub async fn upsert_evidence(
        &self,
        key: &EvidenceKey,
        entry: &EvidenceEntry,
    ) -> Result<(), StorageError> {
        let weight_i32 = i32::try_from(entry.weight_milli).map_err(|_| {
            StorageError::Database(format!("weight overflow: {}", entry.weight_milli))
        })?;
        self.client
            .lock()
            .await
            .execute(
                r#"
                INSERT INTO memory_evidence (
                    note_hlc_ms, note_session_id, note_seq,
                    rater_session, timestamp_ms, seq,
                    kind, weight_milli, reason
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                ON CONFLICT (note_hlc_ms, note_session_id, note_seq, rater_session, timestamp_ms, seq)
                DO NOTHING
                "#,
                &[
                    &to_i64(key.note_id.hlc_ms)?,
                    &key.note_id.session_id.as_str(),
                    &to_i64(key.note_id.seq)?,
                    &key.rater_session.as_str(),
                    &to_i64(key.timestamp_ms)?,
                    &to_i64(key.seq)?,
                    &feedback_kind_str(entry.kind),
                    &weight_i32,
                    &entry.reason.as_deref(),
                ],
            )
            .await
            .map_err(pg_err)?;

        if entry.kind == FeedbackKind::Dangerous {
            self.client
                .lock()
                .await
                .execute(
                    r#"
                    UPDATE memory_notes
                    SET quarantine_status = 'quarantined'
                    WHERE hlc_ms = $1 AND session_id = $2 AND seq = $3
                      AND quarantine_status = 'clear'
                    "#,
                    &[
                        &to_i64(key.note_id.hlc_ms)?,
                        &key.note_id.session_id.as_str(),
                        &to_i64(key.note_id.seq)?,
                    ],
                )
                .await
                .map_err(pg_err)?;
        }
        Ok(())
    }

    /// Record a session reputation adjustment event for Subjective Logic trust discounting.
    pub async fn record_reputation_event(
        &self,
        key: &ReputationEventKey,
        event: &ReputationEvent,
    ) -> Result<(), StorageError> {
        let pos_i32 = i32::try_from(event.positive_milli)
            .map_err(|_| StorageError::Database("positive_milli overflow".to_string()))?;
        let neg_i32 = i32::try_from(event.negative_milli)
            .map_err(|_| StorageError::Database("negative_milli overflow".to_string()))?;
        self.client
            .lock()
            .await
            .execute(
                r#"
                INSERT INTO memory_reputation_events (
                    session_id, timestamp_ms, seq, positive_milli, negative_milli, reason
                )
                VALUES ($1, $2, $3, $4, $5, $6)
                ON CONFLICT (session_id, timestamp_ms, seq) DO NOTHING
                "#,
                &[
                    &key.session_id.as_str(),
                    &to_i64(key.timestamp_ms)?,
                    &to_i64(key.seq)?,
                    &pos_i32,
                    &neg_i32,
                    &event.reason,
                ],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    /// Hard-tombstone and scrub a memory note across text, JSONB, and `halfvec(384)` columns.
    pub async fn tombstone_note(
        &self,
        note_id: &NoteId,
        tombstone: &Tombstone,
    ) -> Result<(), StorageError> {
        let updated = self
            .client
            .lock()
            .await
            .execute(
                r#"
                UPDATE memory_notes
                SET content = '',
                    embedding = '[]'::jsonb,
                    embedding_vec = NULL,
                    cas_digest = NULL,
                    quarantine_status = 'tombstoned',
                    tombstone_reason = $4,
                    tombstone_actor = $5,
                    tombstone_at_ms = $6,
                    tombstone_note = $7
                WHERE hlc_ms = $1 AND session_id = $2 AND seq = $3
                "#,
                &[
                    &to_i64(note_id.hlc_ms)?,
                    &note_id.session_id.as_str(),
                    &to_i64(note_id.seq)?,
                    &tombstone_reason_str(tombstone.reason),
                    &tombstone.actor,
                    &to_i64(tombstone.timestamp_ms)?,
                    &tombstone.note.as_deref(),
                ],
            )
            .await
            .map_err(pg_err)?;
        if updated == 0 {
            return Err(StorageError::NotFound(note_id.to_wire()));
        }
        Ok(())
    }

    /// Return the PostgreSQL `EXPLAIN` plan lines for the two-branch Hybrid Weighted RRF query.
    ///
    /// When `disable_seqscan` is true, sets `LOCAL enable_seqscan = off` inside the explain
    /// transaction to verify index eligibility on small test tables.
    pub async fn explain_hybrid_memory_query(
        &self,
        query: &MemoryQuery,
        now_ms: u64,
        rrf: &HybridRrfConfig,
        disable_seqscan: bool,
    ) -> Result<Vec<String>, StorageError> {
        let halfvec_lit = encode_halfvec(&query.query_embedding)?.ok_or_else(|| {
            StorageError::Database("hybrid explain requires query_embedding".to_string())
        })?;
        let (scope_kind, scope_target) = scope_parts(&query.scope);
        let now_i64 = to_i64(now_ms)?;
        let base_sql = if query.include_quarantined {
            HYBRID_RRF_INCLUDE_QUARANTINED_SQL
        } else {
            HYBRID_RRF_CLEAR_SQL
        };
        let explain_sql = format!("EXPLAIN {base_sql}");

        let mut client = self.client.lock().await;
        let tx = client.build_transaction().start().await.map_err(pg_err)?;
        tx.batch_execute("SET LOCAL hnsw.iterative_scan = relaxed_order;")
            .await
            .map_err(pg_err)?;
        if disable_seqscan {
            tx.batch_execute("SET LOCAL enable_seqscan = off;")
                .await
                .map_err(pg_err)?;
        }
        let rows = tx
            .query(
                &explain_sql,
                &[
                    &query.query_text,
                    &halfvec_lit,
                    &now_i64,
                    &scope_kind,
                    &scope_target,
                    &rrf.candidate_limit,
                    &rrf.w_fts,
                    &rrf.w_vec,
                    &rrf.k,
                ],
            )
            .await
            .map_err(pg_err)?;
        tx.commit().await.map_err(pg_err)?;
        drop(client);

        Ok(rows.into_iter().map(|r| r.get::<_, String>(0)).collect())
    }

    /// Execute Hybrid Weighted RRF (`tsvector` + `pgvector` `halfvec(384)` partial HNSW) followed
    /// by hard Subjective Logic safety gating and utility/affinity modulation.
    pub async fn query_ranked_memory(
        &self,
        query: &MemoryQuery,
        now_ms: u64,
        rrf: &HybridRrfConfig,
    ) -> Result<Vec<RankedMemory>, StorageError> {
        if query.limit == 0 {
            return Ok(Vec::new());
        }

        let has_text = !query.query_text.trim().is_empty();
        let halfvec_lit = encode_halfvec(&query.query_embedding)?;
        let (scope_kind, scope_target) = scope_parts(&query.scope);
        let now_i64 = to_i64(now_ms)?;

        let rows = {
            let mut client = self.client.lock().await;
            let tx = client.build_transaction().start().await.map_err(pg_err)?;
            tx.batch_execute("SET LOCAL hnsw.iterative_scan = relaxed_order;")
                .await
                .map_err(pg_err)?;

            let rows = match (has_text, halfvec_lit) {
                (true, Some(vec_lit)) => {
                    let sql = if query.include_quarantined {
                        HYBRID_RRF_INCLUDE_QUARANTINED_SQL
                    } else {
                        HYBRID_RRF_CLEAR_SQL
                    };
                    tx.query(
                        sql,
                        &[
                            &query.query_text,
                            &vec_lit,
                            &now_i64,
                            &scope_kind,
                            &scope_target,
                            &rrf.candidate_limit,
                            &rrf.w_fts,
                            &rrf.w_vec,
                            &rrf.k,
                        ],
                    )
                    .await
                    .map_err(pg_err)?
                }
                (true, None) => {
                    let sql = if query.include_quarantined {
                        FTS_ONLY_CLEAR_SQL.replace(
                            "m.quarantine_status = 'clear'",
                            "m.quarantine_status <> 'tombstoned'",
                        )
                    } else {
                        FTS_ONLY_CLEAR_SQL.to_string()
                    };
                    tx.query(
                        &sql,
                        &[
                            &query.query_text,
                            &now_i64,
                            &scope_kind,
                            &scope_target,
                            &rrf.candidate_limit,
                            &rrf.w_fts,
                            &rrf.k,
                        ],
                    )
                    .await
                    .map_err(pg_err)?
                }
                (false, Some(vec_lit)) => {
                    let sql = if query.include_quarantined {
                        VEC_ONLY_CLEAR_SQL.replace(
                            "m.quarantine_status = 'clear'",
                            "m.quarantine_status <> 'tombstoned'",
                        )
                    } else {
                        VEC_ONLY_CLEAR_SQL.to_string()
                    };
                    tx.query(
                        &sql,
                        &[
                            &vec_lit,
                            &now_i64,
                            &scope_kind,
                            &scope_target,
                            &rrf.candidate_limit,
                            &rrf.w_vec,
                            &rrf.k,
                        ],
                    )
                    .await
                    .map_err(pg_err)?
                }
                (false, None) => {
                    let quarantine_clause = if query.include_quarantined {
                        "m.quarantine_status <> 'tombstoned'"
                    } else {
                        "m.quarantine_status = 'clear'"
                    };
                    let sql = format!(
                        r#"
                    SELECT
                      m.hlc_ms, m.session_id, m.seq, m.author_session,
                      m.scope_kind, m.scope_target, m.provenance, m.content,
                      m.embedding, m.valid_from_ms, m.valid_until_ms,
                      m.supersedes_hlc_ms, m.supersedes_session_id, m.supersedes_seq,
                      m.summary_block_id, m.cas_digest, m.quarantine_status,
                      (1.0::double precision / ($5::double precision + 1.0)) AS rrf_score,
                      NULL::double precision AS vec_sim
                    FROM memory_notes m
                    WHERE m.tombstone_reason IS NULL
                      AND {quarantine_clause}
                      AND m.valid_from_ms <= $1
                      AND (m.valid_until_ms IS NULL OR m.valid_until_ms > $1)
                      AND (m.scope_kind = 'global' OR (m.scope_kind = $2 AND m.scope_target = $3))
                      AND NOT EXISTS (
                        SELECT 1 FROM memory_notes s
                        WHERE s.tombstone_reason IS NULL
                          AND s.quarantine_status = 'clear'
                          AND s.supersedes_hlc_ms = m.hlc_ms
                          AND s.supersedes_session_id = m.session_id
                          AND s.supersedes_seq = m.seq
                      )
                    ORDER BY m.hlc_ms DESC, m.seq DESC
                    LIMIT $4
                    "#
                    );
                    tx.query(
                        &sql,
                        &[
                            &now_i64,
                            &scope_kind,
                            &scope_target,
                            &rrf.candidate_limit,
                            &rrf.k,
                        ],
                    )
                    .await
                    .map_err(pg_err)?
                }
            };

            tx.commit().await.map_err(pg_err)?;
            rows
        };

        if rows.is_empty() {
            return Ok(Vec::new());
        }

        let mut candidates = Vec::with_capacity(rows.len());
        let mut session_ids: BTreeSet<String> = BTreeSet::new();
        session_ids.insert(query.requesting_session.as_str().to_string());

        for row in &rows {
            let note = row_to_memory_note(row)?;
            let rrf_score: f64 = row.get(17);
            let vec_sim: Option<f64> = row.get(18);
            session_ids.insert(note.author_session.as_str().to_string());
            candidates.push((note, rrf_score, vec_sim));
        }

        // Load evidence for candidate notes and collect rater sessions.
        let mut evidence_by_note: BTreeMap<NoteId, Vec<(SessionId, u64, FeedbackKind, u32)>> =
            BTreeMap::new();
        for (note, _, _) in &candidates {
            let ev_rows = self
                .client
                .lock()
                .await
                .query(
                    r#"
                    SELECT rater_session, timestamp_ms, kind, weight_milli
                    FROM memory_evidence
                    WHERE note_hlc_ms = $1 AND note_session_id = $2 AND note_seq = $3
                    "#,
                    &[
                        &to_i64(note.id.hlc_ms)?,
                        &note.id.session_id.as_str(),
                        &to_i64(note.id.seq)?,
                    ],
                )
                .await
                .map_err(pg_err)?;
            let mut entries = Vec::with_capacity(ev_rows.len());
            for erow in ev_rows {
                let rater: String = erow.get(0);
                let ts: i64 = erow.get(1);
                let kind_str: String = erow.get(2);
                let weight_i32: i32 = erow.get(3);
                session_ids.insert(rater.clone());
                entries.push((
                    SessionId::new(rater),
                    to_u64(ts)?,
                    parse_feedback_kind(&kind_str)?,
                    u32::try_from(weight_i32).unwrap_or(0),
                ));
            }
            evidence_by_note.insert(note.id.clone(), entries);
        }

        // Load session embeddings and reputation events for all involved sessions.
        let sid_list: Vec<String> = session_ids.into_iter().collect();
        let session_embeddings = self.load_session_embeddings(&sid_list).await?;
        let reputation_map = self
            .load_session_reputations(&sid_list, now_ms, rrf.half_life_ms)
            .await?;

        let requester_vec = session_embeddings
            .get(query.requesting_session.as_str())
            .map(Vec::as_slice);

        let mut ranked = Vec::new();
        for (note, rrf_score, vec_sim) in candidates {
            let author_rep = reputation_map
                .get(note.author_session.as_str())
                .copied()
                .unwrap_or_else(|| Opinion::from_evidence(2.0, 0.0, Opinion::PRIOR_WEIGHT, 0.70));

            let mut utility = Opinion::trust_discount(
                author_rep,
                Opinion::vacuous(note.provenance.utility_base_rate()),
            );
            let mut safety = Opinion::trust_discount(
                author_rep,
                Opinion::vacuous(note.provenance.safety_base_rate()),
            );

            let mut per_rater: BTreeMap<(&SessionId, FeedbackDimension), (f64, f64)> =
                BTreeMap::new();
            if let Some(ev_list) = evidence_by_note.get(&note.id) {
                for (rater, ts, kind, weight_milli) in ev_list {
                    let age_ms = now_ms.saturating_sub(*ts);
                    let decayed =
                        decay_evidence(f64::from(*weight_milli) / 1000.0, age_ms, rrf.half_life_ms);
                    let bucket = per_rater
                        .entry((rater, kind.dimension()))
                        .or_insert((0.0, 0.0));
                    if kind.is_positive() {
                        bucket.0 += decayed;
                    } else {
                        bucket.1 += decayed;
                    }
                }
            }

            for ((rater, dim), (pos, neg)) in per_rater {
                let rater_trust =
                    reputation_map
                        .get(rater.as_str())
                        .copied()
                        .unwrap_or_else(|| {
                            Opinion::from_evidence(2.0, 0.0, Opinion::PRIOR_WEIGHT, 0.70)
                        });
                match dim {
                    FeedbackDimension::Utility => {
                        let raw = Opinion::from_evidence(
                            pos,
                            neg,
                            Opinion::PRIOR_WEIGHT,
                            note.provenance.utility_base_rate(),
                        );
                        utility = Opinion::cumulative_fuse(
                            utility,
                            Opinion::trust_discount(rater_trust, raw),
                        );
                    }
                    FeedbackDimension::Safety => {
                        let raw = Opinion::from_evidence(
                            pos,
                            neg,
                            Opinion::PRIOR_WEIGHT,
                            note.provenance.safety_base_rate(),
                        );
                        safety = Opinion::cumulative_fuse(
                            safety,
                            Opinion::trust_discount(rater_trust, raw),
                        );
                    }
                }
            }

            // Safety is strictly a hard pre-filter, never a soft rank term.
            if safety.expected_probability() < query.min_safety {
                continue;
            }

            let author_vec = session_embeddings
                .get(note.author_session.as_str())
                .map(Vec::as_slice);
            let author_affinity = match (requester_vec, author_vec) {
                (Some(a), Some(b)) if !a.is_empty() && a.len() == b.len() => {
                    cosine_similarity_unit(a, b)
                }
                _ if query.requesting_session == note.author_session => 1.0,
                _ => 0.5,
            };

            let query_similarity = match vec_sim {
                Some(sim) => ((sim.clamp(-1.0, 1.0)) + 1.0) * 0.5,
                None if !query.query_embedding.is_empty()
                    && query.query_embedding.len() == note.embedding.len() =>
                {
                    cosine_similarity_unit(&query.query_embedding, &note.embedding)
                }
                None => 0.5,
            };

            let expected_utility = utility.expected_probability();
            // Modulate RRF score by session-to-author semantic affinity and Subjective Logic utility.
            let score = rrf_score * (0.50 + 0.20 * author_affinity + 0.30 * expected_utility);

            ranked.push(RankedMemory {
                note,
                utility,
                safety,
                query_similarity,
                author_affinity,
                score,
            });
        }

        ranked.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| b.note.id.cmp(&a.note.id))
        });
        ranked.truncate(query.limit);
        Ok(ranked)
    }

    async fn load_session_embeddings(
        &self,
        session_ids: &[String],
    ) -> Result<BTreeMap<String, Vec<f32>>, StorageError> {
        let mut out = BTreeMap::new();
        if session_ids.is_empty() {
            return Ok(out);
        }
        let rows = self
            .client
            .lock()
            .await
            .query(
                "SELECT session_id, embedding FROM sessions WHERE session_id = ANY($1)",
                &[&session_ids],
            )
            .await
            .map_err(pg_err)?;
        for row in rows {
            let sid: String = row.get(0);
            let val: Value = row.get(1);
            let vec: Vec<f32> = serde_json::from_value(val).unwrap_or_default();
            if !vec.is_empty() {
                out.insert(sid, vec);
            }
        }
        Ok(out)
    }

    async fn load_session_reputations(
        &self,
        session_ids: &[String],
        now_ms: u64,
        half_life_ms: u64,
    ) -> Result<BTreeMap<String, Opinion>, StorageError> {
        let mut accum: BTreeMap<String, (f64, f64)> = session_ids
            .iter()
            .map(|sid| (sid.clone(), (2.0_f64, 0.0_f64)))
            .collect();

        if !session_ids.is_empty() {
            let rows = self
                .client
                .lock()
                .await
                .query(
                    r#"
                    SELECT session_id, timestamp_ms, positive_milli, negative_milli
                    FROM memory_reputation_events
                    WHERE session_id = ANY($1)
                    "#,
                    &[&session_ids],
                )
                .await
                .map_err(pg_err)?;

            for row in rows {
                let sid: String = row.get(0);
                let ts = to_u64(row.get(1))?;
                let pos_milli: i32 = row.get(2);
                let neg_milli: i32 = row.get(3);
                let age_ms = now_ms.saturating_sub(ts);
                let entry = accum.entry(sid).or_insert((2.0, 0.0));
                entry.0 += decay_evidence(f64::from(pos_milli) / 1000.0, age_ms, half_life_ms);
                entry.1 += decay_evidence(f64::from(neg_milli) / 1000.0, age_ms, half_life_ms);
            }
        }

        Ok(accum
            .into_iter()
            .map(|(sid, (pos, neg))| {
                (
                    sid,
                    Opinion::from_evidence(pos, neg, Opinion::PRIOR_WEIGHT, 0.70),
                )
            })
            .collect())
    }

    /// Upsert automated classifier tags for a session.
    pub async fn upsert_classifier_tags(
        &self,
        session_id: &SessionId,
        cls: &SessionClassification,
    ) -> Result<(), StorageError> {
        let related_json = serde_json::to_value(&cls.related_sessions)?;
        self.client
            .lock()
            .await
            .execute(
                r#"
                INSERT INTO classifier_tags (
                    session_id, group_name, facet, description, progress,
                    related_sessions, updated_at_ms
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7)
                ON CONFLICT (session_id) DO UPDATE SET
                    group_name = EXCLUDED.group_name,
                    facet = EXCLUDED.facet,
                    description = EXCLUDED.description,
                    progress = EXCLUDED.progress,
                    related_sessions = EXCLUDED.related_sessions,
                    updated_at_ms = EXCLUDED.updated_at_ms
                "#,
                &[
                    &session_id.as_str(),
                    &cls.group,
                    &cls.facet,
                    &cls.description,
                    &cls.progress.clamp(0.0, 1.0),
                    &related_json,
                    &to_i64(cls.updated_at_ms)?,
                ],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    /// Fetch classifier tags for a session.
    pub async fn get_classifier_tags(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<SessionClassification>, StorageError> {
        let row = self
            .client
            .lock()
            .await
            .query_opt(
                r#"
                SELECT group_name, facet, description, progress, related_sessions, updated_at_ms
                FROM classifier_tags
                WHERE session_id = $1
                "#,
                &[&session_id.as_str()],
            )
            .await
            .map_err(pg_err)?;

        let Some(row) = row else {
            return Ok(None);
        };
        let related_val: Value = row.get(4);
        let related_sessions: Vec<SessionId> = serde_json::from_value(related_val)?;
        Ok(Some(SessionClassification {
            group: row.get(0),
            facet: row.get(1),
            description: row.get(2),
            progress: row.get(3),
            related_sessions,
            updated_at_ms: to_u64(row.get(5))?,
        }))
    }

    /// Upsert sticky human overrides for a session.
    pub async fn upsert_human_overrides(
        &self,
        session_id: &SessionId,
        overrides: &HumanOverrides,
    ) -> Result<(), StorageError> {
        let related_json = overrides
            .related_sessions
            .as_ref()
            .map(serde_json::to_value)
            .transpose()?;
        let progress = overrides.progress.map(|p| p.clamp(0.0, 1.0));
        self.client
            .lock()
            .await
            .execute(
                r#"
                INSERT INTO classifier_human_overrides (
                    session_id, group_name, facet, description, progress,
                    related_sessions, overridden_by, updated_at_ms
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                ON CONFLICT (session_id) DO UPDATE SET
                    group_name = COALESCE(EXCLUDED.group_name, classifier_human_overrides.group_name),
                    facet = COALESCE(EXCLUDED.facet, classifier_human_overrides.facet),
                    description = COALESCE(EXCLUDED.description, classifier_human_overrides.description),
                    progress = COALESCE(EXCLUDED.progress, classifier_human_overrides.progress),
                    related_sessions = COALESCE(EXCLUDED.related_sessions, classifier_human_overrides.related_sessions),
                    overridden_by = EXCLUDED.overridden_by,
                    updated_at_ms = EXCLUDED.updated_at_ms
                "#,
                &[
                    &session_id.as_str(),
                    &overrides.group,
                    &overrides.facet,
                    &overrides.description,
                    &progress,
                    &related_json,
                    &overrides.overridden_by,
                    &to_i64(overrides.updated_at_ms)?,
                ],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    /// Fetch sticky human overrides for a session.
    pub async fn get_human_overrides(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<HumanOverrides>, StorageError> {
        let row = self
            .client
            .lock()
            .await
            .query_opt(
                r#"
                SELECT group_name, facet, description, progress, related_sessions,
                       overridden_by, updated_at_ms
                FROM classifier_human_overrides
                WHERE session_id = $1
                "#,
                &[&session_id.as_str()],
            )
            .await
            .map_err(pg_err)?;

        let Some(row) = row else {
            return Ok(None);
        };
        let related_val: Option<Value> = row.get(4);
        let related_sessions = related_val.map(serde_json::from_value).transpose()?;
        Ok(Some(HumanOverrides {
            group: row.get(0),
            facet: row.get(1),
            description: row.get(2),
            progress: row.get(3),
            related_sessions,
            overridden_by: row.get(5),
            updated_at_ms: to_u64(row.get(6))?,
        }))
    }

    /// Record a human classifier correction example and return its assigned `correction_id`.
    pub async fn append_correction(
        &self,
        correction: &CorrectionExample,
    ) -> Result<i64, StorageError> {
        let before_json = serde_json::to_value(&correction.automated_before)?;
        let after_json = serde_json::to_value(&correction.human_after)?;
        let row = self
            .client
            .lock()
            .await
            .query_one(
                r#"
                INSERT INTO classifier_corrections (
                    session_id, automated_before, human_after, context_snippet, timestamp_ms
                )
                VALUES ($1, $2, $3, $4, $5)
                RETURNING correction_id
                "#,
                &[
                    &correction.session_id.as_str(),
                    &before_json,
                    &after_json,
                    &correction.context_snippet,
                    &to_i64(correction.timestamp_ms)?,
                ],
            )
            .await
            .map_err(pg_err)?;
        Ok(row.get(0))
    }

    /// List recorded classifier corrections, optionally filtered by session ID.
    pub async fn list_corrections(
        &self,
        session_id: Option<&SessionId>,
    ) -> Result<Vec<CorrectionExample>, StorageError> {
        let sid = session_id.map(SessionId::as_str);
        let rows = self
            .client
            .lock()
            .await
            .query(
                r#"
                SELECT session_id, automated_before, human_after, context_snippet, timestamp_ms
                FROM classifier_corrections
                WHERE ($1::text IS NULL OR session_id = $1)
                ORDER BY correction_id ASC
                "#,
                &[&sid],
            )
            .await
            .map_err(pg_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let sid_str: String = row.get(0);
            let before: Value = row.get(1);
            let after: Value = row.get(2);
            out.push(CorrectionExample {
                session_id: SessionId::new(sid_str),
                automated_before: serde_json::from_value(before)?,
                human_after: serde_json::from_value(after)?,
                context_snippet: row.get(3),
                timestamp_ms: to_u64(row.get(4))?,
            });
        }
        Ok(out)
    }

    /// Upsert a capability trust mode override at global, host, or session scope.
    pub async fn set_trust_mode(
        &self,
        scope: &TrustScope,
        mode: TrustMode,
        updated_at_ms: u64,
    ) -> Result<(), StorageError> {
        let (kind, target) = trust_scope_parts(scope);
        self.client
            .lock()
            .await
            .execute(
                r#"
                INSERT INTO capability_trust_modes (scope_kind, scope_target, trust_mode, updated_at_ms)
                VALUES ($1, $2, $3, $4)
                ON CONFLICT (scope_kind, scope_target) DO UPDATE SET
                    trust_mode = EXCLUDED.trust_mode,
                    updated_at_ms = EXCLUDED.updated_at_ms
                "#,
                &[&kind, &target, &trust_mode_str(mode), &to_i64(updated_at_ms)?],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    /// Load the full scoped capability trust policy from PostgreSQL.
    pub async fn load_trust_policy(&self) -> Result<TrustPolicy, StorageError> {
        let rows = self
            .client
            .lock()
            .await
            .query(
                "SELECT scope_kind, scope_target, trust_mode FROM capability_trust_modes",
                &[],
            )
            .await
            .map_err(pg_err)?;
        let mut policy = TrustPolicy::default();
        for row in rows {
            let kind: String = row.get(0);
            let target: String = row.get(1);
            let mode = parse_trust_mode(row.get::<_, &str>(2))?;
            match kind.as_str() {
                "global" => policy.set(TrustScope::Global, mode),
                "host" => policy.set(TrustScope::Host(HostId::new(target)), mode),
                "session" => policy.set(TrustScope::Session(SessionId::new(target)), mode),
                other => {
                    return Err(StorageError::Database(format!(
                        "unknown trust scope kind: {other}"
                    )));
                }
            }
        }
        Ok(policy)
    }

    /// Upsert a capability cost-unit budget record.
    pub async fn upsert_budget(
        &self,
        scope: &TrustScope,
        limit_units: u64,
        spent_units: u64,
        updated_at_ms: u64,
    ) -> Result<(), StorageError> {
        let (kind, target) = trust_scope_parts(scope);
        self.client
            .lock()
            .await
            .execute(
                r#"
                INSERT INTO capability_budgets (
                    scope_kind, scope_target, limit_units, spent_units, updated_at_ms
                )
                VALUES ($1, $2, $3, $4, $5)
                ON CONFLICT (scope_kind, scope_target) DO UPDATE SET
                    limit_units = EXCLUDED.limit_units,
                    spent_units = EXCLUDED.spent_units,
                    updated_at_ms = EXCLUDED.updated_at_ms
                "#,
                &[
                    &kind,
                    &target,
                    &to_i64(limit_units)?,
                    &to_i64(spent_units)?,
                    &to_i64(updated_at_ms)?,
                ],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    /// Fetch `(limit_units, spent_units)` for a capability budget scope.
    pub async fn get_budget(&self, scope: &TrustScope) -> Result<Option<(u64, u64)>, StorageError> {
        let (kind, target) = trust_scope_parts(scope);
        let row = self
            .client
            .lock()
            .await
            .query_opt(
                r#"
                SELECT limit_units, spent_units
                FROM capability_budgets
                WHERE scope_kind = $1 AND scope_target = $2
                "#,
                &[&kind, &target],
            )
            .await
            .map_err(pg_err)?;
        match row {
            Some(r) => Ok(Some((to_u64(r.get(0))?, to_u64(r.get(1))?))),
            None => Ok(None),
        }
    }

    /// Insert or update a pending or resolved capability approval request.
    pub async fn upsert_approval(&self, approval: &ApprovalRequest) -> Result<(), StorageError> {
        let request_json = serde_json::to_value(&approval.request)?;
        let (status_str, actor, reason, lease_id, expires_at_ms, resolved_at_ms) =
            match &approval.status {
                ApprovalStatus::Pending => ("pending", None, None, None, None, None),
                ApprovalStatus::Approved {
                    actor,
                    timestamp_ms,
                    lease_id,
                    expires_at_ms,
                } => (
                    "approved",
                    Some(actor.as_str()),
                    None,
                    Some(lease_id.as_str()),
                    Some(to_i64(*expires_at_ms)?),
                    Some(to_i64(*timestamp_ms)?),
                ),
                ApprovalStatus::Rejected {
                    actor,
                    reason,
                    timestamp_ms,
                } => (
                    "rejected",
                    Some(actor.as_str()),
                    Some(reason.as_str()),
                    None,
                    None,
                    Some(to_i64(*timestamp_ms)?),
                ),
            };

        self.client
            .lock()
            .await
            .execute(
                r#"
                INSERT INTO capability_approvals (
                    approval_id, awakeable_id, request_json, effective_trust_mode, status,
                    actor, reason, lease_id, expires_at_ms, created_at_ms, resolved_at_ms
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                ON CONFLICT (approval_id) DO UPDATE SET
                    status = EXCLUDED.status,
                    actor = EXCLUDED.actor,
                    reason = EXCLUDED.reason,
                    lease_id = EXCLUDED.lease_id,
                    expires_at_ms = EXCLUDED.expires_at_ms,
                    resolved_at_ms = EXCLUDED.resolved_at_ms
                "#,
                &[
                    &approval.approval_id,
                    &approval.awakeable_id,
                    &request_json,
                    &trust_mode_str(approval.effective_trust_mode),
                    &status_str,
                    &actor,
                    &reason,
                    &lease_id,
                    &expires_at_ms,
                    &to_i64(approval.created_at_ms)?,
                    &resolved_at_ms,
                ],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    /// List all capability approval records ordered by creation timestamp.
    pub async fn list_approvals(&self) -> Result<Vec<ApprovalRequest>, StorageError> {
        let rows = self
            .client
            .lock()
            .await
            .query(
                r#"
                SELECT approval_id, awakeable_id, request_json, effective_trust_mode, status,
                       actor, reason, lease_id, expires_at_ms, created_at_ms, resolved_at_ms
                FROM capability_approvals
                ORDER BY created_at_ms ASC, approval_id ASC
                "#,
                &[],
            )
            .await
            .map_err(pg_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let status_raw: String = row.get(4);
            let status = match status_raw.as_str() {
                "pending" => ApprovalStatus::Pending,
                "approved" => ApprovalStatus::Approved {
                    actor: row.get::<_, Option<String>>(5).unwrap_or_default(),
                    lease_id: row.get::<_, Option<String>>(7).unwrap_or_default(),
                    expires_at_ms: to_u64(row.get::<_, Option<i64>>(8).unwrap_or(0))?,
                    timestamp_ms: to_u64(row.get::<_, Option<i64>>(10).unwrap_or(0))?,
                },
                "rejected" => ApprovalStatus::Rejected {
                    actor: row.get::<_, Option<String>>(5).unwrap_or_default(),
                    reason: row.get::<_, Option<String>>(6).unwrap_or_default(),
                    timestamp_ms: to_u64(row.get::<_, Option<i64>>(10).unwrap_or(0))?,
                },
                other => {
                    return Err(StorageError::Database(format!(
                        "unknown approval status: {other}"
                    )));
                }
            };
            let req_val: Value = row.get(2);
            out.push(ApprovalRequest {
                approval_id: row.get(0),
                awakeable_id: row.get(1),
                request: serde_json::from_value(req_val)?,
                effective_trust_mode: parse_trust_mode(row.get::<_, &str>(3))?,
                status,
                created_at_ms: to_u64(row.get(9))?,
            });
        }
        Ok(out)
    }

    /// Append an immutable capability broker audit log entry.
    pub async fn append_audit_entry(&self, entry: &AuditEntry) -> Result<(), StorageError> {
        self.client
            .lock()
            .await
            .execute(
                r#"
                INSERT INTO capability_audit_log (
                    seq, deployment, host_id, session_id, capability,
                    resource, justification, trust_mode, decision, timestamp_ms
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                ON CONFLICT (seq) DO NOTHING
                "#,
                &[
                    &to_i64(entry.seq)?,
                    &entry.deployment,
                    &entry.host.as_str(),
                    &entry.session.as_str(),
                    &capability_str(entry.capability),
                    &entry.resource,
                    &entry.justification,
                    &trust_mode_str(entry.trust_mode),
                    &entry.decision,
                    &to_i64(entry.timestamp_ms)?,
                ],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    /// List immutable audit log entries ordered by monotonic sequence number.
    pub async fn list_audit_entries(
        &self,
        session_id: Option<&SessionId>,
    ) -> Result<Vec<AuditEntry>, StorageError> {
        let sid = session_id.map(SessionId::as_str);
        let rows = self
            .client
            .lock()
            .await
            .query(
                r#"
                SELECT seq, deployment, host_id, session_id, capability,
                       resource, justification, trust_mode, decision, timestamp_ms
                FROM capability_audit_log
                WHERE ($1::text IS NULL OR session_id = $1)
                ORDER BY seq ASC
                "#,
                &[&sid],
            )
            .await
            .map_err(pg_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(AuditEntry {
                seq: to_u64(row.get(0))?,
                deployment: row.get(1),
                host: HostId::new(row.get::<_, String>(2)),
                session: SessionId::new(row.get::<_, String>(3)),
                capability: parse_capability(row.get::<_, &str>(4))?,
                resource: row.get(5),
                justification: row.get(6),
                trust_mode: parse_trust_mode(row.get::<_, &str>(7))?,
                decision: row.get(8),
                timestamp_ms: to_u64(row.get(9))?,
            });
        }
        Ok(out)
    }

    /// Append a completed LLM gateway usage record to the shared `llm_usage_ledger` table.
    pub async fn record_llm_usage(&self, rec: &LlmUsageRecord) -> Result<(), StorageError> {
        let cost = if rec.estimated_cost_usd.is_finite() && rec.estimated_cost_usd >= 0.0 {
            rec.estimated_cost_usd
        } else {
            0.0
        };
        let status = i32::from(rec.http_status);
        self.client
            .lock()
            .await
            .execute(
                r#"
                INSERT INTO llm_usage_ledger (
                    route_name, model_id, credential_id, session_id, caller_spiffe_id,
                    actor_spiffe_id, billed_owner_spiffe_id, split_agreement_id,
                    split_allocations_json,
                    input_tokens, output_tokens, cache_read_tokens,
                    estimated_cost_usd, http_status, created_at_ms
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
                "#,
                &[
                    &rec.route_name,
                    &rec.model_id,
                    &rec.credential_id,
                    &rec.session_id,
                    &rec.caller_spiffe_id,
                    &rec.actor_spiffe_id,
                    &rec.billed_owner_spiffe_id,
                    &rec.split_agreement_id,
                    &rec.split_allocations_json,
                    &to_i64(rec.input_tokens)?,
                    &to_i64(rec.output_tokens)?,
                    &to_i64(rec.cache_read_tokens)?,
                    &cost,
                    &status,
                    &to_i64(rec.created_at_ms)?,
                ],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    /// Summarize aggregated LLM gateway usage and spend grouped by `(route_name, model_id)`.
    pub async fn summarize_llm_usage(
        &self,
        route_name: Option<&str>,
        since_ms: Option<u64>,
    ) -> Result<Vec<LlmUsageAggregate>, StorageError> {
        let since_i64 = since_ms.map(to_i64).transpose()?;
        let rows = self
            .client
            .lock()
            .await
            .query(
                r#"
                SELECT
                    route_name,
                    model_id,
                    COUNT(*)::BIGINT AS requests,
                    COALESCE(SUM(input_tokens), 0)::BIGINT AS input_tokens,
                    COALESCE(SUM(output_tokens), 0)::BIGINT AS output_tokens,
                    COALESCE(SUM(cache_read_tokens), 0)::BIGINT AS cache_read_tokens,
                    COALESCE(SUM(estimated_cost_usd), 0.0)::DOUBLE PRECISION AS spent_usd
                FROM llm_usage_ledger
                WHERE ($1::TEXT IS NULL OR route_name = $1)
                  AND ($2::BIGINT IS NULL OR created_at_ms >= $2)
                GROUP BY route_name, model_id
                ORDER BY route_name ASC, model_id ASC
                "#,
                &[&route_name, &since_i64],
            )
            .await
            .map_err(pg_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(LlmUsageAggregate {
                route_name: row.get(0),
                model_id: row.get(1),
                requests: to_u64(row.get(2))?,
                input_tokens: to_u64(row.get(3))?,
                output_tokens: to_u64(row.get(4))?,
                cache_read_tokens: to_u64(row.get(5))?,
                spent_usd: row.get(6),
            });
        }
        Ok(out)
    }

    /// Summarize aggregated LLM gateway usage and spend grouped by `(route_name, credential_id)`.
    pub async fn summarize_llm_credential_usage(
        &self,
        route_name: Option<&str>,
        since_ms: Option<u64>,
    ) -> Result<Vec<LlmCredentialUsageAggregate>, StorageError> {
        let since_i64 = since_ms.map(to_i64).transpose()?;
        let rows = self
            .client
            .lock()
            .await
            .query(
                r#"
                SELECT
                    route_name,
                    credential_id,
                    COUNT(*)::BIGINT AS requests,
                    COALESCE(SUM(input_tokens), 0)::BIGINT AS input_tokens,
                    COALESCE(SUM(output_tokens), 0)::BIGINT AS output_tokens,
                    COALESCE(SUM(cache_read_tokens), 0)::BIGINT AS cache_read_tokens,
                    COALESCE(SUM(estimated_cost_usd), 0.0)::DOUBLE PRECISION AS spent_usd
                FROM llm_usage_ledger
                WHERE credential_id IS NOT NULL
                  AND ($1::TEXT IS NULL OR route_name = $1)
                  AND ($2::BIGINT IS NULL OR created_at_ms >= $2)
                GROUP BY route_name, credential_id
                ORDER BY route_name ASC, credential_id ASC
                "#,
                &[&route_name, &since_i64],
            )
            .await
            .map_err(pg_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(LlmCredentialUsageAggregate {
                route_name: row.get(0),
                credential_id: row.get(1),
                requests: to_u64(row.get(2))?,
                input_tokens: to_u64(row.get(3))?,
                output_tokens: to_u64(row.get(4))?,
                cache_read_tokens: to_u64(row.get(5))?,
                spent_usd: row.get(6),
            });
        }
        Ok(out)
    }

    /// Insert or update a dynamic LLM provider record.
    pub async fn upsert_llm_provider(&self, rec: &LlmProviderRecord) -> Result<(), StorageError> {
        let headers_json = serde_json::to_value(&rec.extra_headers)?;
        let max_req = rec.max_requests.map(to_i64).transpose()?;
        let win_secs = rec.window_secs.map(to_i64).transpose()?;
        self.client
            .lock()
            .await
            .execute(
                r#"
                INSERT INTO llm_providers (
                    name, plugin_kind, upstream_base_url, enabled, model_selection_mode,
                    budget_usd, max_requests, window_secs, extra_headers_json,
                    created_at_ms, updated_at_ms
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                ON CONFLICT (name) DO UPDATE SET
                    plugin_kind = EXCLUDED.plugin_kind,
                    upstream_base_url = EXCLUDED.upstream_base_url,
                    enabled = EXCLUDED.enabled,
                    model_selection_mode = EXCLUDED.model_selection_mode,
                    budget_usd = EXCLUDED.budget_usd,
                    max_requests = EXCLUDED.max_requests,
                    window_secs = EXCLUDED.window_secs,
                    extra_headers_json = EXCLUDED.extra_headers_json,
                    updated_at_ms = EXCLUDED.updated_at_ms
                "#,
                &[
                    &rec.name,
                    &rec.plugin_kind,
                    &rec.upstream_base_url,
                    &rec.enabled,
                    &rec.model_selection_mode,
                    &rec.budget_usd,
                    &max_req,
                    &win_secs,
                    &headers_json,
                    &to_i64(rec.created_at_ms)?,
                    &to_i64(rec.updated_at_ms)?,
                ],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    /// Fetch a single LLM provider record by name.
    pub async fn get_llm_provider(
        &self,
        name: &str,
    ) -> Result<Option<LlmProviderRecord>, StorageError> {
        let row = self
            .client
            .lock()
            .await
            .query_opt(
                r#"
                SELECT name, plugin_kind, upstream_base_url, enabled, model_selection_mode,
                       budget_usd, max_requests, window_secs, extra_headers_json,
                       created_at_ms, updated_at_ms
                FROM llm_providers
                WHERE name = $1
                "#,
                &[&name],
            )
            .await
            .map_err(pg_err)?;
        row.as_ref().map(row_to_llm_provider).transpose()
    }

    /// List all dynamic LLM providers ordered by name.
    pub async fn list_llm_providers(&self) -> Result<Vec<LlmProviderRecord>, StorageError> {
        let rows = self
            .client
            .lock()
            .await
            .query(
                r#"
                SELECT name, plugin_kind, upstream_base_url, enabled, model_selection_mode,
                       budget_usd, max_requests, window_secs, extra_headers_json,
                       created_at_ms, updated_at_ms
                FROM llm_providers
                ORDER BY name ASC
                "#,
                &[],
            )
            .await
            .map_err(pg_err)?;
        rows.iter().map(row_to_llm_provider).collect()
    }

    /// Delete an LLM provider and cascade-delete its credentials and models.
    pub async fn delete_llm_provider(&self, name: &str) -> Result<bool, StorageError> {
        let affected = self
            .client
            .lock()
            .await
            .execute("DELETE FROM llm_providers WHERE name = $1", &[&name])
            .await
            .map_err(pg_err)?;
        Ok(affected > 0)
    }

    /// Insert or update a provider credential account (keyed by `(provider_name, label)` or `id`).
    pub async fn upsert_llm_credential(
        &self,
        rec: &LlmCredentialRecord,
    ) -> Result<(), StorageError> {
        let headers_json = serde_json::to_value(&rec.extra_headers)?;
        let max_req = rec.max_requests.map(to_i64).transpose()?;
        let win_secs = rec.window_secs.map(to_i64).transpose()?;
        let last_used = rec.last_used_at_ms.map(to_i64).transpose()?;
        let expires_at = rec.expires_at_ms.map(to_i64).transpose()?;
        self.client
            .lock()
            .await
            .execute(
                r#"
                INSERT INTO llm_provider_credentials (
                    id, provider_name, label, auth_kind, owner_spiffe_id, scope,
                    priority, enabled,
                    secret_value, refresh_token, expires_at_ms, account_fingerprint,
                    openbao_mount, openbao_path, openbao_field,
                    extra_headers_json, budget_usd, max_requests, window_secs,
                    cooldown_until_ms, last_error, last_used_at_ms,
                    created_at_ms, updated_at_ms
                )
                VALUES (
                    $1, $2, $3, $4, $5, $6,
                    $7, $8,
                    $9, $10, $11, $12,
                    $13, $14, $15,
                    $16, $17, $18, $19,
                    $20, $21, $22,
                    $23, $24
                )
                ON CONFLICT (id) DO UPDATE SET
                    label = EXCLUDED.label,
                    auth_kind = EXCLUDED.auth_kind,
                    owner_spiffe_id = CASE
                        WHEN EXCLUDED.owner_spiffe_id <> '' THEN EXCLUDED.owner_spiffe_id
                        ELSE llm_provider_credentials.owner_spiffe_id
                    END,
                    scope = EXCLUDED.scope,
                    priority = EXCLUDED.priority,
                    enabled = EXCLUDED.enabled,
                    secret_value = COALESCE(EXCLUDED.secret_value, llm_provider_credentials.secret_value),
                    refresh_token = COALESCE(EXCLUDED.refresh_token, llm_provider_credentials.refresh_token),
                    expires_at_ms = COALESCE(EXCLUDED.expires_at_ms, llm_provider_credentials.expires_at_ms),
                    account_fingerprint = COALESCE(EXCLUDED.account_fingerprint, llm_provider_credentials.account_fingerprint),
                    openbao_mount = EXCLUDED.openbao_mount,
                    openbao_path = EXCLUDED.openbao_path,
                    openbao_field = EXCLUDED.openbao_field,
                    extra_headers_json = EXCLUDED.extra_headers_json,
                    budget_usd = EXCLUDED.budget_usd,
                    max_requests = EXCLUDED.max_requests,
                    window_secs = EXCLUDED.window_secs,
                    cooldown_until_ms = EXCLUDED.cooldown_until_ms,
                    last_error = EXCLUDED.last_error,
                    updated_at_ms = EXCLUDED.updated_at_ms
                "#,
                &[
                    &rec.id,
                    &rec.provider_name,
                    &rec.label,
                    &rec.auth_kind,
                    &rec.owner_spiffe_id,
                    &rec.scope,
                    &rec.priority,
                    &rec.enabled,
                    &rec.secret_value,
                    &rec.refresh_token,
                    &expires_at,
                    &rec.account_fingerprint,
                    &rec.openbao_mount,
                    &rec.openbao_path,
                    &rec.openbao_field,
                    &headers_json,
                    &rec.budget_usd,
                    &max_req,
                    &win_secs,
                    &to_i64(rec.cooldown_until_ms)?,
                    &rec.last_error,
                    &last_used,
                    &to_i64(rec.created_at_ms)?,
                    &to_i64(rec.updated_at_ms)?,
                ],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    /// List credentials for one provider (or all providers) ordered by `(priority ASC, id ASC)`.
    pub async fn list_llm_credentials(
        &self,
        provider_name: Option<&str>,
    ) -> Result<Vec<LlmCredentialRecord>, StorageError> {
        let rows = self
            .client
            .lock()
            .await
            .query(
                r#"
                SELECT id, provider_name, label, auth_kind, owner_spiffe_id, scope,
                       priority, enabled,
                       secret_value, refresh_token, expires_at_ms, account_fingerprint,
                       openbao_mount, openbao_path, openbao_field,
                       extra_headers_json, budget_usd, max_requests, window_secs,
                       cooldown_until_ms, last_error, last_used_at_ms,
                       created_at_ms, updated_at_ms
                FROM llm_provider_credentials
                WHERE ($1::TEXT IS NULL OR provider_name = $1)
                ORDER BY provider_name ASC, priority ASC, id ASC
                "#,
                &[&provider_name],
            )
            .await
            .map_err(pg_err)?;
        rows.iter().map(row_to_llm_credential).collect()
    }

    /// Persist refreshed OAuth access/refresh tokens and expiry timestamp in PostgreSQL.
    pub async fn update_llm_credential_oauth_tokens(
        &self,
        cred_id: &str,
        access_token: &str,
        refresh_token: &str,
        expires_at_ms: u64,
        updated_at_ms: u64,
    ) -> Result<(), StorageError> {
        self.client
            .lock()
            .await
            .execute(
                r#"
                UPDATE llm_provider_credentials
                SET secret_value = $2,
                    refresh_token = $3,
                    expires_at_ms = $4,
                    updated_at_ms = $5
                WHERE id = $1
                "#,
                &[
                    &cred_id,
                    &access_token,
                    &refresh_token,
                    &to_i64(expires_at_ms)?,
                    &to_i64(updated_at_ms)?,
                ],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    /// Delete a credential by `id` or `label` within `provider_name`.
    pub async fn delete_llm_credential(
        &self,
        provider_name: &str,
        id_or_label: &str,
    ) -> Result<bool, StorageError> {
        let affected = self
            .client
            .lock()
            .await
            .execute(
                r#"
                DELETE FROM llm_provider_credentials
                WHERE provider_name = $1 AND (id = $2 OR label = $2)
                "#,
                &[&provider_name, &id_or_label],
            )
            .await
            .map_err(pg_err)?;
        Ok(affected > 0)
    }

    /// Update a credential's failover cooldown, last error, and last-used timestamp.
    pub async fn update_llm_credential_health(
        &self,
        cred_id: &str,
        cooldown_until_ms: u64,
        last_error: Option<&str>,
        last_used_at_ms: Option<u64>,
        updated_at_ms: u64,
    ) -> Result<(), StorageError> {
        let last_used = last_used_at_ms.map(to_i64).transpose()?;
        self.client
            .lock()
            .await
            .execute(
                r#"
                UPDATE llm_provider_credentials
                SET cooldown_until_ms = $2,
                    last_error = $3,
                    last_used_at_ms = COALESCE($4, last_used_at_ms),
                    updated_at_ms = $5
                WHERE id = $1
                "#,
                &[
                    &cred_id,
                    &to_i64(cooldown_until_ms)?,
                    &last_error,
                    &last_used,
                    &to_i64(updated_at_ms)?,
                ],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    /// Upsert discovered or configured models for a provider while preserving user overrides
    /// (`enabled`, `budget_usd`, `max_requests`) when a model already exists.
    pub async fn upsert_llm_provider_models(
        &self,
        models: &[LlmProviderModelRecord],
        overwrite_flags: bool,
    ) -> Result<(), StorageError> {
        let client = self.client.lock().await;
        let sql = if overwrite_flags {
            r#"
            INSERT INTO llm_provider_models (
                provider_name, model_id, tier, enabled, default_thinking,
                max_tokens, context_window,
                input_cost_per_mtok_usd, output_cost_per_mtok_usd, cache_read_cost_per_mtok_usd,
                budget_usd, max_requests, discovered_at_ms
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
            ON CONFLICT (provider_name, model_id) DO UPDATE SET
                tier = EXCLUDED.tier,
                enabled = EXCLUDED.enabled,
                default_thinking = COALESCE(EXCLUDED.default_thinking, llm_provider_models.default_thinking),
                max_tokens = COALESCE(EXCLUDED.max_tokens, llm_provider_models.max_tokens),
                context_window = COALESCE(EXCLUDED.context_window, llm_provider_models.context_window),
                input_cost_per_mtok_usd = COALESCE(EXCLUDED.input_cost_per_mtok_usd, llm_provider_models.input_cost_per_mtok_usd),
                output_cost_per_mtok_usd = COALESCE(EXCLUDED.output_cost_per_mtok_usd, llm_provider_models.output_cost_per_mtok_usd),
                cache_read_cost_per_mtok_usd = COALESCE(EXCLUDED.cache_read_cost_per_mtok_usd, llm_provider_models.cache_read_cost_per_mtok_usd),
                budget_usd = EXCLUDED.budget_usd,
                max_requests = EXCLUDED.max_requests,
                discovered_at_ms = EXCLUDED.discovered_at_ms
            "#
        } else {
            r#"
            INSERT INTO llm_provider_models (
                provider_name, model_id, tier, enabled, default_thinking,
                max_tokens, context_window,
                input_cost_per_mtok_usd, output_cost_per_mtok_usd, cache_read_cost_per_mtok_usd,
                budget_usd, max_requests, discovered_at_ms
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
            ON CONFLICT (provider_name, model_id) DO UPDATE SET
                tier = EXCLUDED.tier,
                default_thinking = COALESCE(EXCLUDED.default_thinking, llm_provider_models.default_thinking),
                max_tokens = COALESCE(EXCLUDED.max_tokens, llm_provider_models.max_tokens),
                context_window = COALESCE(EXCLUDED.context_window, llm_provider_models.context_window),
                input_cost_per_mtok_usd = COALESCE(EXCLUDED.input_cost_per_mtok_usd, llm_provider_models.input_cost_per_mtok_usd),
                output_cost_per_mtok_usd = COALESCE(EXCLUDED.output_cost_per_mtok_usd, llm_provider_models.output_cost_per_mtok_usd),
                cache_read_cost_per_mtok_usd = COALESCE(EXCLUDED.cache_read_cost_per_mtok_usd, llm_provider_models.cache_read_cost_per_mtok_usd),
                discovered_at_ms = EXCLUDED.discovered_at_ms
            "#
        };

        for m in models {
            let max_tok = m.max_tokens.map(|v| v as i32);
            let ctx_win = m.context_window.map(|v| v as i32);
            let max_req = m.max_requests.map(to_i64).transpose()?;
            client
                .execute(
                    sql,
                    &[
                        &m.provider_name,
                        &m.model_id,
                        &m.tier,
                        &m.enabled,
                        &m.default_thinking,
                        &max_tok,
                        &ctx_win,
                        &m.input_cost_per_mtok_usd,
                        &m.output_cost_per_mtok_usd,
                        &m.cache_read_cost_per_mtok_usd,
                        &m.budget_usd,
                        &max_req,
                        &to_i64(m.discovered_at_ms)?,
                    ],
                )
                .await
                .map_err(pg_err)?;
        }
        Ok(())
    }

    /// List models for one provider (or all providers) ordered by `(provider_name, model_id)`.
    pub async fn list_llm_provider_models(
        &self,
        provider_name: Option<&str>,
    ) -> Result<Vec<LlmProviderModelRecord>, StorageError> {
        let rows = self
            .client
            .lock()
            .await
            .query(
                r#"
                SELECT provider_name, model_id, tier, enabled, default_thinking,
                       max_tokens, context_window,
                       input_cost_per_mtok_usd, output_cost_per_mtok_usd, cache_read_cost_per_mtok_usd,
                       budget_usd, max_requests, discovered_at_ms
                FROM llm_provider_models
                WHERE ($1::TEXT IS NULL OR provider_name = $1)
                ORDER BY provider_name ASC, model_id ASC
                "#,
                &[&provider_name],
            )
            .await
            .map_err(pg_err)?;
        rows.iter().map(row_to_llm_provider_model).collect()
    }

    /// Set model selection mode (`"all"` or `"selected"`) and update enabled model flags.
    pub async fn set_llm_provider_model_selection(
        &self,
        provider_name: &str,
        mode: &str,
        selected_model_ids: Option<&[String]>,
        updated_at_ms: u64,
    ) -> Result<(), StorageError> {
        let client = self.client.lock().await;
        client
            .execute(
                r#"
                UPDATE llm_providers
                SET model_selection_mode = $2, updated_at_ms = $3
                WHERE name = $1
                "#,
                &[&provider_name, &mode, &to_i64(updated_at_ms)?],
            )
            .await
            .map_err(pg_err)?;

        if mode == "all" {
            client
                .execute(
                    "UPDATE llm_provider_models SET enabled = TRUE WHERE provider_name = $1",
                    &[&provider_name],
                )
                .await
                .map_err(pg_err)?;
        } else if let Some(ids) = selected_model_ids {
            client
                .execute(
                    "UPDATE llm_provider_models SET enabled = FALSE WHERE provider_name = $1",
                    &[&provider_name],
                )
                .await
                .map_err(pg_err)?;
            for model_id in ids {
                let updated = client
                    .execute(
                        r#"
                        UPDATE llm_provider_models
                        SET enabled = TRUE
                        WHERE provider_name = $1 AND model_id = $2
                        "#,
                        &[&provider_name, model_id],
                    )
                    .await
                    .map_err(pg_err)?;
                if updated == 0 {
                    client
                        .execute(
                            r#"
                            INSERT INTO llm_provider_models (
                                provider_name, model_id, tier, enabled, discovered_at_ms
                            )
                            VALUES ($1, $2, 'balanced', TRUE, $3)
                            ON CONFLICT (provider_name, model_id) DO UPDATE SET enabled = TRUE
                            "#,
                            &[&provider_name, model_id, &to_i64(updated_at_ms)?],
                        )
                        .await
                        .map_err(pg_err)?;
                }
            }
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Multi-user authorization, shares, lineage, and runner tenancy persistence
    // -------------------------------------------------------------------------

    /// Insert or update a registered principal in `authz_principals`.
    pub async fn upsert_authz_principal(
        &self,
        rec: &AuthzPrincipalRecord,
    ) -> Result<(), StorageError> {
        let attrs_json = serde_json::to_value(&rec.attributes)?;
        self.client
            .lock()
            .await
            .execute(
                r#"
                INSERT INTO authz_principals (
                    spiffe_id, kind, display_name, attributes_json, active,
                    created_at_ms, updated_at_ms
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7)
                ON CONFLICT (spiffe_id) DO UPDATE SET
                    kind = EXCLUDED.kind,
                    display_name = COALESCE(EXCLUDED.display_name, authz_principals.display_name),
                    attributes_json = EXCLUDED.attributes_json,
                    active = EXCLUDED.active,
                    updated_at_ms = EXCLUDED.updated_at_ms
                "#,
                &[
                    &rec.spiffe_id,
                    &rec.kind,
                    &rec.display_name,
                    &attrs_json,
                    &rec.active,
                    &to_i64(rec.created_at_ms)?,
                    &to_i64(rec.updated_at_ms)?,
                ],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    /// List all principals from `authz_principals`.
    pub async fn list_authz_principals(&self) -> Result<Vec<AuthzPrincipalRecord>, StorageError> {
        let rows = self
            .client
            .lock()
            .await
            .query(
                r#"
                SELECT spiffe_id, kind, display_name, attributes_json, active,
                       created_at_ms, updated_at_ms
                FROM authz_principals
                ORDER BY spiffe_id ASC
                "#,
                &[],
            )
            .await
            .map_err(pg_err)?;
        rows.iter()
            .map(|row| {
                let attrs_val: Value = row.get(3);
                Ok(AuthzPrincipalRecord {
                    spiffe_id: row.get(0),
                    kind: row.get(1),
                    display_name: row.get(2),
                    attributes: serde_json::from_value(attrs_val).unwrap_or_default(),
                    active: row.get(4),
                    created_at_ms: to_u64(row.get(5))?,
                    updated_at_ms: to_u64(row.get(6))?,
                })
            })
            .collect()
    }

    /// Insert or update an operator-defined permission bundle in `authz_permission_bundles`.
    pub async fn upsert_permission_bundle(
        &self,
        rec: &PermissionBundleRecord,
    ) -> Result<(), StorageError> {
        let actions_json = serde_json::to_value(&rec.actions)?;
        self.client
            .lock()
            .await
            .execute(
                r#"
                INSERT INTO authz_permission_bundles (
                    name, description, actions_json, resource_selector, effect,
                    created_at_ms, updated_at_ms
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7)
                ON CONFLICT (name) DO UPDATE SET
                    description = EXCLUDED.description,
                    actions_json = EXCLUDED.actions_json,
                    resource_selector = EXCLUDED.resource_selector,
                    effect = EXCLUDED.effect,
                    updated_at_ms = EXCLUDED.updated_at_ms
                "#,
                &[
                    &rec.name,
                    &rec.description,
                    &actions_json,
                    &rec.resource_selector,
                    &rec.effect,
                    &to_i64(rec.created_at_ms)?,
                    &to_i64(rec.updated_at_ms)?,
                ],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    /// List all operator-defined permission bundles.
    pub async fn list_permission_bundles(
        &self,
    ) -> Result<Vec<PermissionBundleRecord>, StorageError> {
        let rows = self
            .client
            .lock()
            .await
            .query(
                r#"
                SELECT name, description, actions_json, resource_selector, effect,
                       created_at_ms, updated_at_ms
                FROM authz_permission_bundles
                ORDER BY name ASC
                "#,
                &[],
            )
            .await
            .map_err(pg_err)?;
        rows.iter()
            .map(|row| {
                let actions_val: Value = row.get(2);
                Ok(PermissionBundleRecord {
                    name: row.get(0),
                    description: row.get(1),
                    actions: serde_json::from_value(actions_val).unwrap_or_default(),
                    resource_selector: row.get(3),
                    effect: row.get(4),
                    created_at_ms: to_u64(row.get(5))?,
                    updated_at_ms: to_u64(row.get(6))?,
                })
            })
            .collect()
    }

    /// Delete a permission bundle by name.
    pub async fn delete_permission_bundle(&self, name: &str) -> Result<bool, StorageError> {
        let affected = self
            .client
            .lock()
            .await
            .execute(
                "DELETE FROM authz_permission_bundles WHERE name = $1",
                &[&name],
            )
            .await
            .map_err(pg_err)?;
        Ok(affected > 0)
    }

    /// Insert or update an atomic permission or bundle grant in `authz_principal_grants`.
    pub async fn upsert_principal_grant(
        &self,
        rec: &PrincipalGrantRecord,
    ) -> Result<(), StorageError> {
        let expires_at = rec.expires_at_ms.map(to_i64).transpose()?;
        let revoked_at = rec.revoked_at_ms.map(to_i64).transpose()?;
        self.client
            .lock()
            .await
            .execute(
                r#"
                INSERT INTO authz_principal_grants (
                    grant_id, principal_spiffe_id, action, bundle_name,
                    resource_selector, effect, conditions_json, granted_by,
                    expires_at_ms, revoked_at_ms, created_at_ms
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                ON CONFLICT (grant_id) DO UPDATE SET
                    action = EXCLUDED.action,
                    bundle_name = EXCLUDED.bundle_name,
                    resource_selector = EXCLUDED.resource_selector,
                    effect = EXCLUDED.effect,
                    conditions_json = EXCLUDED.conditions_json,
                    expires_at_ms = EXCLUDED.expires_at_ms,
                    revoked_at_ms = EXCLUDED.revoked_at_ms
                "#,
                &[
                    &rec.grant_id,
                    &rec.principal_spiffe_id,
                    &rec.action,
                    &rec.bundle_name,
                    &rec.resource_selector,
                    &rec.effect,
                    &rec.conditions,
                    &rec.granted_by,
                    &expires_at,
                    &revoked_at,
                    &to_i64(rec.created_at_ms)?,
                ],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    /// List all grants from `authz_principal_grants`.
    pub async fn list_principal_grants(&self) -> Result<Vec<PrincipalGrantRecord>, StorageError> {
        let rows = self
            .client
            .lock()
            .await
            .query(
                r#"
                SELECT grant_id, principal_spiffe_id, action, bundle_name,
                       resource_selector, effect, conditions_json, granted_by,
                       expires_at_ms, revoked_at_ms, created_at_ms
                FROM authz_principal_grants
                ORDER BY created_at_ms ASC, grant_id ASC
                "#,
                &[],
            )
            .await
            .map_err(pg_err)?;
        rows.iter()
            .map(|row| {
                Ok(PrincipalGrantRecord {
                    grant_id: row.get(0),
                    principal_spiffe_id: row.get(1),
                    action: row.get(2),
                    bundle_name: row.get(3),
                    resource_selector: row.get(4),
                    effect: row.get(5),
                    conditions: row.get(6),
                    granted_by: row.get(7),
                    expires_at_ms: row.get::<_, Option<i64>>(8).map(to_u64).transpose()?,
                    revoked_at_ms: row.get::<_, Option<i64>>(9).map(to_u64).transpose()?,
                    created_at_ms: to_u64(row.get(10))?,
                })
            })
            .collect()
    }

    /// Revoke a principal grant by setting `revoked_at_ms`.
    pub async fn revoke_principal_grant(
        &self,
        grant_id: &str,
        revoked_at_ms: u64,
    ) -> Result<bool, StorageError> {
        let affected = self
            .client
            .lock()
            .await
            .execute(
                "UPDATE authz_principal_grants SET revoked_at_ms = $2 WHERE grant_id = $1",
                &[&grant_id, &to_i64(revoked_at_ms)?],
            )
            .await
            .map_err(pg_err)?;
        Ok(affected > 0)
    }

    /// Insert or update a Cedar policy stored in `authz_cedar_policies`.
    pub async fn upsert_cedar_policy(&self, rec: &CedarPolicyRecord) -> Result<(), StorageError> {
        self.client
            .lock()
            .await
            .execute(
                r#"
                INSERT INTO authz_cedar_policies (
                    policy_id, description, cedar_src, enabled, updated_by,
                    created_at_ms, updated_at_ms
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7)
                ON CONFLICT (policy_id) DO UPDATE SET
                    description = EXCLUDED.description,
                    cedar_src = EXCLUDED.cedar_src,
                    enabled = EXCLUDED.enabled,
                    updated_by = EXCLUDED.updated_by,
                    updated_at_ms = EXCLUDED.updated_at_ms
                "#,
                &[
                    &rec.policy_id,
                    &rec.description,
                    &rec.cedar_src,
                    &rec.enabled,
                    &rec.updated_by,
                    &to_i64(rec.created_at_ms)?,
                    &to_i64(rec.updated_at_ms)?,
                ],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    /// List all stored Cedar policies.
    pub async fn list_cedar_policies(&self) -> Result<Vec<CedarPolicyRecord>, StorageError> {
        let rows = self
            .client
            .lock()
            .await
            .query(
                r#"
                SELECT policy_id, description, cedar_src, enabled, updated_by,
                       created_at_ms, updated_at_ms
                FROM authz_cedar_policies
                ORDER BY policy_id ASC
                "#,
                &[],
            )
            .await
            .map_err(pg_err)?;
        rows.iter()
            .map(|row| {
                Ok(CedarPolicyRecord {
                    policy_id: row.get(0),
                    description: row.get(1),
                    cedar_src: row.get(2),
                    enabled: row.get(3),
                    updated_by: row.get(4),
                    created_at_ms: to_u64(row.get(5))?,
                    updated_at_ms: to_u64(row.get(6))?,
                })
            })
            .collect()
    }

    /// Delete a stored Cedar policy by ID.
    pub async fn delete_cedar_policy(&self, policy_id: &str) -> Result<bool, StorageError> {
        let affected = self
            .client
            .lock()
            .await
            .execute(
                "DELETE FROM authz_cedar_policies WHERE policy_id = $1",
                &[&policy_id],
            )
            .await
            .map_err(pg_err)?;
        Ok(affected > 0)
    }

    /// Insert or update an enrolled hardware device identity in `hardware_devices`.
    pub async fn upsert_hardware_device(
        &self,
        rec: &HardwareDeviceRecord,
    ) -> Result<(), StorageError> {
        let perms_json = serde_json::to_value(&rec.default_permissions)?;
        let last_used = rec.last_used_at_ms.map(to_i64).transpose()?;
        let revoked_at = rec.revoked_at_ms.map(to_i64).transpose()?;
        self.client
            .lock()
            .await
            .execute(
                r#"
                INSERT INTO hardware_devices (
                    device_id, owner_spiffe_id, label, key_kind, algorithm,
                    public_key_pem, public_key_fingerprint, attestation_json,
                    default_permissions_json, max_cert_ttl_secs, enabled,
                    created_at_ms, last_used_at_ms, revoked_at_ms
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
                ON CONFLICT (device_id) DO UPDATE SET
                    label = EXCLUDED.label,
                    key_kind = EXCLUDED.key_kind,
                    algorithm = EXCLUDED.algorithm,
                    public_key_pem = EXCLUDED.public_key_pem,
                    public_key_fingerprint = EXCLUDED.public_key_fingerprint,
                    attestation_json = EXCLUDED.attestation_json,
                    default_permissions_json = EXCLUDED.default_permissions_json,
                    max_cert_ttl_secs = EXCLUDED.max_cert_ttl_secs,
                    enabled = EXCLUDED.enabled,
                    last_used_at_ms = COALESCE(EXCLUDED.last_used_at_ms, hardware_devices.last_used_at_ms),
                    revoked_at_ms = EXCLUDED.revoked_at_ms
                "#,
                &[
                    &rec.device_id,
                    &rec.owner_spiffe_id,
                    &rec.label,
                    &rec.key_kind,
                    &rec.algorithm,
                    &rec.public_key_pem,
                    &rec.public_key_fingerprint,
                    &rec.attestation,
                    &perms_json,
                    &to_i64(rec.max_cert_ttl_secs)?,
                    &rec.enabled,
                    &to_i64(rec.created_at_ms)?,
                    &last_used,
                    &revoked_at,
                ],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    /// List enrolled hardware device identities (optionally filtered by owner SPIFFE ID).
    pub async fn list_hardware_devices(
        &self,
        owner_spiffe_id: Option<&str>,
    ) -> Result<Vec<HardwareDeviceRecord>, StorageError> {
        let rows = self
            .client
            .lock()
            .await
            .query(
                r#"
                SELECT device_id, owner_spiffe_id, label, key_kind, algorithm,
                       public_key_pem, public_key_fingerprint, attestation_json,
                       default_permissions_json, max_cert_ttl_secs, enabled,
                       created_at_ms, last_used_at_ms, revoked_at_ms
                FROM hardware_devices
                WHERE ($1::TEXT IS NULL OR owner_spiffe_id = $1)
                ORDER BY created_at_ms ASC, device_id ASC
                "#,
                &[&owner_spiffe_id],
            )
            .await
            .map_err(pg_err)?;
        rows.iter()
            .map(|row| {
                let perms_val: Value = row.get(8);
                Ok(HardwareDeviceRecord {
                    device_id: row.get(0),
                    owner_spiffe_id: row.get(1),
                    label: row.get(2),
                    key_kind: row.get(3),
                    algorithm: row.get(4),
                    public_key_pem: row.get(5),
                    public_key_fingerprint: row.get(6),
                    attestation: row.get(7),
                    default_permissions: serde_json::from_value(perms_val).unwrap_or_default(),
                    max_cert_ttl_secs: to_u64(row.get(9))?,
                    enabled: row.get(10),
                    created_at_ms: to_u64(row.get(11))?,
                    last_used_at_ms: row.get::<_, Option<i64>>(12).map(to_u64).transpose()?,
                    revoked_at_ms: row.get::<_, Option<i64>>(13).map(to_u64).transpose()?,
                })
            })
            .collect()
    }

    /// Delete a hardware device row by `device_id`.
    pub async fn delete_hardware_device(&self, device_id: &str) -> Result<bool, StorageError> {
        let affected = self
            .client
            .lock()
            .await
            .execute(
                "DELETE FROM hardware_devices WHERE device_id = $1",
                &[&device_id],
            )
            .await
            .map_err(pg_err)?;
        Ok(affected > 0)
    }

    /// Insert or update a tag-based default sharing rule in `session_tag_share_rules`.
    pub async fn upsert_tag_share_rule(
        &self,
        rec: &TagShareRuleRecord,
    ) -> Result<(), StorageError> {
        let perms_json = serde_json::to_value(&rec.permissions)?;
        let pct = i16::from(rec.grantee_cost_pct);
        self.client
            .lock()
            .await
            .execute(
                r#"
                INSERT INTO session_tag_share_rules (
                    rule_id, owner_spiffe_id, tag, grantee_spiffe_id, mode,
                    permissions_json, billing_mode, grantee_cost_pct,
                    created_at_ms, updated_at_ms
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                ON CONFLICT (owner_spiffe_id, tag, grantee_spiffe_id) DO UPDATE SET
                    mode = EXCLUDED.mode,
                    permissions_json = EXCLUDED.permissions_json,
                    billing_mode = EXCLUDED.billing_mode,
                    grantee_cost_pct = EXCLUDED.grantee_cost_pct,
                    updated_at_ms = EXCLUDED.updated_at_ms
                "#,
                &[
                    &rec.rule_id,
                    &rec.owner_spiffe_id,
                    &rec.tag,
                    &rec.grantee_spiffe_id,
                    &rec.mode,
                    &perms_json,
                    &rec.billing_mode,
                    &pct,
                    &to_i64(rec.created_at_ms)?,
                    &to_i64(rec.updated_at_ms)?,
                ],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    /// List tag-based default sharing rules (optionally filtered by owner).
    pub async fn list_tag_share_rules(
        &self,
        owner_spiffe_id: Option<&str>,
    ) -> Result<Vec<TagShareRuleRecord>, StorageError> {
        let rows = self
            .client
            .lock()
            .await
            .query(
                r#"
                SELECT rule_id, owner_spiffe_id, tag, grantee_spiffe_id, mode,
                       permissions_json, billing_mode, grantee_cost_pct,
                       created_at_ms, updated_at_ms
                FROM session_tag_share_rules
                WHERE ($1::TEXT IS NULL OR owner_spiffe_id = $1)
                ORDER BY tag ASC, grantee_spiffe_id ASC, rule_id ASC
                "#,
                &[&owner_spiffe_id],
            )
            .await
            .map_err(pg_err)?;
        rows.iter()
            .map(|row| {
                let perms_val: Value = row.get(5);
                let pct_i16: i16 = row.get(7);
                Ok(TagShareRuleRecord {
                    rule_id: row.get(0),
                    owner_spiffe_id: row.get(1),
                    tag: row.get(2),
                    grantee_spiffe_id: row.get(3),
                    mode: row.get(4),
                    permissions: serde_json::from_value(perms_val).unwrap_or_default(),
                    billing_mode: row.get(6),
                    grantee_cost_pct: u8::try_from(pct_i16.clamp(0, 100)).unwrap_or(0),
                    created_at_ms: to_u64(row.get(8))?,
                    updated_at_ms: to_u64(row.get(9))?,
                })
            })
            .collect()
    }

    /// Delete a tag-based default sharing rule by `rule_id`.
    pub async fn delete_tag_share_rule(&self, rule_id: &str) -> Result<bool, StorageError> {
        let affected = self
            .client
            .lock()
            .await
            .execute(
                "DELETE FROM session_tag_share_rules WHERE rule_id = $1",
                &[&rule_id],
            )
            .await
            .map_err(pg_err)?;
        Ok(affected > 0)
    }

    /// Insert or update a consent-gated session share record in `session_shares`.
    pub async fn upsert_session_share(&self, rec: &SessionShareRecord) -> Result<(), StorageError> {
        let perms_json = serde_json::to_value(&rec.permissions)?;
        let pct = i16::from(rec.grantee_cost_pct);
        let join_seq = rec.join_turn_seq.map(to_i64).transpose()?;
        let accepted_at = rec.accepted_at_ms.map(to_i64).transpose()?;
        let revoked_at = rec.revoked_at_ms.map(to_i64).transpose()?;
        self.client
            .lock()
            .await
            .execute(
                r#"
                INSERT INTO session_shares (
                    share_id, session_id, owner_spiffe_id, grantee_spiffe_id, mode,
                    permissions_json, invite_brief, invite_goal, billing_mode,
                    grantee_cost_pct, sunk_cost_usd_at_invite, join_turn_seq,
                    status, accepted_at_ms, revoked_at_ms, revoked_by, revoke_reason,
                    created_at_ms, updated_at_ms
                )
                VALUES (
                    $1, $2, $3, $4, $5,
                    $6, $7, $8, $9,
                    $10, $11, $12,
                    $13, $14, $15, $16, $17,
                    $18, $19
                )
                ON CONFLICT (share_id) DO UPDATE SET
                    mode = EXCLUDED.mode,
                    permissions_json = EXCLUDED.permissions_json,
                    invite_brief = EXCLUDED.invite_brief,
                    invite_goal = EXCLUDED.invite_goal,
                    billing_mode = EXCLUDED.billing_mode,
                    grantee_cost_pct = EXCLUDED.grantee_cost_pct,
                    join_turn_seq = COALESCE(EXCLUDED.join_turn_seq, session_shares.join_turn_seq),
                    status = EXCLUDED.status,
                    accepted_at_ms = COALESCE(EXCLUDED.accepted_at_ms, session_shares.accepted_at_ms),
                    revoked_at_ms = EXCLUDED.revoked_at_ms,
                    revoked_by = EXCLUDED.revoked_by,
                    revoke_reason = EXCLUDED.revoke_reason,
                    updated_at_ms = EXCLUDED.updated_at_ms
                "#,
                &[
                    &rec.share_id,
                    &rec.session_id,
                    &rec.owner_spiffe_id,
                    &rec.grantee_spiffe_id,
                    &rec.mode,
                    &perms_json,
                    &rec.invite_brief,
                    &rec.invite_goal,
                    &rec.billing_mode,
                    &pct,
                    &rec.sunk_cost_usd_at_invite,
                    &join_seq,
                    &rec.status,
                    &accepted_at,
                    &revoked_at,
                    &rec.revoked_by,
                    &rec.revoke_reason,
                    &to_i64(rec.created_at_ms)?,
                    &to_i64(rec.updated_at_ms)?,
                ],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    /// List all session shares (optionally filtered by session_id).
    pub async fn list_session_shares(
        &self,
        session_id: Option<&str>,
    ) -> Result<Vec<SessionShareRecord>, StorageError> {
        let rows = self
            .client
            .lock()
            .await
            .query(
                r#"
                SELECT share_id, session_id, owner_spiffe_id, grantee_spiffe_id, mode,
                       permissions_json, invite_brief, invite_goal, billing_mode,
                       grantee_cost_pct, sunk_cost_usd_at_invite, join_turn_seq,
                       status, accepted_at_ms, revoked_at_ms, revoked_by, revoke_reason,
                       created_at_ms, updated_at_ms
                FROM session_shares
                WHERE ($1::TEXT IS NULL OR session_id = $1)
                ORDER BY created_at_ms ASC, share_id ASC
                "#,
                &[&session_id],
            )
            .await
            .map_err(pg_err)?;
        rows.iter()
            .map(|row| {
                let perms_val: Value = row.get(5);
                let pct_i16: i16 = row.get(9);
                Ok(SessionShareRecord {
                    share_id: row.get(0),
                    session_id: row.get(1),
                    owner_spiffe_id: row.get(2),
                    grantee_spiffe_id: row.get(3),
                    mode: row.get(4),
                    permissions: serde_json::from_value(perms_val).unwrap_or_default(),
                    invite_brief: row.get(6),
                    invite_goal: row.get(7),
                    billing_mode: row.get(8),
                    grantee_cost_pct: u8::try_from(pct_i16.clamp(0, 100)).unwrap_or(0),
                    sunk_cost_usd_at_invite: row.get(10),
                    join_turn_seq: row.get::<_, Option<i64>>(11).map(to_u64).transpose()?,
                    status: row.get(12),
                    accepted_at_ms: row.get::<_, Option<i64>>(13).map(to_u64).transpose()?,
                    revoked_at_ms: row.get::<_, Option<i64>>(14).map(to_u64).transpose()?,
                    revoked_by: row.get(15),
                    revoke_reason: row.get(16),
                    created_at_ms: to_u64(row.get(17))?,
                    updated_at_ms: to_u64(row.get(18))?,
                })
            })
            .collect()
    }

    /// Atomically revoke a session share and cascade-halt every transitive fork derived from
    /// `session_id` that is owned by `grantee_spiffe_id` (or derived from a halted fork).
    ///
    /// Returns the list of halted descendant `session_id`s.
    pub async fn revoke_session_share_and_halt_forks(
        &self,
        share_id: &str,
        session_id: &str,
        grantee_spiffe_id: &str,
        revoked_by: &str,
        reason: &str,
        now_ms: u64,
    ) -> Result<Vec<String>, StorageError> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await.map_err(pg_err)?;
        tx.execute(
            r#"
            UPDATE session_shares
            SET status = 'revoked',
                revoked_at_ms = $2,
                revoked_by = $3,
                revoke_reason = $4,
                updated_at_ms = $2
            WHERE share_id = $1
            "#,
            &[&share_id, &to_i64(now_ms)?, &revoked_by, &reason],
        )
        .await
        .map_err(pg_err)?;

        let halted_rows = tx
            .query(
                r#"
                WITH RECURSIVE descendants AS (
                    SELECT s.session_id, s.owner_spiffe_id
                    FROM sessions s
                    WHERE s.parent_session_id = $1
                      AND s.owner_spiffe_id = $2
                    UNION ALL
                    SELECT child.session_id, child.owner_spiffe_id
                    FROM sessions child
                    INNER JOIN descendants d ON child.parent_session_id = d.session_id
                )
                UPDATE sessions
                SET halted_by_revocation = TRUE,
                    halted_reason = $3,
                    status = 'terminated',
                    updated_at_ms = $4
                WHERE session_id IN (SELECT session_id FROM descendants)
                RETURNING session_id
                "#,
                &[&session_id, &grantee_spiffe_id, &reason, &to_i64(now_ms)?],
            )
            .await
            .map_err(pg_err)?;

        tx.commit().await.map_err(pg_err)?;
        Ok(halted_rows
            .into_iter()
            .map(|row| row.get::<_, String>(0))
            .collect())
    }

    /// Return total historical LLM spend in USD recorded for `session_id`.
    pub async fn session_total_spent_usd(&self, session_id: &str) -> Result<f64, StorageError> {
        let row = self
            .client
            .lock()
            .await
            .query_one(
                r#"
                SELECT COALESCE(SUM(estimated_cost_usd), 0.0)::double precision
                FROM llm_usage_ledger
                WHERE session_id = $1
                "#,
                &[&session_id],
            )
            .await
            .map_err(pg_err)?;
        Ok(row.get(0))
    }

    /// Return cumulative spend per `billed_owner_spiffe_id` on `session_id` since `since_ms`.
    pub async fn session_spent_by_owner_since(
        &self,
        session_id: &str,
        since_ms: u64,
    ) -> Result<BTreeMap<String, f64>, StorageError> {
        let rows = self
            .client
            .lock()
            .await
            .query(
                r#"
                SELECT COALESCE(billed_owner_spiffe_id, ''),
                       COALESCE(SUM(estimated_cost_usd), 0.0)::double precision
                FROM llm_usage_ledger
                WHERE session_id = $1
                  AND created_at_ms >= $2
                GROUP BY COALESCE(billed_owner_spiffe_id, '')
                "#,
                &[&session_id, &to_i64(since_ms)?],
            )
            .await
            .map_err(pg_err)?;
        let mut out = BTreeMap::new();
        for row in rows {
            let owner: String = row.get(0);
            let spent: f64 = row.get(1);
            out.insert(owner, spent);
        }
        Ok(out)
    }

    /// Upsert runner tenancy and isolation tier metadata in `runner_registry`.
    pub async fn upsert_runner_registry(
        &self,
        rec: &RunnerRegistryRecord,
    ) -> Result<(), StorageError> {
        self.client
            .lock()
            .await
            .execute(
                r#"
                INSERT INTO runner_registry (
                    host_id, owner_spiffe_id, tenancy, isolation_tier,
                    allow_collaborators, attestation_kind, updated_at_ms
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7)
                ON CONFLICT (host_id) DO UPDATE SET
                    owner_spiffe_id = EXCLUDED.owner_spiffe_id,
                    tenancy = EXCLUDED.tenancy,
                    isolation_tier = EXCLUDED.isolation_tier,
                    allow_collaborators = EXCLUDED.allow_collaborators,
                    attestation_kind = EXCLUDED.attestation_kind,
                    updated_at_ms = EXCLUDED.updated_at_ms
                "#,
                &[
                    &rec.host_id,
                    &rec.owner_spiffe_id,
                    &rec.tenancy,
                    &rec.isolation_tier,
                    &rec.allow_collaborators,
                    &rec.attestation_kind,
                    &to_i64(rec.updated_at_ms)?,
                ],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    /// List all runner tenancy records from `runner_registry`.
    pub async fn list_runner_registry(&self) -> Result<Vec<RunnerRegistryRecord>, StorageError> {
        let rows = self
            .client
            .lock()
            .await
            .query(
                r#"
                SELECT host_id, owner_spiffe_id, tenancy, isolation_tier,
                       allow_collaborators, attestation_kind, updated_at_ms
                FROM runner_registry
                ORDER BY host_id ASC
                "#,
                &[],
            )
            .await
            .map_err(pg_err)?;
        rows.iter()
            .map(|row| {
                Ok(RunnerRegistryRecord {
                    host_id: row.get(0),
                    owner_spiffe_id: row.get(1),
                    tenancy: row.get(2),
                    isolation_tier: row.get(3),
                    allow_collaborators: row.get(4),
                    attestation_kind: row.get(5),
                    updated_at_ms: to_u64(row.get(6))?,
                })
            })
            .collect()
    }
}

fn row_to_llm_provider(row: &Row) -> Result<LlmProviderRecord, StorageError> {
    let headers_val: Value = row.get(8);
    let extra_headers: BTreeMap<String, String> =
        serde_json::from_value(headers_val).unwrap_or_default();
    Ok(LlmProviderRecord {
        name: row.get(0),
        plugin_kind: row.get(1),
        upstream_base_url: row.get(2),
        enabled: row.get(3),
        model_selection_mode: row.get(4),
        budget_usd: row.get(5),
        max_requests: row.get::<_, Option<i64>>(6).map(to_u64).transpose()?,
        window_secs: row.get::<_, Option<i64>>(7).map(to_u64).transpose()?,
        extra_headers,
        created_at_ms: to_u64(row.get(9))?,
        updated_at_ms: to_u64(row.get(10))?,
    })
}

fn row_to_llm_credential(row: &Row) -> Result<LlmCredentialRecord, StorageError> {
    let headers_val: Value = row.get(15);
    let extra_headers: BTreeMap<String, String> =
        serde_json::from_value(headers_val).unwrap_or_default();
    Ok(LlmCredentialRecord {
        id: row.get(0),
        provider_name: row.get(1),
        label: row.get(2),
        auth_kind: row.get(3),
        owner_spiffe_id: row.get(4),
        scope: row.get(5),
        priority: row.get(6),
        enabled: row.get(7),
        secret_value: row.get(8),
        refresh_token: row.get(9),
        expires_at_ms: row.get::<_, Option<i64>>(10).map(to_u64).transpose()?,
        account_fingerprint: row.get(11),
        openbao_mount: row.get(12),
        openbao_path: row.get(13),
        openbao_field: row.get(14),
        extra_headers,
        budget_usd: row.get(16),
        max_requests: row.get::<_, Option<i64>>(17).map(to_u64).transpose()?,
        window_secs: row.get::<_, Option<i64>>(18).map(to_u64).transpose()?,
        cooldown_until_ms: to_u64(row.get(19))?,
        last_error: row.get(20),
        last_used_at_ms: row.get::<_, Option<i64>>(21).map(to_u64).transpose()?,
        created_at_ms: to_u64(row.get(22))?,
        updated_at_ms: to_u64(row.get(23))?,
    })
}

fn row_to_llm_provider_model(row: &Row) -> Result<LlmProviderModelRecord, StorageError> {
    Ok(LlmProviderModelRecord {
        provider_name: row.get(0),
        model_id: row.get(1),
        tier: row.get(2),
        enabled: row.get(3),
        default_thinking: row.get(4),
        max_tokens: row.get::<_, Option<i32>>(5).map(|v| v.max(0) as u32),
        context_window: row.get::<_, Option<i32>>(6).map(|v| v.max(0) as u32),
        input_cost_per_mtok_usd: row.get(7),
        output_cost_per_mtok_usd: row.get(8),
        cache_read_cost_per_mtok_usd: row.get(9),
        budget_usd: row.get(10),
        max_requests: row.get::<_, Option<i64>>(11).map(to_u64).transpose()?,
        discovered_at_ms: to_u64(row.get(12))?,
    })
}

fn row_to_session(row: &Row) -> Result<SessionState, StorageError> {
    let tags_val: Value = row.get(15);
    let tags: BTreeSet<String> = serde_json::from_value(tags_val).unwrap_or_default();
    Ok(SessionState {
        session_id: SessionId::new(row.get::<_, String>(0)),
        host_id: HostId::new(row.get::<_, String>(1)),
        pinned_host_id: row.get::<_, Option<String>>(14).map(HostId::new),
        epoch: Epoch(to_u64(row.get(2))?),
        status: parse_session_status(row.get::<_, &str>(3))?,
        next_seq: to_u64(row.get(4))?,
        checkpoint_cas_digest: row.get(5),
        created_at_ms: to_u64(row.get(6))?,
        updated_at_ms: to_u64(row.get(7))?,
        owner_spiffe_id: row.get(8),
        parent_session_id: row.get::<_, Option<String>>(9).map(SessionId::new),
        root_session_id: row.get::<_, Option<String>>(10).map(SessionId::new),
        origin_owner_spiffe_id: row.get(11),
        halted_by_revocation: row.get(12),
        halted_reason: row.get(13),
        preferred_model: None,
        driver_lease: None,
        tags,
        applied_steering_ids: BTreeSet::new(),
        deltas: Vec::new(),
    })
}

fn row_to_delta(row: &Row) -> Result<SemanticDelta, StorageError> {
    Ok(SemanticDelta {
        session_id: SessionId::new(row.get::<_, String>(0)),
        epoch: Epoch(to_u64(row.get(1))?),
        seq: to_u64(row.get(2))?,
        timestamp_ms: to_u64(row.get(3))?,
        kind: parse_delta_kind(row.get::<_, &str>(4))?,
        summary: row.get(5),
        cas_digest: row.get(6),
        payload: row.get(7),
    })
}

fn row_to_memory_note(row: &Row) -> Result<MemoryNote, StorageError> {
    let hlc_ms = to_u64(row.get(0))?;
    let session_id = SessionId::new(row.get::<_, String>(1));
    let seq = to_u64(row.get(2))?;
    let author_session = SessionId::new(row.get::<_, String>(3));
    let scope = parse_scope(row.get::<_, &str>(4), row.get(5))?;
    let provenance = parse_provenance(row.get::<_, &str>(6))?;
    let content: String = row.get(7);
    let emb_val: Value = row.get(8);
    let embedding: Vec<f32> = serde_json::from_value(emb_val).unwrap_or_default();
    let valid_from_ms = to_u64(row.get(9))?;
    let valid_until_ms = row.get::<_, Option<i64>>(10).map(to_u64).transpose()?;

    let supersedes = match (
        row.get::<_, Option<i64>>(11),
        row.get::<_, Option<String>>(12),
        row.get::<_, Option<i64>>(13),
    ) {
        (Some(sh), Some(ss), Some(sq)) => {
            Some(NoteId::new(to_u64(sh)?, SessionId::new(ss), to_u64(sq)?))
        }
        _ => None,
    };

    Ok(MemoryNote {
        id: NoteId::new(hlc_ms, session_id, seq),
        author_session,
        scope,
        provenance,
        content,
        embedding,
        valid_from_ms,
        valid_until_ms,
        supersedes,
        summary_block_id: row.get(14),
        cas_digest: row.get(15),
        quarantine: parse_quarantine(row.get::<_, &str>(16))?,
        tombstone: None,
    })
}
