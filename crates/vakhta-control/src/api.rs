use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::fmt;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, patch, post, put};
use axum::{Extension, Json, Router};
use base64::Engine as _;
use futures_core::Stream;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;
use vakhta_core::broker::{
    ApprovalRequest, ApprovalStatus, AuditEntry, BrokerDecision, BrokerError, Capability,
    CapabilityRequest, TrustMode, TrustScope,
};
use vakhta_core::classifier::{HumanOverrides, SessionClassification, SignalUpdate};
use vakhta_core::cloud::{AttestationReport, CloudError, CloudInstance, ProvisioningPolicy};
use vakhta_core::compute::{
    AttestationStatus, ComputeError, ComputeHost, PlacementDecision, WorkloadSpec,
};
use vakhta_core::escalation::{EscalationEvent, EscalationPolicy, EscalationTier};
use vakhta_core::identity::{
    DeviceKeyAlgorithm, HardwareCsrMetadata, HardwareKeyKind, IdentityError, SpiffeIdentity,
    SpiffePrincipal,
};
use vakhta_core::memory::{
    AdminReviewAlert, FeedbackKind, MemoryError, MemoryNote, MemoryQuery, NoteId, Provenance,
    QuarantineStatus, RankedMemory, Scope, ScrubResult,
};
use vakhta_core::now_ms;
use vakhta_core::pubsub::{PubSubError, TopicMessage, TopicSubscription, validate_topic_name};
use vakhta_core::session::{
    DeltaKind, DriverLease, Epoch, HostId, SemanticDelta, SessionError, SessionId,
    SessionLookupError, SessionState, SessionStatus, SessionStreamChunk, SteeringIntent,
    SteeringReceipt, StreamChunkKind, ToolLocality, extract_blob_sha256_digests,
    generate_memorable_session_id, normalize_session_tag, resolve_session_id_fuzzy,
};
use vakhta_core::stepup::{
    StepUpAction, StepUpChallenge, StepUpError, StepUpGrant, StepUpVerificationMethod,
};
use vakhta_storage::cas::{MultiBackendCas, StorageError};
use vakhta_storage::pg::{
    CedarPolicyRecord, HardwareDeviceRecord, PermissionBundleRecord, PgProjectionStore,
    PrincipalGrantRecord, RunnerRegistryRecord, SessionShareRecord, TagShareRuleRecord,
    TurnDigestSearchHit,
};
use vakhta_storage::snapshot::{ControlPlaneSnapshot, SnapshotStore};

use crate::authz::{
    Authorizer, AuthzDecision, AuthzError, AuthzPolicyState, AuthzPrincipal, AuthzRequest,
    AuthzResource, CedarAuthorizer, VakhtaAction, validate_cedar_policy,
};
use crate::classifier_worker::{
    ClassifierRulesView, ClassifierTrigger, EventDrivenClassifier, LlmClassifierConfig,
};
use crate::cloud::{
    CloudAttestResp, CloudProvisionHttpReq, CloudProvisionResp, CloudTeardownReq,
    CloudTeardownResp, build_compute_host_for_instance,
};
use crate::cloud_drivers::CloudProviderDriver;
use crate::compute::ComputeFabric;
use crate::compute_api::{
    compute_mcp_tool_defs, create_compute_lease, delete_compute_lease, delete_compute_provider,
    delete_compute_target, delete_golden_image, delete_provider_quota,
    destroy_cloud_instance_inner, execute_compute_mcp_tool, get_compute_catalog,
    get_compute_provider, get_compute_target, get_golden_image, get_provider_quota,
    launch_approved_cloud_instance, list_compute_audit, list_compute_providers,
    list_provider_quotas, list_session_artifacts, post_session_artifact,
    preapprove_session_tailscale, put_compute_provider, put_compute_target, put_golden_image,
    put_provider_quota, register_golden_image, reload_compute_providers, upsert_compute_target,
};
use crate::device_auth::{
    DeviceAuthError, DeviceAuthRegistry, DeviceChallengeView, EnrollDeviceInput,
};
use crate::llm_plugins::OAuthStartSpec;
use crate::llm_proxy::{
    LlmBillingScope, LlmBudgetReport, LlmGateway, LlmProvidersCatalog, LlmProxyError,
    LoginProviderReq, LoginProviderResp, ProviderSummaryView, PublicCredentialView,
    PublicLlmRouteView, PublicProviderModelView, UpdateCredentialReq, UpdateProviderBudgetReq,
    UpdateProviderModelsReq,
};
use crate::mtls::MtlsPeerIdentity;
use crate::nebula_ca::{EphemeralNebulaCa, TabNebulaPeerBundle, VakhtaNebulaNetworkCa};
use crate::nixbuild::{NixBuildPolicy, NixBuildPolicyError, NixBuildSubmitReq};
use crate::notifier::{
    AgentQuestionNotification, ApprovalNotification, ApprovalNotifier, EscalationAlert,
    RecordingTieredNotifier, TieredNotifier,
};
use crate::openbao::{
    OpenBaoClient, OpenBaoError, SignCsrRequest, SignSshRequest, SignedSshCert, SignedX509Cert,
};
use crate::repos::{
    DEFAULT_OPENBAO_KV_MOUNT, RepoBrokerError, RepoProviderStatus, RepoResolveRequest,
    RepoResolveResponse, list_configured_providers, resolve_repository_via_openbao,
};
use crate::restate::{RestateAwakeableRegistry, RestateClient, RestateWireError};
use crate::runner_pool::{RunnerInfo, RunnerPool, RunnerView, RunnerWorkItem};
use crate::tab_access::{
    ApproveTabRequestInput, CreateTabRequestInput, DEFAULT_RECONNECT_GRACE_SECS,
    DirectTabGrantInput, TabAccessRegistry, TabAccessRequestView, TabDeviceEnrollment,
    TabShellCredentials, TabStatusEvent,
};
use crate::tailscale::TailscaleBroker;

/// Optional live infrastructure adapters attached to a `ControlPlane`.
#[derive(Default)]
pub struct ControlPlaneOptions {
    pub pg: Option<PgProjectionStore>,
    pub restate_client: Option<RestateClient>,
    pub openbao: Option<OpenBaoClient>,
    /// Ephemeral in-memory OpenBao token used when a request does not supply a SPIFFE JWT-SVID.
    pub openbao_ephemeral_token: Option<String>,
    /// When true, capability requests must present a valid SPIFFE identity.
    pub require_spiffe_auth: bool,
    /// When true, all `/v1/*` routes require a verified mTLS client certificate SPIFFE URI SAN
    /// and `X-SPIFFE-ID` request headers are completely ignored.
    pub mtls_enforced: bool,
    /// Optional OpenAI-compatible HTTP classifier configuration.
    pub llm_classifier: Option<LlmClassifierConfig>,
    /// Allowlist, flag filter, and budget policy for the `nixbuild.net` capability provider.
    pub nixbuild_policy: NixBuildPolicy,
    /// Optional multi-tier approval escalation notifier (Tier 1 ntfy, Tier 2 SMS/email, Tier 3 voice).
    pub tiered_notifier: Option<Arc<dyn TieredNotifier>>,
    /// Optional cloud provisioning policy override.
    pub cloud_policy: Option<ProvisioningPolicy>,
    /// Optional 3-tier approval escalation policy override.
    pub escalation_policy: Option<EscalationPolicy>,
    /// Optional custom dynamic LLM gateway (defaults to built-in plugins backed by PG).
    pub llm_gateway: Option<Arc<LlmGateway>>,
    /// Optional pluggable authorization engine (defaults to embedded Rust `CedarAuthorizer`).
    pub authorizer: Option<Arc<dyn Authorizer>>,
    /// Operator-configured reconnect grace period for approved ephemeral tab shells (default 30s).
    pub tab_reconnect_grace_secs: Option<u64>,
    /// Optional pluggable cloud compute drivers keyed by provider (GCE Confidential VM, exe.dev).
    pub cloud_drivers:
        BTreeMap<vakhta_core::cloud::CloudProviderKind, Arc<dyn CloudProviderDriver>>,
    /// Optional audited Tailscale OAuth + ACL broker for Tier 1 ephemeral leases.
    pub tailscale_broker: Option<TailscaleBroker>,
    /// Optional session-private ephemeral Nebula CA signer.
    pub nebula_ca: Option<EphemeralNebulaCa>,
    /// Optional dedicated `vakhta` Nebula VPN CA signer for ephemeral tabnet/Android peers.
    pub vakhta_nebula_ca: Option<VakhtaNebulaNetworkCa>,
    /// Optional PEM-encoded mTLS client/server CA certificate distributed to approved clients.
    pub mtls_client_ca_pem: Option<String>,
    /// Optional OpenBao SSH CA public key injected into cloud-init `TrustedUserCAKeys`.
    pub openbao_ssh_ca_pubkey: Option<String>,
    /// Host ID patterns authorized for automatic runner mTLS certificate renewal (e.g. `uz801-*`).
    pub auto_renew_hosts: Vec<String>,
    /// Maximum/default TTL in seconds for auto-renewed runner mTLS certificates (default 30d = 720h).
    pub runner_cert_ttl_secs: Option<u64>,
}

impl fmt::Debug for ControlPlaneOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlPlaneOptions")
            .field("pg", &self.pg.is_some())
            .field("restate_client", &self.restate_client.is_some())
            .field("openbao", &self.openbao.is_some())
            .field(
                "openbao_ephemeral_token",
                &self.openbao_ephemeral_token.is_some(),
            )
            .field("require_spiffe_auth", &self.require_spiffe_auth)
            .field("mtls_enforced", &self.mtls_enforced)
            .field("llm_classifier", &self.llm_classifier)
            .field("nixbuild_policy", &self.nixbuild_policy)
            .field("tiered_notifier", &self.tiered_notifier.is_some())
            .field("cloud_policy", &self.cloud_policy)
            .field("escalation_policy", &self.escalation_policy)
            .field("llm_gateway", &self.llm_gateway.is_some())
            .field(
                "authorizer",
                &self.authorizer.as_ref().map(|a| a.engine_name()),
            )
            .finish()
    }
}

#[derive(Debug, Clone)]
enum SessionBroadcastEvent {
    Delta(SemanticDelta),
    Chunk(SessionStreamChunk),
}

/// Shared control-plane runtime holding authoritative state, CAS, notifiers, and live streams.
pub struct ControlPlane {
    inner: RwLock<ControlPlaneSnapshot>,
    persist_seq: AtomicU64,
    persist_lock: std::sync::Mutex<u64>,
    streams: RwLock<BTreeMap<SessionId, broadcast::Sender<SessionBroadcastEvent>>>,
    topic_streams: RwLock<BTreeMap<String, broadcast::Sender<TopicMessage>>>,
    snapshot_store: Arc<dyn SnapshotStore>,
    cas: Arc<MultiBackendCas>,
    notifier: Arc<dyn ApprovalNotifier>,
    tiered_notifier: Arc<dyn TieredNotifier>,
    restate: Arc<RestateAwakeableRegistry>,
    pg: Option<PgProjectionStore>,
    openbao: Option<OpenBaoClient>,
    openbao_ephemeral_token: Option<String>,
    require_spiffe_auth: bool,
    mtls_enforced: bool,
    classifier: EventDrivenClassifier,
    nixbuild_policy: NixBuildPolicy,
    runner_pool: Arc<RunnerPool>,
    llm_gateway: Arc<LlmGateway>,
    authorizer: Arc<dyn Authorizer>,
    authz_state: RwLock<AuthzPolicyState>,
    tab_access: Arc<TabAccessRegistry>,
    device_auth: Arc<DeviceAuthRegistry>,
    cloud_drivers:
        RwLock<BTreeMap<vakhta_core::cloud::CloudProviderKind, Arc<dyn CloudProviderDriver>>>,
    tailscale_broker: RwLock<Option<TailscaleBroker>>,
    nebula_ca: EphemeralNebulaCa,
    vakhta_nebula_ca: Option<VakhtaNebulaNetworkCa>,
    mtls_client_ca_pem: Option<String>,
    openbao_ssh_ca_pubkey: RwLock<Option<String>>,
    nixbuild_configured: RwLock<bool>,
    provider_load_errors: RwLock<BTreeMap<String, String>>,
    auto_renew_hosts: Vec<String>,
    runner_cert_ttl_secs: u64,
}

impl ControlPlane {
    /// Create a control plane, restoring persisted state and CAS tombstones if present.
    pub fn open(
        snapshot_store: Arc<dyn SnapshotStore>,
        cas: Arc<MultiBackendCas>,
        notifier: Arc<dyn ApprovalNotifier>,
    ) -> Result<Arc<Self>, StorageError> {
        Self::open_with_options(
            snapshot_store,
            cas,
            notifier,
            ControlPlaneOptions::default(),
        )
    }

    /// Create a control plane with optional Postgres, Restate ingress, and OpenBao adapters.
    pub fn open_with_options(
        snapshot_store: Arc<dyn SnapshotStore>,
        cas: Arc<MultiBackendCas>,
        notifier: Arc<dyn ApprovalNotifier>,
        options: ControlPlaneOptions,
    ) -> Result<Arc<Self>, StorageError> {
        let mut restored = snapshot_store.load()?.unwrap_or_default();
        cas.restore_tombstones(restored.cas_tombstones.iter().cloned());
        if let Some(cloud_policy) = options.cloud_policy {
            restored.cloud.policy = cloud_policy;
        }
        if let Some(escalation_policy) = options.escalation_policy {
            restored.escalation.policy = escalation_policy;
        }

        let restate = match options.restate_client {
            Some(client) => Arc::new(RestateAwakeableRegistry::with_remote(client)),
            None => Arc::new(RestateAwakeableRegistry::new()),
        };
        for approval in restored.broker.approvals.values() {
            if approval.status == ApprovalStatus::Pending {
                restate.register(
                    approval.awakeable_id.clone(),
                    approval.request.session_id.to_string(),
                    approval.created_at_ms,
                );
            }
        }

        let mut streams = BTreeMap::new();
        for sid in restored.sessions.keys() {
            let (tx, _) = broadcast::channel(1024);
            streams.insert(sid.clone(), tx);
        }

        let mut topic_streams = BTreeMap::new();
        for topic in restored.pubsub.topics.keys() {
            let (tx, _) = broadcast::channel(256);
            topic_streams.insert(topic.clone(), tx);
        }

        let classifier = match options.llm_classifier {
            Some(cfg) => EventDrivenClassifier::with_llm(cfg).unwrap_or_default(),
            None => EventDrivenClassifier::new(),
        };

        let tiered_notifier = options
            .tiered_notifier
            .unwrap_or_else(|| Arc::new(RecordingTieredNotifier::new()));
        let llm_gateway = match options.llm_gateway {
            Some(gw) => gw,
            None => Arc::new(
                LlmGateway::new(
                    options.pg.clone(),
                    options.openbao.as_ref().map(|c| c.address().to_string()),
                    options.openbao_ephemeral_token.clone(),
                )
                .map_err(|err| StorageError::Database(err.to_string()))?,
            ),
        };

        let authorizer: Arc<dyn Authorizer> = options
            .authorizer
            .unwrap_or_else(|| Arc::new(CedarAuthorizer::new()));
        let tab_access = Arc::new(TabAccessRegistry::new(
            "vakhta.internal",
            options
                .tab_reconnect_grace_secs
                .unwrap_or(DEFAULT_RECONNECT_GRACE_SECS),
        ));

        Ok(Arc::new(Self {
            inner: RwLock::new(restored),
            persist_seq: AtomicU64::new(0),
            persist_lock: std::sync::Mutex::new(0),
            streams: RwLock::new(streams),
            topic_streams: RwLock::new(topic_streams),
            snapshot_store,
            cas,
            notifier,
            tiered_notifier,
            restate,
            pg: options.pg,
            openbao: options.openbao,
            openbao_ephemeral_token: options.openbao_ephemeral_token,
            require_spiffe_auth: options.require_spiffe_auth,
            mtls_enforced: options.mtls_enforced,
            classifier,
            nixbuild_policy: options.nixbuild_policy,
            runner_pool: Arc::new(RunnerPool::new()),
            llm_gateway,
            authorizer,
            authz_state: RwLock::new(AuthzPolicyState::default()),
            tab_access,
            device_auth: Arc::new(DeviceAuthRegistry::new()),
            cloud_drivers: RwLock::new(options.cloud_drivers),
            tailscale_broker: RwLock::new(options.tailscale_broker),
            nebula_ca: options.nebula_ca.unwrap_or_default(),
            vakhta_nebula_ca: options.vakhta_nebula_ca,
            mtls_client_ca_pem: options.mtls_client_ca_pem,
            openbao_ssh_ca_pubkey: RwLock::new(options.openbao_ssh_ca_pubkey),
            nixbuild_configured: RwLock::new(false),
            provider_load_errors: RwLock::new(BTreeMap::new()),
            auto_renew_hosts: options
                .auto_renew_hosts
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
            runner_cert_ttl_secs: options
                .runner_cert_ttl_secs
                .unwrap_or(DEFAULT_RUNNER_CERT_TTL_SECS)
                .clamp(MIN_RUNNER_CERT_TTL_SECS, MAX_RUNNER_CERT_TTL_SECS),
        }))
    }

    /// Return true when `host_id` matches any configured auto-renewal host pattern.
    #[must_use]
    pub fn is_auto_renew_host(&self, host_id: &str) -> bool {
        self.auto_renew_hosts
            .iter()
            .any(|pattern| host_matches_auto_renew_pattern(pattern, host_id))
    }

    /// Hydrate dynamic authorization state (principals, bundles, grants, Cedar policies, and
    /// session shares) from PostgreSQL into the control plane on startup.
    pub async fn load_authz_from_pg(&self) -> Result<(), StorageError> {
        let Some(ref pg) = self.pg else {
            return Ok(());
        };
        let principals = pg.list_authz_principals().await?;
        let bundles = pg.list_permission_bundles().await?;
        let grants = pg.list_principal_grants().await?;
        let policies = pg.list_cedar_policies().await?;
        let shares = pg.list_session_shares(None).await?;
        let tag_rules = pg.list_tag_share_rules(None).await?;
        let hardware_devices = pg.list_hardware_devices(None).await?;

        let mut guard = self.authz_state.write().expect("authz lock poisoned");
        guard.principals = principals
            .into_iter()
            .map(|r| (r.spiffe_id.clone(), r))
            .collect();
        guard.bundles = bundles.into_iter().map(|r| (r.name.clone(), r)).collect();
        guard.grants = grants
            .into_iter()
            .map(|r| (r.grant_id.clone(), r))
            .collect();
        guard.cedar_policies = policies
            .into_iter()
            .map(|r| (r.policy_id.clone(), r))
            .collect();
        guard.session_shares = shares
            .into_iter()
            .map(|r| (r.share_id.clone(), r))
            .collect();
        guard.tag_share_rules = tag_rules
            .into_iter()
            .map(|r| (r.rule_id.clone(), r))
            .collect();
        drop(guard);
        self.device_auth.load_records(hardware_devices);
        Ok(())
    }

    /// Reconcile automatic tag-based default shares for `session` against its owner's tag rules.
    async fn reconcile_tag_shares_for_session(
        &self,
        session: &SessionState,
    ) -> Result<Vec<SessionShareRecord>, ApiError> {
        if session.owner_spiffe_id.is_empty() {
            return Ok(Vec::new());
        }
        let ts = now_ms();
        let sid_str = session.session_id.as_str().to_string();
        let owner = session.owner_spiffe_id.clone();

        let (to_upsert, to_revoke): (Vec<SessionShareRecord>, Vec<SessionShareRecord>) = {
            let mut guard = self.authz_state.write().expect("authz lock poisoned");
            let matching_rules: Vec<TagShareRuleRecord> = guard
                .tag_share_rules
                .values()
                .filter(|rule| {
                    rule.owner_spiffe_id == owner
                        && rule.grantee_spiffe_id != owner
                        && session.tags.contains(&rule.tag)
                })
                .cloned()
                .collect();

            let mut matched_share_ids = BTreeSet::new();
            let mut upserts = Vec::new();

            for rule in matching_rules {
                let share_id = format!("tagrule:{}:{}", rule.rule_id, sid_str);
                matched_share_ids.insert(share_id.clone());

                let existing = guard.session_shares.get(&share_id).cloned();
                let auto_accept = rule.mode == "read_only"
                    || (rule.mode == "collaborative" && rule.grantee_cost_pct == 0);
                let (status, accepted_at_ms, join_turn_seq, created_at_ms) = match existing {
                    Some(prev) if prev.revoked_at_ms.is_none() => (
                        prev.status,
                        prev.accepted_at_ms,
                        prev.join_turn_seq,
                        prev.created_at_ms,
                    ),
                    _ => {
                        if auto_accept {
                            ("accepted".to_string(), Some(ts), Some(session.next_seq), ts)
                        } else {
                            ("pending".to_string(), None, None, ts)
                        }
                    }
                };

                let rec = SessionShareRecord {
                    share_id: share_id.clone(),
                    session_id: sid_str.clone(),
                    owner_spiffe_id: owner.clone(),
                    grantee_spiffe_id: rule.grantee_spiffe_id.clone(),
                    mode: rule.mode.clone(),
                    permissions: rule.permissions.clone(),
                    invite_brief: Some(format!("auto-shared via tag '{}'", rule.tag)),
                    invite_goal: None,
                    billing_mode: rule.billing_mode.clone(),
                    grantee_cost_pct: rule.grantee_cost_pct,
                    sunk_cost_usd_at_invite: 0.0,
                    join_turn_seq,
                    status,
                    accepted_at_ms,
                    revoked_at_ms: None,
                    revoked_by: None,
                    revoke_reason: None,
                    created_at_ms,
                    updated_at_ms: ts,
                };
                guard.session_shares.insert(share_id, rec.clone());
                upserts.push(rec);
            }

            let mut revokes = Vec::new();
            for share in guard.session_shares.values_mut() {
                if share.session_id == sid_str
                    && share.share_id.starts_with("tagrule:")
                    && share.revoked_at_ms.is_none()
                    && !matched_share_ids.contains(&share.share_id)
                {
                    share.status = "revoked".to_string();
                    share.revoked_at_ms = Some(ts);
                    share.revoked_by = Some(owner.clone());
                    share.revoke_reason = Some("tag share rule no longer matched".to_string());
                    share.updated_at_ms = ts;
                    revokes.push(share.clone());
                }
            }
            (upserts, revokes)
        };

        if let Some(ref pg) = self.pg {
            for rec in to_upsert.iter().chain(to_revoke.iter()) {
                pg.upsert_session_share(rec).await?;
            }
        }
        Ok(to_upsert)
    }

    #[must_use]
    pub fn authorizer(&self) -> &Arc<dyn Authorizer> {
        &self.authorizer
    }

    fn caller_principal(
        &self,
        peer: Option<&MtlsPeerIdentity>,
        headers: &HeaderMap,
    ) -> Result<AuthzPrincipal, ApiError> {
        let identity = resolve_caller_spiffe(peer, headers, self.mtls_enforced)?;
        Ok(AuthzPrincipal::from_spiffe(identity.as_ref()))
    }

    /// Generate a collision-free memorable `<noun>-<adjective>-<noun>-<number>` session ID.
    fn generate_unique_session_id(
        &self,
        existing: &BTreeMap<SessionId, SessionState>,
        ts: u64,
    ) -> SessionId {
        for attempt in 0..64u64 {
            let seq = GENERATED_SESSION_COUNTER.fetch_add(1, Ordering::Relaxed);
            let salt = ts
                .wrapping_mul(0x517C_C1B7_2722_0A95)
                .wrapping_add(seq)
                .wrapping_add(attempt.wrapping_mul(31));
            let candidate = generate_memorable_session_id(salt);
            if !existing.contains_key(&candidate) {
                return candidate;
            }
        }
        let seq = GENERATED_SESSION_COUNTER.fetch_add(1, Ordering::Relaxed);
        SessionId::new(format!("sess-{ts:x}-{seq:x}"))
    }

    /// Resolve a user-supplied exact or fuzzy session selector against sessions visible to `principal`.
    ///
    /// Exact matches return immediately so downstream authorization produces `403` rather than `404`
    /// for unauthorized exact IDs. Fuzzy matching searches only sessions the caller can list/view
    /// and fails with `409 Conflict` when ambiguous.
    fn resolve_session_id(
        &self,
        principal: &AuthzPrincipal,
        raw_id: &str,
    ) -> Result<SessionId, ApiError> {
        let trimmed = raw_id.trim();
        if trimmed.is_empty() {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "session_id cannot be empty",
            ));
        }
        let guard = self.inner.read().expect("lock poisoned");
        let exact = SessionId::new(trimmed);
        if guard.sessions.contains_key(&exact) {
            return Ok(exact);
        }
        let visible: Vec<String> = guard
            .sessions
            .iter()
            .filter(|(_, session)| {
                if principal.kind == "session" {
                    return true;
                }
                let res = self.session_authz_resource(session);
                self.is_authorized(principal, VakhtaAction::SessionList, res.clone())
                    || self.is_authorized(principal, VakhtaAction::SessionReadMetadata, res)
            })
            .map(|(sid, _)| sid.as_str().to_string())
            .collect();
        drop(guard);

        resolve_session_id_fuzzy(trimmed, visible.iter().map(String::as_str)).map_err(|err| {
            match err {
                SessionLookupError::Ambiguous { .. } => {
                    ApiError::new(StatusCode::CONFLICT, err.to_string())
                }
                SessionLookupError::NotFound { .. } => {
                    ApiError::new(StatusCode::NOT_FOUND, err.to_string())
                }
            }
        })
    }

    /// Resolve an exact or fuzzy session selector without principal scoping (for internal/runner endpoints).
    fn resolve_session_id_any(&self, raw_id: &str) -> Result<SessionId, ApiError> {
        let trimmed = raw_id.trim();
        if trimmed.is_empty() {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "session_id cannot be empty",
            ));
        }
        let guard = self.inner.read().expect("lock poisoned");
        let exact = SessionId::new(trimmed);
        if guard.sessions.contains_key(&exact) {
            return Ok(exact);
        }
        let all: Vec<String> = guard
            .sessions
            .keys()
            .map(|sid| sid.as_str().to_string())
            .collect();
        drop(guard);

        resolve_session_id_fuzzy(trimmed, all.iter().map(String::as_str)).map_err(|err| match err {
            SessionLookupError::Ambiguous { .. } => {
                ApiError::new(StatusCode::CONFLICT, err.to_string())
            }
            SessionLookupError::NotFound { .. } => {
                ApiError::new(StatusCode::NOT_FOUND, err.to_string())
            }
        })
    }

    fn session_authz_resource(&self, session: &SessionState) -> AuthzResource {
        let runner = self.runner_pool.get(&session.host_id);
        let (runner_tenancy, runner_owner_spiffe_id, runner_allow_collaborators) = match runner {
            Some(r) => (
                r.tenancy,
                r.owner_spiffe_id.unwrap_or_default(),
                r.allow_collaborators,
            ),
            None => ("fleet".to_string(), String::new(), true),
        };
        AuthzResource::Session {
            session_id: session.session_id.as_str().to_string(),
            owner_spiffe_id: session.owner_spiffe_id.clone(),
            origin_owner_spiffe_id: session.effective_origin_owner().to_string(),
            host_id: session.host_id.as_str().to_string(),
            halted_by_revocation: session.halted_by_revocation,
            runner_tenancy,
            runner_owner_spiffe_id,
            runner_allow_collaborators,
        }
    }

    fn authorize_tab_principal(
        &self,
        principal: &AuthzPrincipal,
        action: VakhtaAction,
        resource: AuthzResource,
        now: u64,
    ) -> Result<AuthzDecision, ApiError> {
        let grant = self
            .tab_access
            .resolve_active_grant(&principal.spiffe_id, now)
            .map_err(|reason| ApiError::new(StatusCode::FORBIDDEN, reason))?;

        let res_label = resource.resource_uid();
        if !grant.granted_permissions.contains(action.as_str()) {
            self.tab_access.record_audit(
                &grant.request_id,
                action.as_str(),
                &res_label,
                false,
                now,
            );
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                format!(
                    "ephemeral tab grant '{}' does not include privilege '{}'",
                    grant.request_id,
                    action.as_str()
                ),
            ));
        }

        if let AuthzResource::Session { ref session_id, .. } = resource {
            if let Some(ref allowed_sessions) = grant.granted_session_ids {
                if !allowed_sessions.contains(session_id) {
                    self.tab_access.record_audit(
                        &grant.request_id,
                        action.as_str(),
                        &res_label,
                        false,
                        now,
                    );
                    return Err(ApiError::new(
                        StatusCode::FORBIDDEN,
                        format!(
                            "ephemeral tab grant '{}' is not authorized for session '{}'",
                            grant.request_id, session_id
                        ),
                    ));
                }
            }
        }

        // Delegate resource-level boundary enforcement to the approver's live Cedar principal.
        let approver_principal = SpiffeIdentity::parse(&grant.approver_spiffe_id)
            .ok()
            .map(|id| AuthzPrincipal::from_spiffe(Some(&id)))
            .unwrap_or_else(|| AuthzPrincipal {
                spiffe_id: grant.approver_spiffe_id.clone(),
                kind: "human".to_string(),
                attributes: BTreeMap::new(),
            });
        let req = AuthzRequest {
            principal: approver_principal,
            action,
            resource,
            now_ms: now,
        };
        let state = self.authz_state.read().expect("authz lock poisoned");
        let decision = self
            .authorizer
            .authorize(&req, &state)
            .map_err(ApiError::from)?;
        self.tab_access.record_audit(
            &grant.request_id,
            action.as_str(),
            &res_label,
            decision.allowed,
            now,
        );
        if !decision.allowed {
            return Err(ApiError::new(StatusCode::FORBIDDEN, decision.reason));
        }
        eprintln!(
            "[audit:tab-access] grant={} approver={} action={} resource={} allowed=true",
            grant.request_id,
            grant.approver_spiffe_id,
            action.as_str(),
            res_label
        );
        Ok(decision)
    }

    fn authorize(
        &self,
        principal: &AuthzPrincipal,
        action: VakhtaAction,
        resource: AuthzResource,
    ) -> Result<AuthzDecision, ApiError> {
        let now = now_ms();
        if TabAccessRegistry::is_tab_principal(&principal.spiffe_id) {
            return self.authorize_tab_principal(principal, action, resource, now);
        }
        let req = AuthzRequest {
            principal: principal.clone(),
            action,
            resource,
            now_ms: now,
        };
        let state = self.authz_state.read().expect("authz lock poisoned");
        let decision = self
            .authorizer
            .authorize(&req, &state)
            .map_err(ApiError::from)?;
        if !decision.allowed {
            return Err(ApiError::new(StatusCode::FORBIDDEN, decision.reason));
        }
        Ok(decision)
    }

    fn is_authorized(
        &self,
        principal: &AuthzPrincipal,
        action: VakhtaAction,
        resource: AuthzResource,
    ) -> bool {
        let now = now_ms();
        if TabAccessRegistry::is_tab_principal(&principal.spiffe_id) {
            return self
                .authorize_tab_principal(principal, action, resource, now)
                .is_ok();
        }
        let req = AuthzRequest {
            principal: principal.clone(),
            action,
            resource,
            now_ms: now,
        };
        let state = self.authz_state.read().expect("authz lock poisoned");
        self.authorizer
            .authorize(&req, &state)
            .map(|d| d.allowed)
            .unwrap_or(false)
    }

    #[must_use]
    pub fn runner_pool(&self) -> &Arc<RunnerPool> {
        &self.runner_pool
    }

    #[must_use]
    pub fn llm_gateway(&self) -> &Arc<LlmGateway> {
        &self.llm_gateway
    }

    #[must_use]
    pub fn mtls_enforced(&self) -> bool {
        self.mtls_enforced
    }

    #[must_use]
    pub fn cas(&self) -> &Arc<MultiBackendCas> {
        &self.cas
    }

    #[must_use]
    pub fn restate(&self) -> &Arc<RestateAwakeableRegistry> {
        &self.restate
    }

    #[must_use]
    pub fn pg(&self) -> Option<&PgProjectionStore> {
        self.pg.as_ref()
    }

    #[must_use]
    pub fn openbao(&self) -> Option<&OpenBaoClient> {
        self.openbao.as_ref()
    }

    pub(crate) fn openbao_token(&self) -> Option<&str> {
        self.openbao_ephemeral_token.as_deref()
    }

    pub(crate) fn openbao_ssh_ca_pubkey(&self) -> Option<String> {
        self.openbao_ssh_ca_pubkey
            .read()
            .expect("lock poisoned")
            .clone()
    }

    pub(crate) fn set_openbao_ssh_ca_pubkey(&self, pubkey: Option<String>) {
        *self.openbao_ssh_ca_pubkey.write().expect("lock poisoned") = pubkey;
    }

    pub(crate) fn nixbuild_policy(&self) -> &NixBuildPolicy {
        &self.nixbuild_policy
    }

    pub(crate) fn nixbuild_configured(&self) -> bool {
        *self.nixbuild_configured.read().expect("lock poisoned")
    }

    pub(crate) fn set_nixbuild_configured(&self, configured: bool) {
        *self.nixbuild_configured.write().expect("lock poisoned") = configured;
    }

    pub(crate) fn nebula_ca(&self) -> &EphemeralNebulaCa {
        &self.nebula_ca
    }

    pub(crate) fn tailscale_broker(&self) -> Option<TailscaleBroker> {
        self.tailscale_broker.read().expect("lock poisoned").clone()
    }

    pub(crate) fn set_tailscale_broker(&self, broker: Option<TailscaleBroker>) {
        *self.tailscale_broker.write().expect("lock poisoned") = broker;
    }

    pub(crate) fn cloud_driver(
        &self,
        kind: vakhta_core::cloud::CloudProviderKind,
    ) -> Option<Arc<dyn CloudProviderDriver>> {
        self.cloud_drivers
            .read()
            .expect("lock poisoned")
            .get(&kind)
            .cloned()
    }

    pub(crate) fn set_cloud_driver(
        &self,
        kind: vakhta_core::cloud::CloudProviderKind,
        driver: Arc<dyn CloudProviderDriver>,
    ) {
        self.cloud_drivers
            .write()
            .expect("lock poisoned")
            .insert(kind, driver);
    }

    pub(crate) fn remove_cloud_driver(&self, kind: vakhta_core::cloud::CloudProviderKind) {
        self.cloud_drivers
            .write()
            .expect("lock poisoned")
            .remove(&kind);
    }

    pub(crate) fn configured_cloud_driver_kinds(
        &self,
    ) -> Vec<vakhta_core::cloud::CloudProviderKind> {
        self.cloud_drivers
            .read()
            .expect("lock poisoned")
            .keys()
            .copied()
            .collect()
    }

    pub(crate) fn provider_load_error(&self, provider: &str) -> Option<String> {
        self.provider_load_errors
            .read()
            .expect("lock poisoned")
            .get(provider)
            .cloned()
    }

    pub(crate) fn set_provider_load_error(&self, provider: &str, err: Option<String>) {
        let mut guard = self.provider_load_errors.write().expect("lock poisoned");
        match err {
            Some(msg) => {
                guard.insert(provider.to_string(), msg);
            }
            None => {
                guard.remove(provider);
            }
        }
    }

    pub(crate) fn inner_read(&self) -> std::sync::RwLockReadGuard<'_, ControlPlaneSnapshot> {
        self.inner.read().expect("lock poisoned")
    }

    pub(crate) fn inner_write(&self) -> std::sync::RwLockWriteGuard<'_, ControlPlaneSnapshot> {
        self.inner.write().expect("lock poisoned")
    }

    pub(crate) fn persist_snapshot_locked(
        &self,
        guard: std::sync::RwLockWriteGuard<'_, ControlPlaneSnapshot>,
    ) -> Result<(), ApiError> {
        self.persist_locked(guard)
    }

    pub(crate) fn register_restate_awakeable(
        &self,
        awakeable_id: String,
        session_id: String,
        created_at_ms: u64,
    ) {
        self.restate
            .register(awakeable_id, session_id, created_at_ms);
    }

    pub(crate) async fn dispatch_approval_escalation(
        &self,
        approval: &ApprovalRequest,
    ) -> Result<(), ApiError> {
        self.start_approval_escalation(approval).await
    }

    pub(crate) fn caller_principal_pub(
        &self,
        peer: Option<&MtlsPeerIdentity>,
        headers: &HeaderMap,
    ) -> Result<AuthzPrincipal, ApiError> {
        self.caller_principal(peer, headers)
    }

    pub(crate) fn authorize_pub(
        &self,
        principal: &AuthzPrincipal,
        action: VakhtaAction,
        resource: AuthzResource,
    ) -> Result<(), ApiError> {
        self.authorize(principal, action, resource).map(|_| ())
    }

    pub(crate) fn resolve_session_id_pub(
        &self,
        principal: &AuthzPrincipal,
        raw_id: &str,
    ) -> Result<SessionId, ApiError> {
        self.resolve_session_id(principal, raw_id)
    }

    #[must_use]
    pub fn tiered_notifier(&self) -> &Arc<dyn TieredNotifier> {
        &self.tiered_notifier
    }

    /// Snapshot state under `guard`, release `cp.inner.write()` immediately, then serialize and
    /// write to `snapshot_store` under `persist_lock` with monotonic sequence fencing so out-of-order
    /// writers never overwrite a newer snapshot with a stale one.
    fn persist_locked(
        &self,
        mut guard: std::sync::RwLockWriteGuard<'_, ControlPlaneSnapshot>,
    ) -> Result<(), ApiError> {
        guard.cas_tombstones = self.cas.tombstones();
        let seq = self.persist_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let snapshot = guard.clone();
        drop(guard);

        let mut last_persisted = self.persist_lock.lock().expect("persist lock poisoned");
        if seq <= *last_persisted {
            return Ok(());
        }
        self.snapshot_store
            .save(&snapshot)
            .map_err(ApiError::from)?;
        *last_persisted = seq;
        Ok(())
    }

    fn channel_for(&self, session_id: &SessionId) -> broadcast::Sender<SessionBroadcastEvent> {
        let mut streams = self.streams.write().expect("lock poisoned");
        streams
            .entry(session_id.clone())
            .or_insert_with(|| broadcast::channel(1024).0)
            .clone()
    }

    fn publish_delta(&self, delta: &SemanticDelta) {
        let tx = self.channel_for(&delta.session_id);
        let _ = tx.send(SessionBroadcastEvent::Delta(delta.clone()));
    }

    fn publish_stream_chunk_event(&self, chunk: &SessionStreamChunk) {
        let tx = self.channel_for(&chunk.session_id);
        let _ = tx.send(SessionBroadcastEvent::Chunk(chunk.clone()));
    }

    fn topic_channel_for(&self, topic: &str) -> broadcast::Sender<TopicMessage> {
        let mut streams = self.topic_streams.write().expect("lock poisoned");
        streams
            .entry(topic.to_string())
            .or_insert_with(|| broadcast::channel(256).0)
            .clone()
    }

    fn publish_topic_message(&self, message: &TopicMessage) {
        let tx = self.topic_channel_for(&message.topic);
        let _ = tx.send(message.clone());
    }

    /// Reap expired runners, release their non-terminated sessions back to `Pending`,
    /// persist the snapshot and PG projection, and wake live polling runners.
    async fn reap_expired_runners(
        &self,
        now: u64,
    ) -> Result<(Vec<HostId>, Vec<SessionId>), ApiError> {
        let reaped_hosts = self.runner_pool.reap_expired_hosts(now);
        if reaped_hosts.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }

        struct ReleasedSessionUpdate {
            delta: SemanticDelta,
            session: SessionState,
            embedding: Vec<f32>,
        }

        let reaped_set: BTreeSet<HostId> = reaped_hosts.iter().cloned().collect();
        let (released_ids, released_updates) = {
            let mut guard = self.inner.write().expect("lock poisoned");
            let target_ids: Vec<SessionId> = guard
                .sessions
                .iter()
                .filter(|(_, session)| {
                    session.status != SessionStatus::Terminated
                        && reaped_set.contains(&session.host_id)
                })
                .map(|(sid, _)| sid.clone())
                .collect();

            let mut updates = Vec::with_capacity(target_ids.len());
            let mut ids = Vec::with_capacity(target_ids.len());
            for sid in target_ids {
                if let Some(session) = guard.sessions.get_mut(&sid) {
                    if let Ok(delta) = session.release_to_pool("runner_lease_expired", now) {
                        let snapshot_session = session.clone();
                        let updated_cls = guard.classifier.update_host(
                            &sid,
                            snapshot_session.host_id.clone(),
                            now,
                        );
                        let embedding = guard
                            .memory
                            .session_profiles
                            .get(&sid)
                            .map(|p| p.embedding.clone())
                            .unwrap_or_default();
                        ids.push(sid);
                        updates.push((
                            ReleasedSessionUpdate {
                                delta,
                                session: snapshot_session,
                                embedding,
                            },
                            updated_cls,
                        ));
                    }
                }
            }
            if !updates.is_empty() {
                self.persist_locked(guard)?;
            }
            (ids, updates)
        };

        for (update, updated_cls) in &released_updates {
            self.publish_delta(&update.delta);
            if let Some(ref pg) = self.pg {
                let _ = pg.upsert_session(&update.session, &update.embedding).await;
                let _ = pg.append_turn_digest(&update.delta, None).await;
                let _ = pg
                    .upsert_classifier_tags(&update.session.session_id, updated_cls)
                    .await;
            }
        }
        if !released_updates.is_empty() {
            self.runner_pool.notify();
        }

        Ok((reaped_hosts, released_ids))
    }

    /// Atomically claim/pop the next work item for `host_id` and persist any claim transition.
    async fn try_take_work_for_runner(
        &self,
        host_id: &HostId,
        now: u64,
    ) -> Result<Option<RunnerWorkItem>, ApiError> {
        let (mut claimed, emb, updated_cls, steer_facet) = {
            let mut guard = self.inner.write().expect("lock poisoned");
            let claimed = self
                .runner_pool
                .take_work_for_runner(host_id, &mut guard.sessions, now);
            let Some(claimed) = claimed else {
                return Ok(None);
            };
            let steer_facet = if let RunnerWorkItem::Steer { ref session_id, .. } = claimed.work {
                Some(guard.classifier.effective(session_id).facet)
            } else {
                None
            };
            let (emb, updated_cls) = if let Some(ref session) = claimed.claimed_session {
                let cls =
                    guard
                        .classifier
                        .update_host(&session.session_id, session.host_id.clone(), now);
                let emb = guard
                    .memory
                    .session_profiles
                    .get(&session.session_id)
                    .map(|p| p.embedding.clone())
                    .unwrap_or_default();
                self.persist_locked(guard)?;
                (emb, Some(cls))
            } else {
                drop(guard);
                (Vec::new(), None)
            };
            (claimed, emb, updated_cls, steer_facet)
        };

        if let RunnerWorkItem::Steer {
            ref prompt,
            ref mut recommended_model,
            ..
        } = claimed.work
        {
            if let Ok(Some(rec)) = self
                .llm_gateway
                .recommend_model(Some(prompt), steer_facet.as_deref(), None)
                .await
            {
                *recommended_model = serde_json::to_value(rec).ok();
            }
        }

        if let Some(ref delta) = claimed.claim_delta {
            self.publish_delta(delta);
            if let Some(ref pg) = self.pg {
                if let Some(ref session) = claimed.claimed_session {
                    let _ = pg.upsert_session(session, &emb).await;
                    if let Some(ref cls) = updated_cls {
                        let _ = pg.upsert_classifier_tags(&session.session_id, cls).await;
                    }
                }
                let _ = pg.append_turn_digest(delta, None).await;
            }
            self.runner_pool.notify();
        }

        Ok(Some(claimed.work))
    }

    /// Dispatch Tier 1 (`ntfy`) immediately and schedule Restate delayed escalation + default-deny timers.
    async fn start_approval_escalation(&self, approval: &ApprovalRequest) -> Result<(), ApiError> {
        let ts = now_ms();
        let policy = {
            let mut guard = self.inner.write().expect("lock poisoned");
            let _ = guard.escalation.record_dispatch(
                approval.approval_id.clone(),
                approval.awakeable_id.clone(),
                EscalationTier::Tier1Ntfy,
                EscalationTier::Tier1Ntfy.default_channel(),
                ts,
            );
            let policy = guard.escalation.policy.clone();
            self.persist_locked(guard)?;
            policy
        };

        let _ = self
            .notifier
            .notify(ApprovalNotification::from(approval))
            .await;
        let _ = self
            .tiered_notifier
            .send_escalation(EscalationAlert::opaque_from_approval(
                approval,
                EscalationTier::Tier1Ntfy,
            ))
            .await;

        let sid = approval.request.session_id.as_str();
        let t2_idem = format!("escalate-t2-{}", approval.approval_id);
        self.restate
            .send_delayed_session_handler(
                sid,
                "escalate_approval_tier2",
                policy.tier2_delay_ms,
                serde_json::json!({
                    "approval_id": approval.approval_id,
                    "awakeable_id": approval.awakeable_id,
                    "tier": EscalationTier::Tier2SmsEmail,
                }),
                Some(&t2_idem),
            )
            .await?;

        if policy.voice_enabled {
            let t3_idem = format!("escalate-t3-{}", approval.approval_id);
            self.restate
                .send_delayed_session_handler(
                    sid,
                    "escalate_approval_tier3",
                    policy.tier3_delay_ms,
                    serde_json::json!({
                        "approval_id": approval.approval_id,
                        "awakeable_id": approval.awakeable_id,
                        "tier": EscalationTier::Tier3Voice,
                    }),
                    Some(&t3_idem),
                )
                .await?;
        }

        let timeout_idem = format!("escalate-timeout-{}", approval.approval_id);
        self.restate
            .send_delayed_session_handler(
                sid,
                "approval_default_deny",
                policy.default_deny_delay_ms,
                serde_json::json!({
                    "approval_id": approval.approval_id,
                    "awakeable_id": approval.awakeable_id,
                    "tier": EscalationTier::DefaultDenyTimeout,
                }),
                Some(&timeout_idem),
            )
            .await?;

        Ok(())
    }
}

/// Build the HTTP/JSON + SSE `axum` router for the control plane.
pub fn build_router(state: Arc<ControlPlane>) -> Router {
    let v1_routes = Router::new()
        .route("/v1/sessions", post(create_session).get(list_sessions))
        .route("/v1/sessions/{id}", get(get_session).delete(delete_session))
        .route("/v1/sessions/{id}/deltas", post(append_delta))
        .route("/v1/sessions/{id}/stream", post(publish_stream_chunk))
        .route("/v1/sessions/{id}/question", post(report_session_question))
        .route("/v1/sessions/{id}/steer", post(steer_session))
        .route("/v1/sessions/{id}/fork", post(fork_session))
        .route(
            "/v1/sessions/{id}/shares",
            post(create_session_share).get(list_session_shares),
        )
        .route(
            "/v1/sessions/{id}/shares/{share_id}/accept",
            post(accept_session_share),
        )
        .route(
            "/v1/sessions/{id}/shares/{share_id}/decline",
            post(decline_session_share),
        )
        .route(
            "/v1/sessions/{id}/shares/{share_id}/revoke",
            post(revoke_session_share),
        )
        .route("/v1/shares/incoming", get(list_incoming_shares))
        .route(
            "/v1/shares/tag-rules",
            get(list_tag_share_rules).post(upsert_tag_share_rule),
        )
        .route(
            "/v1/shares/tag-rules/{rule_id}",
            delete(delete_tag_share_rule),
        )
        .route("/v1/sessions/{id}/tags", post(update_session_tags))
        .route(
            "/v1/authz/bundles",
            get(list_authz_bundles).post(upsert_authz_bundle),
        )
        .route("/v1/authz/bundles/{name}", delete(delete_authz_bundle))
        .route(
            "/v1/authz/grants",
            get(list_authz_grants).post(create_authz_grant),
        )
        .route("/v1/authz/grants/{grant_id}", delete(revoke_authz_grant))
        .route("/v1/authz/policies", get(list_authz_policies))
        .route(
            "/v1/authz/policies/{policy_id}",
            put(upsert_authz_policy).delete(delete_authz_policy),
        )
        .route("/v1/authz/check", post(check_authz_decision))
        .route("/v1/sessions/{id}/migrate", post(migrate_session))
        .route(
            "/v1/sessions/{id}/pin",
            post(pin_session).delete(unpin_session),
        )
        .route("/v1/sessions/{id}/events", get(stream_session_events))
        .route("/v1/sessions/{id}/override", post(override_classification))
        .route("/v1/sessions/{id}/classify", post(apply_classification))
        .route("/v1/sessions/{id}/pty/open", post(pty_open))
        .route("/v1/sessions/{id}/pty/read", post(pty_read))
        .route("/v1/sessions/{id}/pty/write", post(pty_write))
        .route("/v1/sessions/{id}/pty/resize", post(pty_resize))
        .route("/v1/sessions/{id}/pty/close", post(pty_close))
        .route("/v1/sessions/{id}/mcp", post(session_mcp))
        .route("/v1/sessions/{id}/driver/acquire", post(driver_acquire))
        .route("/v1/sessions/{id}/driver/heartbeat", post(driver_heartbeat))
        .route(
            "/v1/sessions/{id}/driver/checkpoint",
            post(driver_checkpoint),
        )
        .route("/v1/sessions/{id}/driver/release", post(driver_release))
        .route(
            "/v1/sessions/{id}/artifacts",
            get(list_session_artifacts).post(post_session_artifact),
        )
        .route("/v1/runners", get(list_runners))
        .route("/v1/runners/register", post(register_runner))
        .route("/v1/runners/heartbeat", post(runner_heartbeat))
        .route("/v1/runners/poll", post(poll_runner))
        .route("/v1/runners/renew-cert", post(renew_runner_cert))
        .route(
            "/v1/runners/auto-renew-policy",
            get(get_runner_auto_renew_policy),
        )
        .route(
            "/v1/runners/pty-result/{op_id}",
            post(complete_runner_pty_op),
        )
        .route("/v1/classifier/rules", get(list_classifier_rules))
        .route("/v1/cas", post(put_cas_object))
        .route("/v1/cas/{digest}", get(get_cas_object))
        .route("/v1/capabilities/request", post(request_capability))
        .route("/v1/providers/nixbuild/submit", post(submit_nixbuild))
        .route(
            "/v1/compute/hosts",
            post(register_compute_host).get(list_compute_hosts),
        )
        .route("/v1/compute/schedule", post(schedule_compute_workload))
        .route("/v1/compute/catalog", get(get_compute_catalog))
        .route("/v1/compute/targets", post(upsert_compute_target))
        .route(
            "/v1/compute/targets/{id}",
            get(get_compute_target)
                .put(put_compute_target)
                .delete(delete_compute_target),
        )
        .route("/v1/compute/images", post(register_golden_image))
        .route(
            "/v1/compute/images/{id}",
            get(get_golden_image)
                .put(put_golden_image)
                .delete(delete_golden_image),
        )
        .route("/v1/compute/quotas", get(list_provider_quotas))
        .route(
            "/v1/compute/quotas/{provider}",
            get(get_provider_quota)
                .put(put_provider_quota)
                .delete(delete_provider_quota),
        )
        .route("/v1/compute/providers", get(list_compute_providers))
        .route(
            "/v1/compute/providers/reload",
            post(reload_compute_providers),
        )
        .route(
            "/v1/compute/providers/{provider}",
            get(get_compute_provider)
                .put(put_compute_provider)
                .delete(delete_compute_provider),
        )
        .route("/v1/compute/leases", post(create_compute_lease))
        .route("/v1/compute/leases/{id}", delete(delete_compute_lease))
        .route(
            "/v1/compute/sessions/{id}/preapprove-tailscale",
            post(preapprove_session_tailscale),
        )
        .route("/v1/compute/audit", get(list_compute_audit))
        .route("/v1/cloud/provision", post(provision_cloud))
        .route("/v1/cloud/instances", get(list_cloud_instances))
        .route("/v1/cloud/{id}/attest", post(attest_cloud_instance))
        .route("/v1/cloud/{id}/teardown", post(teardown_cloud_instance))
        .route("/v1/pubsub/publish", post(publish_pubsub_message))
        .route("/v1/pubsub/messages", get(list_pubsub_messages))
        .route("/v1/pubsub/stream", get(stream_pubsub_topic))
        .route(
            "/v1/pubsub/subscriptions",
            post(create_pubsub_subscription).get(list_pubsub_subscriptions),
        )
        .route("/v1/trust-mode", post(set_trust_mode))
        .route("/v1/approvals", get(list_approvals))
        .route("/v1/approvals/{id}/resolve", post(resolve_approval))
        .route("/v1/approvals/{id}/escalate", post(escalate_approval))
        .route(
            "/v1/approvals/{id}/escalations",
            get(list_approval_escalations),
        )
        .route("/v1/audit", get(list_audit))
        .route("/v1/memory/notes", post(add_memory_note))
        .route("/v1/memory/query", post(query_memory))
        .route("/v1/memory/feedback", post(memory_feedback))
        .route("/v1/memory/scrub/{id}", post(scrub_memory_note))
        .route("/v1/memory/alerts", get(list_memory_alerts))
        .route("/v1/certs/sign-csr", post(sign_csr))
        .route("/v1/certs/sign-ssh", post(sign_ssh))
        .route("/v1/repos/providers", get(list_repo_providers))
        .route("/v1/repos/resolve", post(resolve_repo))
        .route(
            "/v1/auth/devices",
            get(list_hardware_devices).post(enroll_hardware_device),
        )
        .route(
            "/v1/auth/devices/{device_id}",
            delete(revoke_hardware_device),
        )
        .route(
            "/v1/auth/devices/{device_id}/permissions",
            patch(update_hardware_device_permissions),
        )
        .route("/v1/search", get(search_digests))
        .route("/v1/stepup/challenge", post(create_stepup_challenge))
        .route("/v1/stepup/challenges", get(list_stepup_challenges))
        .route("/v1/stepup/{id}/verify", post(verify_stepup_challenge))
        .route("/v1/stepup/{id}/reject", post(reject_stepup_challenge))
        .route(
            "/v1/tab-requests",
            get(list_tab_requests).post(create_tab_request),
        )
        .route("/v1/tab-requests/{id}", get(get_tab_request))
        .route(
            "/v1/tab-requests/{id}/events",
            get(stream_tab_request_events),
        )
        .route("/v1/tab-requests/{id}/approve", post(approve_tab_request))
        .route("/v1/tab-requests/{id}/deny", post(deny_tab_request))
        .route("/v1/tab-requests/{id}/revoke", post(revoke_tab_request))
        .route(
            "/v1/tab-requests/{id}/credentials",
            post(fetch_tab_request_credentials),
        )
        .route("/v1/llm/providers", get(list_llm_providers))
        .route("/v1/llm/providers/{name}", delete(delete_llm_provider))
        .route(
            "/v1/llm/providers/{name}/oauth/start",
            post(start_llm_provider_oauth),
        )
        .route("/v1/llm/providers/{name}/login", post(login_llm_provider))
        .route(
            "/v1/llm/providers/{name}/budget",
            patch(update_llm_provider_budget),
        )
        .route(
            "/v1/llm/providers/{name}/credentials",
            get(list_llm_credentials),
        )
        .route(
            "/v1/llm/providers/{name}/credentials/{cred_id}",
            patch(update_llm_credential).delete(delete_llm_credential),
        )
        .route(
            "/v1/llm/providers/{name}/models",
            get(list_llm_provider_models).put(update_llm_provider_models),
        )
        .route(
            "/v1/llm/providers/{name}/models/refresh",
            post(refresh_llm_provider_models),
        )
        .route("/v1/llm/routes", get(list_llm_routes))
        .route("/v1/llm/budgets", get(get_llm_budgets))
        .route("/v1/llm/recommend", post(recommend_llm_model))
        .route("/v1/llm/{route}/{*tail}", any(proxy_llm_request))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_mtls_middleware,
        ));

    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/auth/device/challenge", post(create_device_challenge))
        .route("/v1/auth/device/exchange", post(exchange_device_challenge))
        .merge(v1_routes)
        .with_state(state)
}

async fn enforce_mtls_middleware(
    State(cp): State<Arc<ControlPlane>>,
    req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    if cp.mtls_enforced {
        let verified = req
            .extensions()
            .get::<MtlsPeerIdentity>()
            .and_then(|peer| peer.0.as_ref());
        if verified.is_none() {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "mTLS client certificate with a valid SPIFFE URI SAN is required",
            ));
        }
    }
    Ok(next.run(req).await)
}

#[derive(Debug)]
pub(crate) struct ApiError {
    pub(crate) status: StatusCode,
    pub(crate) message: String,
}

impl ApiError {
    pub(crate) fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = serde_json::json!({ "error": self.message });
        (self.status, Json(body)).into_response()
    }
}

impl From<SessionError> for ApiError {
    fn from(err: SessionError) -> Self {
        let status = match err {
            SessionError::StaleEpoch { .. }
            | SessionError::PinnedToHost { .. }
            | SessionError::ActiveOnDifferentHost { .. }
            | SessionError::DriverLeaseConflict { .. }
            | SessionError::DriverLeaseNotFound { .. } => StatusCode::CONFLICT,
            SessionError::Terminated(_) => StatusCode::GONE,
            _ => StatusCode::BAD_REQUEST,
        };
        Self::new(status, err.to_string())
    }
}

impl From<BrokerError> for ApiError {
    fn from(err: BrokerError) -> Self {
        let status = match err {
            BrokerError::ApprovalNotFound(_) => StatusCode::NOT_FOUND,
            BrokerError::AlreadyResolved(_) => StatusCode::CONFLICT,
        };
        Self::new(status, err.to_string())
    }
}

impl From<MemoryError> for ApiError {
    fn from(err: MemoryError) -> Self {
        let status = match err {
            MemoryError::NoteNotFound(_) => StatusCode::NOT_FOUND,
            MemoryError::InvalidNoteId(_) => StatusCode::BAD_REQUEST,
        };
        Self::new(status, err.to_string())
    }
}

impl From<StorageError> for ApiError {
    fn from(err: StorageError) -> Self {
        let status = match err {
            StorageError::NotFound(_) => StatusCode::NOT_FOUND,
            StorageError::Tombstoned(_) => StatusCode::GONE,
            StorageError::InvalidDigest(_) | StorageError::InvalidEmbeddingDimension { .. } => {
                StatusCode::BAD_REQUEST
            }
            StorageError::Conflict(_) => StatusCode::CONFLICT,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self::new(status, err.to_string())
    }
}

impl From<IdentityError> for ApiError {
    fn from(err: IdentityError) -> Self {
        Self::new(StatusCode::BAD_REQUEST, err.to_string())
    }
}

impl From<OpenBaoError> for ApiError {
    fn from(err: OpenBaoError) -> Self {
        let status = match err {
            OpenBaoError::Identity(_) | OpenBaoError::InvalidCertificate(_) => {
                StatusCode::BAD_REQUEST
            }
            OpenBaoError::AuthRequired => StatusCode::UNAUTHORIZED,
            OpenBaoError::Api { status: 403, .. } => StatusCode::FORBIDDEN,
            _ => StatusCode::BAD_GATEWAY,
        };
        Self::new(status, err.to_string())
    }
}

impl From<RestateWireError> for ApiError {
    fn from(err: RestateWireError) -> Self {
        Self::new(StatusCode::BAD_GATEWAY, err.to_string())
    }
}

impl From<StepUpError> for ApiError {
    fn from(err: StepUpError) -> Self {
        let status = match err {
            StepUpError::NotGuestPrincipal(_)
            | StepUpError::EmptyResource
            | StepUpError::InvalidGrantTtl { .. } => StatusCode::BAD_REQUEST,
            StepUpError::ApproverNotHuman(_)
            | StepUpError::MissingToken
            | StepUpError::GrantNotFound
            | StepUpError::GrantExpired
            | StepUpError::GrantIdentityMismatch
            | StepUpError::GrantScopeMismatch => StatusCode::FORBIDDEN,
            StepUpError::ChallengeNotFound(_) => StatusCode::NOT_FOUND,
            StepUpError::ChallengeNotPending { .. } => StatusCode::CONFLICT,
            StepUpError::ChallengeExpired(_) => StatusCode::GONE,
        };
        Self::new(status, err.to_string())
    }
}

impl From<ComputeError> for ApiError {
    fn from(err: ComputeError) -> Self {
        let status = match err {
            ComputeError::EmptyHostId | ComputeError::InvalidHostConfig { .. } => {
                StatusCode::BAD_REQUEST
            }
            ComputeError::NoEligibleHost { .. } => StatusCode::UNPROCESSABLE_ENTITY,
        };
        Self::new(status, err.to_string())
    }
}

impl From<NixBuildPolicyError> for ApiError {
    fn from(err: NixBuildPolicyError) -> Self {
        let status = match err {
            NixBuildPolicyError::InvalidRequest(_) => StatusCode::BAD_REQUEST,
            NixBuildPolicyError::DisallowedSystem { .. }
            | NixBuildPolicyError::DisallowedAttr { .. }
            | NixBuildPolicyError::ForbiddenFlag { .. }
            | NixBuildPolicyError::ExceedsBuildCostCap { .. } => StatusCode::FORBIDDEN,
        };
        Self::new(status, err.to_string())
    }
}

impl From<CloudError> for ApiError {
    fn from(err: CloudError) -> Self {
        let status = match err {
            CloudError::InvalidRequest(_) | CloudError::InvalidTtl { .. } => {
                StatusCode::BAD_REQUEST
            }
            CloudError::DisallowedProvider(_)
            | CloudError::DisallowedRegion { .. }
            | CloudError::DisallowedInstanceType { .. }
            | CloudError::ExceedsCostCap { .. }
            | CloudError::AttestationRejected(_) => StatusCode::FORBIDDEN,
            CloudError::InstanceNotFound(_) => StatusCode::NOT_FOUND,
            CloudError::InvalidStateTransition { .. } => StatusCode::CONFLICT,
        };
        Self::new(status, err.to_string())
    }
}

impl From<PubSubError> for ApiError {
    fn from(err: PubSubError) -> Self {
        Self::new(StatusCode::BAD_REQUEST, err.to_string())
    }
}

impl From<AuthzError> for ApiError {
    fn from(err: AuthzError) -> Self {
        let status = match err {
            AuthzError::InvalidPolicy { .. } => StatusCode::BAD_REQUEST,
            AuthzError::Evaluation(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self::new(status, err.to_string())
    }
}

impl From<LlmProxyError> for ApiError {
    fn from(err: LlmProxyError) -> Self {
        let status = match err {
            LlmProxyError::InvalidRouteConfig(_)
            | LlmProxyError::UnknownPlugin(_)
            | LlmProxyError::InvalidPath(_) => StatusCode::BAD_REQUEST,
            LlmProxyError::RouteNotFound(_) | LlmProxyError::CredentialNotFound { .. } => {
                StatusCode::NOT_FOUND
            }
            LlmProxyError::DisallowedPath { .. } | LlmProxyError::ModelNotAllowed { .. } => {
                StatusCode::FORBIDDEN
            }
            LlmProxyError::BudgetExceeded { .. } => StatusCode::TOO_MANY_REQUESTS,
            LlmProxyError::NoEligibleCredentials { .. } => StatusCode::SERVICE_UNAVAILABLE,
            LlmProxyError::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
            LlmProxyError::SecretResolution(_) | LlmProxyError::UpstreamHttp(_) => {
                StatusCode::BAD_GATEWAY
            }
        };
        Self::new(status, err.to_string())
    }
}

fn resolve_caller_spiffe(
    ext: Option<&MtlsPeerIdentity>,
    headers: &HeaderMap,
    mtls_enforced: bool,
) -> Result<Option<SpiffeIdentity>, ApiError> {
    if mtls_enforced {
        let identity = ext.and_then(|peer| peer.0.clone()).ok_or_else(|| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "mTLS client certificate with a valid SPIFFE URI SAN is required",
            )
        })?;
        return Ok(Some(identity));
    }

    if let Some(peer_id) = ext.and_then(|peer| peer.0.clone()) {
        return Ok(Some(peer_id));
    }

    match headers.get("x-spiffe-id").and_then(|v| v.to_str().ok()) {
        Some(raw) => SpiffeIdentity::parse(raw)
            .map(Some)
            .map_err(|err| ApiError::new(StatusCode::UNAUTHORIZED, err.to_string())),
        None => Ok(None),
    }
}

fn enforce_guest_stepup(
    cp: &ControlPlane,
    peer: Option<&MtlsPeerIdentity>,
    headers: &HeaderMap,
    action: StepUpAction,
    resource: &str,
) -> Result<(), ApiError> {
    let Some(identity) = resolve_caller_spiffe(peer, headers, cp.mtls_enforced)? else {
        return Ok(());
    };
    if !matches!(identity.principal, SpiffePrincipal::Guest { .. }) {
        return Ok(());
    }

    let uri = identity.to_uri();
    if TabAccessRegistry::is_tab_principal(&uri) {
        if let Ok(grant) = cp.tab_access.resolve_active_grant(&uri, now_ms()) {
            let needed = match action {
                StepUpAction::SteerSession => Some(VakhtaAction::SessionSteer),
                StepUpAction::ReadDeepArchive => Some(VakhtaAction::SearchRead),
                _ => None,
            };
            if let Some(act) = needed {
                if grant.granted_permissions.contains(act.as_str()) {
                    return Ok(());
                }
            }
        }
    }

    let token = headers
        .get("x-step-up-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::FORBIDDEN,
                format!(
                    "step_up_required: guest principal {} requires X-Step-Up-Token for {} on {resource}",
                    identity.to_uri(),
                    action.as_str()
                ),
            )
        })?;

    let guard = cp.inner.read().expect("lock poisoned");
    guard
        .stepup
        .authorize(&identity, token, action, resource, now_ms())
        .map(|_| ())
        .map_err(|err| ApiError::new(StatusCode::FORBIDDEN, format!("step_up_required: {err}")))
}

fn trust_scope_resource(scope: &TrustScope) -> String {
    match scope {
        TrustScope::Global => "global".to_string(),
        TrustScope::Host(host) => format!("host:{host}"),
        TrustScope::Session(session) => format!("session:{session}"),
    }
}

async fn healthz() -> Json<Value> {
    Json(serde_json::json!({ "status": "ok" }))
}

static GENERATED_SESSION_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Deserialize)]
pub struct CreateSessionReq {
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub host_id: Option<String>,
    /// When true and `host_id` is supplied, pin the new session to that host.
    #[serde(default)]
    pub pin_host: bool,
    /// Optional explicit host pin (may be supplied without `host_id` to keep the session
    /// `Pending` until that specific runner claims it).
    #[serde(default)]
    pub pinned_host_id: Option<String>,
    #[serde(default)]
    pub initial_prompt: Option<String>,
    #[serde(default)]
    pub embedding: Vec<f32>,
    #[serde(default)]
    pub classification: Option<SessionClassification>,
    #[serde(default)]
    pub repo_locator: Option<String>,
    #[serde(default)]
    pub initial_paths: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ListSessionsQuery {
    #[serde(default)]
    pub tag: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct UpdateSessionTagsReq {
    #[serde(default)]
    pub add: Vec<String>,
    #[serde(default)]
    pub remove: Vec<String>,
    #[serde(default)]
    pub replace: Option<Vec<String>>,
}

fn parse_session_tags(raw_tags: &[String]) -> Result<BTreeSet<String>, ApiError> {
    let mut out = BTreeSet::new();
    for raw in raw_tags {
        let Some(norm) = normalize_session_tag(raw) else {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("invalid session tag '{raw}' (expected 1..=64 chars in [a-z0-9._:/-])"),
            ));
        };
        out.insert(norm);
    }
    Ok(out)
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SessionSummaryView {
    pub session: SessionState,
    pub classification: SessionClassification,
    pub has_human_overrides: bool,
}

async fn create_session(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Json(req): Json<CreateSessionReq>,
) -> Result<(StatusCode, Json<SessionSummaryView>), ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    cp.authorize(
        &principal,
        VakhtaAction::SessionCreate,
        AuthzResource::Global,
    )?;
    let ts = now_ms();
    let explicit_sid = req
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(SessionId::new);
    let explicit_host = req
        .host_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty() && *value != HostId::UNASSIGNED)
        .map(HostId::new);
    let explicit_pin = req
        .pinned_host_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty() && *value != HostId::UNASSIGNED)
        .map(HostId::new)
        .or_else(|| {
            if req.pin_host {
                explicit_host.clone()
            } else {
                None
            }
        });
    if req.pin_host && explicit_pin.is_none() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "pin_host requires a non-empty host_id or pinned_host_id",
        ));
    }
    if let (Some(host), Some(pin)) = (&explicit_host, &explicit_pin) {
        if host != pin {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("host_id ({host}) must match pinned_host_id ({pin})"),
            ));
        }
    }
    for check_host in explicit_host.iter().chain(explicit_pin.iter()) {
        if let Some(runner) = cp.runner_pool.get(check_host) {
            cp.authorize(
                &principal,
                VakhtaAction::RunnerSchedule,
                AuthzResource::Runner {
                    host_id: runner.host_id.as_str().to_string(),
                    owner_spiffe_id: runner.owner_spiffe_id.unwrap_or_default(),
                    tenancy: runner.tenancy,
                    isolation_tier: runner.isolation_tier,
                    allow_collaborators: runner.allow_collaborators,
                },
            )?;
        }
    }
    let initial_prompt = req
        .initial_prompt
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let has_explicit_cls = req.classification.is_some();

    let normalized_tags = parse_session_tags(&req.tags)?;
    let effective_owner_spiffe_id = if TabAccessRegistry::is_tab_principal(&principal.spiffe_id) {
        cp.tab_access
            .resolve_active_grant(&principal.spiffe_id, ts)
            .map(|grant| grant.approver_spiffe_id)
            .unwrap_or_else(|_| principal.spiffe_id.clone())
    } else {
        principal.spiffe_id.clone()
    };

    let (mut view, llm_candidate, initial_steer, sid) = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let sid = match explicit_sid {
            Some(explicit) => explicit,
            None => cp.generate_unique_session_id(&guard.sessions, ts),
        };
        if guard.sessions.contains_key(&sid) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                format!("session {sid} already exists"),
            ));
        }
        let mut session = match explicit_host {
            Some(host) => SessionState::new(sid.clone(), host, ts),
            None => SessionState::new_pending(sid.clone(), ts),
        };
        session.pinned_host_id = explicit_pin;
        session.owner_spiffe_id = effective_owner_spiffe_id.clone();
        session.origin_owner_spiffe_id = effective_owner_spiffe_id;
        session.tags = normalized_tags;
        let initial_steer = if let Some(ref prompt) = initial_prompt {
            let intent = SteeringIntent {
                request_id: format!("init-{ts}"),
                session_id: sid.clone(),
                prompt: prompt.clone(),
                requested_by: default_operator(),
                timestamp_ms: ts,
            };
            let receipt = session.apply_steering(&intent)?;
            Some((intent.request_id, intent.prompt, receipt.delta))
        } else {
            None
        };
        let hid = session.host_id.clone();
        guard.sessions.insert(sid.clone(), session.clone());
        if !req.embedding.is_empty() {
            guard
                .memory
                .set_session_profile(sid.clone(), req.embedding, ts);
        }
        let (signals, _) = guard.classifier.merge_signals(SignalUpdate {
            session_id: sid.clone(),
            host_id: hid,
            repo_locator: req.repo_locator,
            new_paths: req.initial_paths,
            summary: initial_prompt.clone(),
            increment_turn: false,
            timestamp_ms: ts,
        });
        let matched_rule = guard.classifier.match_learned_rule(&signals).is_some();
        let classification = if let Some(cls) = req.classification {
            guard.classifier.apply_automated(sid.clone(), cls)
        } else {
            cp.classifier.classify_deterministic(
                &mut guard.classifier,
                ClassifierTrigger::SessionStart,
                &signals,
            )
        };
        let llm_candidate = if !has_explicit_cls
            && !matched_rule
            && cp.classifier.has_llm_endpoint()
            && !guard.classifier.human_overrides.contains_key(&sid)
        {
            Some((signals, guard.classifier.corrections.clone()))
        } else {
            None
        };
        let has_human_overrides = guard.classifier.human_overrides.contains_key(&sid);
        cp.persist_locked(guard)?;
        (
            SessionSummaryView {
                session,
                classification,
                has_human_overrides,
            },
            llm_candidate,
            initial_steer,
            sid,
        )
    };

    if let Some((request_id, prompt, delta)) = initial_steer {
        if let Some(ref delta) = delta {
            cp.publish_delta(delta);
        }
        cp.runner_pool
            .enqueue_steer(view.session.session_id.clone(), request_id, prompt);
    }

    if let Some((signals, corrections)) = llm_candidate {
        if let Some(llm_cls) = cp
            .classifier
            .try_llm_classify(ClassifierTrigger::SessionStart, &signals, &corrections)
            .await
        {
            let mut guard = cp.inner.write().expect("lock poisoned");
            view.classification = guard.classifier.apply_automated(sid.clone(), llm_cls);
            cp.persist_locked(guard)?;
        }
    }

    if TabAccessRegistry::is_tab_principal(&principal.spiffe_id) {
        cp.tab_access
            .allow_created_session(&principal.spiffe_id, view.session.session_id.as_str());
    }
    let _ = cp.channel_for(&view.session.session_id);
    if let Some(ref pg) = cp.pg {
        let emb = {
            let guard = cp.inner.read().expect("lock poisoned");
            guard
                .memory
                .session_profiles
                .get(&view.session.session_id)
                .map(|p| p.embedding.clone())
                .unwrap_or_default()
        };
        let _ = pg.upsert_session(&view.session, &emb).await;
    }
    let _ = cp.reconcile_tag_shares_for_session(&view.session).await?;
    Ok((StatusCode::CREATED, Json(view)))
}

async fn update_session_tags(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<UpdateSessionTagsReq>,
) -> Result<Json<Value>, ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    let sid = cp.resolve_session_id(&principal, &id)?;
    let existing = {
        let guard = cp.inner.read().expect("lock poisoned");
        guard.sessions.get(&sid).cloned().ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?
    };
    let res = cp.session_authz_resource(&existing);
    if !cp.is_authorized(&principal, VakhtaAction::SessionOverride, res.clone())
        && !cp.is_authorized(&principal, VakhtaAction::SessionShare, res.clone())
    {
        cp.authorize(&principal, VakhtaAction::SessionOverride, res)?;
    }

    let replace_tags = match req.replace {
        Some(ref list) => Some(parse_session_tags(list)?),
        None => None,
    };
    let add_tags = parse_session_tags(&req.add)?;
    let remove_tags = parse_session_tags(&req.remove)?;

    let ts = now_ms();
    let (view, emb) = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let session = guard.sessions.get_mut(&sid).ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?;
        if let Some(replacement) = replace_tags {
            session.tags = replacement;
        }
        for tag in add_tags {
            session.tags.insert(tag);
        }
        for tag in remove_tags {
            session.tags.remove(&tag);
        }
        session.updated_at_ms = ts;
        let snapshot = session.clone();
        let emb = guard
            .memory
            .session_profiles
            .get(&sid)
            .map(|p| p.embedding.clone())
            .unwrap_or_default();
        let view = SessionSummaryView {
            session: snapshot,
            classification: guard.classifier.effective(&sid),
            has_human_overrides: guard.classifier.human_overrides.contains_key(&sid),
        };
        cp.persist_locked(guard)?;
        (view, emb)
    };

    if let Some(ref pg) = cp.pg {
        let _ = pg.upsert_session(&view.session, &emb).await;
    }
    let applied_shares = cp.reconcile_tag_shares_for_session(&view.session).await?;

    Ok(Json(serde_json::json!({
        "session": view.session,
        "classification": view.classification,
        "has_human_overrides": view.has_human_overrides,
        "applied_tag_shares": applied_shares,
    })))
}

async fn list_sessions(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Query(query): Query<ListSessionsQuery>,
) -> Result<Json<Vec<SessionSummaryView>>, ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    let filter_tag = match query
        .tag
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(normalize_session_tag(raw).ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("invalid tag filter '{raw}'"),
            )
        })?),
        None => None,
    };
    let guard = cp.inner.read().expect("lock poisoned");
    let mut views: Vec<SessionSummaryView> = Vec::new();
    for (sid, session) in &guard.sessions {
        if let Some(ref wanted_tag) = filter_tag {
            if !session.tags.contains(wanted_tag) {
                continue;
            }
        }
        let res = cp.session_authz_resource(session);
        if !cp.is_authorized(&principal, VakhtaAction::SessionList, res.clone())
            && !cp.is_authorized(&principal, VakhtaAction::SessionReadMetadata, res.clone())
        {
            continue;
        }
        let mut session_view = session.clone();
        if !cp.is_authorized(&principal, VakhtaAction::SessionReadTranscript, res) {
            session_view.deltas.clear();
        }
        views.push(SessionSummaryView {
            session: session_view,
            classification: guard.classifier.effective(sid),
            has_human_overrides: guard.classifier.human_overrides.contains_key(sid),
        });
    }
    views.sort_by(|a, b| {
        a.classification
            .group
            .cmp(&b.classification.group)
            .then_with(|| a.classification.facet.cmp(&b.classification.facet))
            .then_with(|| a.session.session_id.cmp(&b.session.session_id))
    });
    Ok(Json(views))
}

async fn get_session(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<SessionSummaryView>, ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    let sid = cp.resolve_session_id(&principal, &id)?;
    let guard = cp.inner.read().expect("lock poisoned");
    let mut session =
        guard.sessions.get(&sid).cloned().ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?;
    let res = cp.session_authz_resource(&session);
    cp.authorize(&principal, VakhtaAction::SessionReadMetadata, res.clone())?;
    if !cp.is_authorized(&principal, VakhtaAction::SessionReadTranscript, res) {
        session.deltas.clear();
    }
    let classification = guard.classifier.effective(&sid);
    let has_human_overrides = guard.classifier.human_overrides.contains_key(&sid);
    Ok(Json(SessionSummaryView {
        session,
        classification,
        has_human_overrides,
    }))
}

#[derive(Debug, Serialize, Deserialize)]
struct DeleteSessionResp {
    deleted: bool,
    session_id: String,
}

async fn delete_session(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<DeleteSessionResp>, ApiError> {
    enforce_guest_stepup(
        &cp,
        peer.as_deref(),
        &headers,
        StepUpAction::SteerSession,
        &id,
    )?;
    let mut principal = cp.caller_principal(peer.as_deref(), &headers)?;
    if principal.kind == "guest" {
        principal
            .attributes
            .insert("step_up_verified".to_string(), Value::Bool(true));
    }
    let sid = cp.resolve_session_id(&principal, &id)?;
    {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let existing = guard.sessions.get(&sid).ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?;
        let res = cp.session_authz_resource(existing);
        cp.authorize(&principal, VakhtaAction::SessionTerminate, res)?;
        guard.sessions.remove(&sid);
        guard.classifier.remove_session(&sid);
        guard.memory.session_profiles.remove(&sid);
        cp.persist_locked(guard)?;
    }
    cp.streams.write().expect("lock poisoned").remove(&sid);
    cp.runner_pool.remove_session(&sid);
    if let Some(ref pg) = cp.pg {
        let _ = pg.delete_session(&sid).await;
    }
    Ok(Json(DeleteSessionResp {
        deleted: true,
        session_id: sid.as_str().to_string(),
    }))
}

#[derive(Debug, Deserialize)]
pub struct StreamChunkReq {
    pub epoch: u64,
    #[serde(default)]
    pub request_id: String,
    pub kind: StreamChunkKind,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub tool_call_id: Option<String>,
    #[serde(default)]
    pub tool_name: Option<String>,
    #[serde(default)]
    pub payload: Value,
}

async fn publish_stream_chunk(
    State(cp): State<Arc<ControlPlane>>,
    Path(id): Path<String>,
    Json(req): Json<StreamChunkReq>,
) -> Result<Json<SessionStreamChunk>, ApiError> {
    let sid = cp.resolve_session_id_any(&id)?;
    {
        let guard = cp.inner.read().expect("lock poisoned");
        let session = guard.sessions.get(&sid).ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?;
        if session.epoch.value() != req.epoch {
            return Err(ApiError::from(SessionError::StaleEpoch {
                session_id: sid,
                provided: req.epoch,
                current: session.epoch.value(),
            }));
        }
    }
    let chunk = SessionStreamChunk {
        session_id: sid,
        epoch: Epoch(req.epoch),
        request_id: req.request_id,
        timestamp_ms: now_ms(),
        kind: req.kind,
        text: req.text,
        tool_call_id: req.tool_call_id,
        tool_name: req.tool_name,
        payload: req.payload,
    };
    cp.publish_stream_chunk_event(&chunk);
    Ok(Json(chunk))
}

#[derive(Debug, Deserialize)]
pub struct ReportQuestionReq {
    pub question: String,
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default = "default_question_source")]
    pub source: String,
    #[serde(default)]
    pub host_id: Option<String>,
    #[serde(default)]
    pub request_id: Option<String>,
}

fn default_question_source() -> String {
    "ask_user".to_string()
}

#[derive(Debug, Serialize)]
pub struct ReportQuestionResp {
    pub session_id: String,
    pub notified: bool,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

async fn report_session_question(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<ReportQuestionReq>,
) -> Result<Json<ReportQuestionResp>, ApiError> {
    let question = req.question.trim().to_string();
    if question.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "question must not be empty",
        ));
    }
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    let is_runner = principal.kind == "session";
    let sid = if is_runner {
        cp.resolve_session_id_any(&id)?
    } else {
        let (_, resolved) = authorize_session_driver(&cp, peer.as_deref(), &headers, &id)?;
        resolved
    };

    let (epoch, session_host) = {
        let guard = cp.inner.read().expect("lock poisoned");
        let session = guard.sessions.get(&sid).ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?;
        (session.epoch, Some(session.host_id.as_str().to_string()))
    };

    let host_id = req
        .host_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or(session_host);
    let source = {
        let s = req.source.trim();
        if s.is_empty() {
            "ask_user".to_string()
        } else {
            s.to_string()
        }
    };
    let options: Vec<String> = req
        .options
        .into_iter()
        .map(|o| o.trim().to_string())
        .filter(|o| !o.is_empty())
        .collect();

    let chunk = SessionStreamChunk {
        session_id: sid.clone(),
        epoch,
        request_id: req
            .request_id
            .clone()
            .unwrap_or_else(|| format!("question-{}", now_ms())),
        timestamp_ms: now_ms(),
        kind: StreamChunkKind::ToolOutputDelta,
        text: Some(question.clone()),
        tool_call_id: None,
        tool_name: Some("ask_user".to_string()),
        payload: serde_json::json!({
            "event": "agent_question",
            "source": source,
            "question": question,
            "options": options,
            "host_id": host_id,
        }),
    };
    cp.publish_stream_chunk_event(&chunk);

    let alert = AgentQuestionNotification {
        session_id: sid.to_string(),
        host_id,
        request_id: req.request_id,
        source: source.clone(),
        question,
        options,
    };
    let notify_res = cp.notifier.notify_question(alert).await;
    match notify_res {
        Ok(()) => Ok(Json(ReportQuestionResp {
            session_id: sid.to_string(),
            notified: true,
            source,
            error: None,
        })),
        Err(err) => {
            eprintln!("vakhtad: ntfy question notification failed for {sid}: {err}");
            Ok(Json(ReportQuestionResp {
                session_id: sid.to_string(),
                notified: false,
                source,
                error: Some(err),
            }))
        }
    }
}

fn openbao_kv_mount() -> String {
    std::env::var("VAKHTA_OPENBAO_KV_MOUNT")
        .ok()
        .map(|v| v.trim().trim_matches('/').to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_OPENBAO_KV_MOUNT.to_string())
}

async fn list_repo_providers(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
) -> Result<Json<Vec<RepoProviderStatus>>, ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    if principal.kind != "human" && principal.kind != "session" {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "repository providers are only accessible to authenticated human or runner principals",
        ));
    }
    let openbao = cp.openbao.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "OpenBao backend is not configured",
        )
    })?;
    let token = cp.openbao_ephemeral_token.as_deref().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "OpenBao token is not configured",
        )
    })?;
    let mount = openbao_kv_mount();
    Ok(Json(
        list_configured_providers(openbao, token, &mount).await,
    ))
}

async fn resolve_repo(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Json(req): Json<RepoResolveRequest>,
) -> Result<Json<RepoResolveResponse>, ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    if principal.kind != "human" && principal.kind != "session" {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "repository resolution is only permitted for authenticated human or runner principals",
        ));
    }
    let openbao = cp.openbao.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "OpenBao backend is not configured",
        )
    })?;
    let token = cp.openbao_ephemeral_token.as_deref().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "OpenBao token is not configured",
        )
    })?;
    let mount = openbao_kv_mount();
    resolve_repository_via_openbao(openbao, token, &mount, &req)
        .await
        .map(Json)
        .map_err(|err| match err {
            RepoBrokerError::BadRequest(msg) => ApiError::new(StatusCode::BAD_REQUEST, msg),
            RepoBrokerError::OpenBaoUnavailable(msg) => {
                ApiError::new(StatusCode::SERVICE_UNAVAILABLE, msg)
            }
            RepoBrokerError::ArchiveTooLarge(sz) => ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("repository archive exceeds limit ({sz} bytes)"),
            ),
            RepoBrokerError::GitFailed(msg) | RepoBrokerError::Io(msg) => {
                ApiError::new(StatusCode::BAD_GATEWAY, msg)
            }
        })
}

#[derive(Debug, Deserialize)]
pub struct AppendDeltaReq {
    pub epoch: u64,
    pub kind: DeltaKind,
    pub summary: String,
    #[serde(default)]
    pub artifact_text: Option<String>,
    #[serde(default)]
    pub checkpoint_text: Option<String>,
    #[serde(default)]
    pub payload: Value,
}

async fn append_delta(
    State(cp): State<Arc<ControlPlane>>,
    Path(id): Path<String>,
    Json(req): Json<AppendDeltaReq>,
) -> Result<Json<SemanticDelta>, ApiError> {
    let sid = cp.resolve_session_id_any(&id)?;
    let cas_digest = if let Some(text) = req.artifact_text {
        let report = cp.cas.put(text.as_bytes())?;
        Some(report.digest)
    } else {
        None
    };
    let checkpoint_digest = if let Some(text) = req
        .checkpoint_text
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        let report = cp.cas.put(text.as_bytes())?;
        Some(report.digest)
    } else {
        None
    };

    let (delta, llm_candidate, updated_session) = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let (delta, host_id, updated_session) = {
            let session = guard.sessions.get_mut(&sid).ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
            })?;
            let model_from_payload = req
                .payload
                .get("model")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let delta = session.append_delta(
                Epoch(req.epoch),
                req.kind,
                req.summary,
                cas_digest,
                req.payload,
                now_ms(),
            )?;
            if let Some(model_name) = model_from_payload {
                session.preferred_model = Some(model_name);
            }
            let updated_session = if let Some(digest) = checkpoint_digest {
                session.checkpoint_cas_digest = Some(digest);
                Some(session.clone())
            } else {
                None
            };
            (delta, session.host_id.clone(), updated_session)
        };

        let (delta_repo, delta_paths) =
            EventDrivenClassifier::extract_payload_signals(&delta.payload);
        let (signals, repo_shifted) = guard.classifier.merge_signals(SignalUpdate {
            session_id: sid.clone(),
            host_id,
            repo_locator: delta_repo,
            new_paths: delta_paths,
            summary: Some(delta.summary.clone()),
            increment_turn: true,
            timestamp_ms: delta.timestamp_ms,
        });
        let trigger = if repo_shifted {
            ClassifierTrigger::RepoShift
        } else {
            ClassifierTrigger::TurnSealed
        };
        let matched_rule = guard.classifier.match_learned_rule(&signals).is_some();
        let _ = cp
            .classifier
            .classify_deterministic(&mut guard.classifier, trigger, &signals);
        let llm_candidate = if !matched_rule
            && cp.classifier.has_llm_endpoint()
            && !guard.classifier.human_overrides.contains_key(&sid)
        {
            Some((trigger, signals, guard.classifier.corrections.clone()))
        } else {
            None
        };
        cp.persist_locked(guard)?;
        (delta, llm_candidate, updated_session)
    };

    if let Some((trigger, signals, corrections)) = llm_candidate {
        if let Some(llm_cls) = cp
            .classifier
            .try_llm_classify(trigger, &signals, &corrections)
            .await
        {
            let mut guard = cp.inner.write().expect("lock poisoned");
            let _ = guard.classifier.apply_automated(sid.clone(), llm_cls);
            cp.persist_locked(guard)?;
        }
    }

    if req.kind == DeltaKind::TurnDigest {
        cp.runner_pool.mark_steer_finished(&sid);
    }

    cp.publish_delta(&delta);
    if let Some(ref pg) = cp.pg {
        if let Some(ref session) = updated_session {
            let emb = {
                let guard = cp.inner.read().expect("lock poisoned");
                guard
                    .memory
                    .session_profiles
                    .get(&sid)
                    .map(|p| p.embedding.clone())
                    .unwrap_or_default()
            };
            let _ = pg.upsert_session(session, &emb).await;
        }
        let _ = pg.append_turn_digest(&delta, None).await;
    }
    Ok(Json(delta))
}

#[derive(Debug, Deserialize)]
pub struct SteerReq {
    pub request_id: String,
    pub prompt: String,
    #[serde(default = "default_operator")]
    pub requested_by: String,
}

fn default_operator() -> String {
    "operator".to_string()
}

async fn steer_session(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<SteerReq>,
) -> Result<Json<SteeringReceipt>, ApiError> {
    enforce_guest_stepup(
        &cp,
        peer.as_deref(),
        &headers,
        StepUpAction::SteerSession,
        &id,
    )?;
    let mut principal = cp.caller_principal(peer.as_deref(), &headers)?;
    if principal.kind == "guest" {
        principal
            .attributes
            .insert("step_up_verified".to_string(), Value::Bool(true));
    }
    let sid = cp.resolve_session_id(&principal, &id)?;
    let requested_by = if req.requested_by == "operator" {
        principal.spiffe_id.clone()
    } else {
        req.requested_by
    };
    let intent = SteeringIntent {
        request_id: req.request_id,
        session_id: sid.clone(),
        prompt: req.prompt,
        requested_by,
        timestamp_ms: now_ms(),
    };

    let receipt = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let session = guard.sessions.get_mut(&sid).ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?;
        let res = cp.session_authz_resource(session);
        cp.authorize(&principal, VakhtaAction::SessionSteer, res)?;
        let receipt = session.apply_steering(&intent)?;
        cp.persist_locked(guard)?;
        receipt
    };

    if let Some(ref delta) = receipt.delta {
        cp.publish_delta(delta);
    }
    if !receipt.deduplicated {
        cp.runner_pool
            .enqueue_steer(sid, intent.request_id, intent.prompt);
    }
    Ok(Json(receipt))
}

#[derive(Debug, Deserialize)]
pub struct MigrateReq {
    pub target_host: String,
    #[serde(default = "default_migration_reason")]
    pub reason: String,
    #[serde(default)]
    pub checkpoint_cas_digest: Option<String>,
}

fn default_migration_reason() -> String {
    "failover".to_string()
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MigrateResp {
    pub session: SessionState,
    pub delta: SemanticDelta,
    pub checkpoint_digest: String,
}

async fn migrate_session(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<MigrateReq>,
) -> Result<Json<MigrateResp>, ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    let target_trimmed = req.target_host.trim();
    if target_trimmed.is_empty() || target_trimmed == HostId::UNASSIGNED {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "target_host must be a non-empty runner host identifier",
        ));
    }
    let target_host = HostId::new(target_trimmed);
    if let Some(runner) = cp.runner_pool.get(&target_host) {
        cp.authorize(
            &principal,
            VakhtaAction::RunnerSchedule,
            AuthzResource::Runner {
                host_id: runner.host_id.as_str().to_string(),
                owner_spiffe_id: runner.owner_spiffe_id.unwrap_or_default(),
                tenancy: runner.tenancy,
                isolation_tier: runner.isolation_tier,
                allow_collaborators: runner.allow_collaborators,
            },
        )?;
    }

    let sid = cp.resolve_session_id(&principal, &id)?;
    let (resp, delta, prev_host) = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let current = guard.sessions.get(&sid).cloned().ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?;
        let res = cp.session_authz_resource(&current);
        cp.authorize(&principal, VakhtaAction::SessionMigrate, res)?;

        // Persist a CAS checkpoint of the pre-migration session state if one was not supplied.
        let checkpoint_digest = match req.checkpoint_cas_digest {
            Some(digest) => digest,
            None => {
                let bytes = serde_json::to_vec(&current).map_err(|err| {
                    ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, err.to_string())
                })?;
                cp.cas.put(&bytes)?.digest
            }
        };

        let prev_host = current.host_id.clone();
        let session = guard.sessions.get_mut(&sid).expect("checked above");
        let delta = session.migrate(
            target_host.clone(),
            Some(checkpoint_digest.clone()),
            req.reason,
            now_ms(),
        )?;
        let updated = session.clone();
        cp.persist_locked(guard)?;
        (
            MigrateResp {
                session: updated,
                delta: delta.clone(),
                checkpoint_digest,
            },
            delta,
            prev_host,
        )
    };

    if !prev_host.is_unassigned() && prev_host != target_host {
        cp.runner_pool.retire_session_from_host(&sid, &prev_host);
    } else {
        cp.runner_pool.notify();
    }

    cp.publish_delta(&delta);
    if let Some(ref pg) = cp.pg {
        pg.upsert_session(&resp.session, &[]).await?;
        let _ = pg.append_turn_digest(&delta, None).await;
    }
    Ok(Json(resp))
}

#[derive(Debug, Deserialize)]
pub struct PinSessionReq {
    pub host_id: String,
    /// When true and the session is currently active on a different host, fence the old host
    /// and force-migrate the session onto `host_id`.
    #[serde(default)]
    pub force_migrate: bool,
    #[serde(default = "default_pin_reason")]
    pub reason: String,
    #[serde(default)]
    pub checkpoint_cas_digest: Option<String>,
}

fn default_pin_reason() -> String {
    "operator_pin".to_string()
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PinSessionResp {
    pub session: SessionState,
    pub migrated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta: Option<SemanticDelta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_digest: Option<String>,
}

async fn pin_session(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<PinSessionReq>,
) -> Result<Json<PinSessionResp>, ApiError> {
    enforce_guest_stepup(
        &cp,
        peer.as_deref(),
        &headers,
        StepUpAction::SteerSession,
        &id,
    )?;
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    let target_trimmed = req.host_id.trim();
    if target_trimmed.is_empty() || target_trimmed == HostId::UNASSIGNED {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "host_id must be a non-empty runner host identifier",
        ));
    }
    let target_host = HostId::new(target_trimmed);
    if let Some(runner) = cp.runner_pool.get(&target_host) {
        cp.authorize(
            &principal,
            VakhtaAction::RunnerSchedule,
            AuthzResource::Runner {
                host_id: runner.host_id.as_str().to_string(),
                owner_spiffe_id: runner.owner_spiffe_id.unwrap_or_default(),
                tenancy: runner.tenancy,
                isolation_tier: runner.isolation_tier,
                allow_collaborators: runner.allow_collaborators,
            },
        )?;
    }

    let sid = cp.resolve_session_id(&principal, &id)?;
    let (resp, prev_host) = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let current = guard.sessions.get(&sid).cloned().ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?;
        if current.halted_by_revocation {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                format!("session {sid} was halted by owner revocation"),
            ));
        }
        let res = cp.session_authz_resource(&current);
        cp.authorize(&principal, VakhtaAction::SessionMigrate, res)?;

        let will_migrate =
            req.force_migrate && !current.host_id.is_unassigned() && current.host_id != target_host;
        let checkpoint_digest = if will_migrate {
            match req.checkpoint_cas_digest {
                Some(digest) => Some(digest),
                None => {
                    let bytes = serde_json::to_vec(&current).map_err(|err| {
                        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, err.to_string())
                    })?;
                    Some(cp.cas.put(&bytes)?.digest)
                }
            }
        } else {
            None
        };

        let prev_host = current.host_id.clone();
        let session = guard.sessions.get_mut(&sid).expect("checked above");
        let (migrated, delta) = session.pin_to_host(
            target_host.clone(),
            req.force_migrate,
            checkpoint_digest.clone(),
            req.reason,
            now_ms(),
        )?;
        let updated = session.clone();
        cp.persist_locked(guard)?;
        (
            PinSessionResp {
                session: updated,
                migrated,
                delta,
                checkpoint_digest,
            },
            prev_host,
        )
    };

    if resp.migrated && !prev_host.is_unassigned() && prev_host != target_host {
        cp.runner_pool.retire_session_from_host(&sid, &prev_host);
    } else {
        cp.runner_pool.notify();
    }
    if let Some(ref delta) = resp.delta {
        cp.publish_delta(delta);
    }
    if let Some(ref pg) = cp.pg {
        pg.upsert_session(&resp.session, &[]).await?;
        if let Some(ref delta) = resp.delta {
            let _ = pg.append_turn_digest(delta, None).await;
        }
    }
    Ok(Json(resp))
}

async fn unpin_session(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<PinSessionResp>, ApiError> {
    enforce_guest_stepup(
        &cp,
        peer.as_deref(),
        &headers,
        StepUpAction::SteerSession,
        &id,
    )?;
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    let sid = cp.resolve_session_id(&principal, &id)?;
    let resp = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let current = guard.sessions.get(&sid).cloned().ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?;
        let res = cp.session_authz_resource(&current);
        cp.authorize(&principal, VakhtaAction::SessionMigrate, res)?;

        let session = guard.sessions.get_mut(&sid).expect("checked above");
        let delta = session.unpin(now_ms())?;
        let updated = session.clone();
        cp.persist_locked(guard)?;
        PinSessionResp {
            session: updated,
            migrated: false,
            delta,
            checkpoint_digest: None,
        }
    };

    cp.runner_pool.notify();
    if let Some(ref delta) = resp.delta {
        cp.publish_delta(delta);
    }
    if let Some(ref pg) = cp.pg {
        pg.upsert_session(&resp.session, &[]).await?;
        if let Some(ref delta) = resp.delta {
            let _ = pg.append_turn_digest(delta, None).await;
        }
    }
    Ok(Json(resp))
}

#[derive(Debug, Deserialize)]
pub struct EventsQuery {
    #[serde(default)]
    pub since_seq: u64,
}

struct CatchupAndLiveStream {
    backlog: std::vec::IntoIter<SemanticDelta>,
    last_sent_seq: u64,
    live: BroadcastStream<SessionBroadcastEvent>,
}

impl Stream for CatchupAndLiveStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Some(delta) = self.backlog.next() {
            self.last_sent_seq = self.last_sent_seq.max(delta.seq);
            let data = serde_json::to_string(&delta).unwrap_or_else(|_| "{}".to_string());
            let event = Event::default()
                .id(delta.seq.to_string())
                .event("semantic_delta")
                .data(data);
            return Poll::Ready(Some(Ok(event)));
        }

        loop {
            match Pin::new(&mut self.live).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Err(_))) => continue,
                Poll::Ready(Some(Ok(SessionBroadcastEvent::Delta(delta)))) => {
                    if delta.seq <= self.last_sent_seq {
                        continue;
                    }
                    self.last_sent_seq = delta.seq;
                    let data = serde_json::to_string(&delta).unwrap_or_else(|_| "{}".to_string());
                    let event = Event::default()
                        .id(delta.seq.to_string())
                        .event("semantic_delta")
                        .data(data);
                    return Poll::Ready(Some(Ok(event)));
                }
                Poll::Ready(Some(Ok(SessionBroadcastEvent::Chunk(chunk)))) => {
                    let data = serde_json::to_string(&chunk).unwrap_or_else(|_| "{}".to_string());
                    let event = Event::default().event("stream_chunk").data(data);
                    return Poll::Ready(Some(Ok(event)));
                }
            }
        }
    }
}

async fn stream_session_events(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(query): Query<EventsQuery>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    let sid = cp.resolve_session_id(&principal, &id)?;
    // Subscribe before taking the backlog snapshot so no live delta falls between catch-up and live.
    let rx = cp.channel_for(&sid).subscribe();
    let backlog = {
        let guard = cp.inner.read().expect("lock poisoned");
        let session = guard.sessions.get(&sid).ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?;
        let res = cp.session_authz_resource(session);
        cp.authorize(&principal, VakhtaAction::SessionReadTranscript, res)?;
        session.deltas_since(query.since_seq)
    };

    let stream = CatchupAndLiveStream {
        backlog: backlog.into_iter(),
        last_sent_seq: query.since_seq,
        live: BroadcastStream::new(rx),
    };
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

#[derive(Debug, Deserialize)]
pub struct OverrideReq {
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub facet: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub progress: Option<f32>,
    #[serde(default)]
    pub related_sessions: Option<Vec<SessionId>>,
    #[serde(default = "default_operator")]
    pub overridden_by: String,
    #[serde(default)]
    pub context_snippet: String,
}

async fn override_classification(
    State(cp): State<Arc<ControlPlane>>,
    Path(id): Path<String>,
    Json(req): Json<OverrideReq>,
) -> Result<Json<SessionClassification>, ApiError> {
    let sid = cp.resolve_session_id_any(&id)?;
    let mut guard = cp.inner.write().expect("lock poisoned");
    if !guard.sessions.contains_key(&sid) {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("session {sid} not found"),
        ));
    }
    let effective = guard.classifier.apply_human_override(
        sid,
        HumanOverrides {
            group: req.group,
            facet: req.facet,
            description: req.description,
            progress: req.progress,
            related_sessions: req.related_sessions,
            overridden_by: req.overridden_by,
            updated_at_ms: now_ms(),
        },
        req.context_snippet,
    );
    cp.persist_locked(guard)?;
    Ok(Json(effective))
}

async fn apply_classification(
    State(cp): State<Arc<ControlPlane>>,
    Path(id): Path<String>,
    Json(mut classification): Json<SessionClassification>,
) -> Result<Json<SessionClassification>, ApiError> {
    let sid = cp.resolve_session_id_any(&id)?;
    let mut guard = cp.inner.write().expect("lock poisoned");
    if !guard.sessions.contains_key(&sid) {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("session {sid} not found"),
        ));
    }
    if classification.updated_at_ms == 0 {
        classification.updated_at_ms = now_ms();
    }
    let effective = guard.classifier.apply_automated(sid, classification);
    cp.persist_locked(guard)?;
    Ok(Json(effective))
}

async fn list_classifier_rules(State(cp): State<Arc<ControlPlane>>) -> Json<ClassifierRulesView> {
    let guard = cp.inner.read().expect("lock poisoned");
    Json(ClassifierRulesView {
        learned_rules: guard.classifier.learned_rules.clone(),
        corrections: guard.classifier.corrections.clone(),
    })
}

async fn register_compute_host(
    State(cp): State<Arc<ControlPlane>>,
    Json(host): Json<ComputeHost>,
) -> Result<Json<ComputeHost>, ApiError> {
    let mut guard = cp.inner.write().expect("lock poisoned");
    let registered = ComputeFabric::register_host(&mut guard.compute, host)?;
    cp.persist_locked(guard)?;
    Ok(Json(registered))
}

async fn list_compute_hosts(State(cp): State<Arc<ControlPlane>>) -> Json<Vec<ComputeHost>> {
    let guard = cp.inner.read().expect("lock poisoned");
    Json(ComputeFabric::list_hosts(&guard.compute))
}

async fn schedule_compute_workload(
    State(cp): State<Arc<ControlPlane>>,
    Json(spec): Json<WorkloadSpec>,
) -> Result<Json<PlacementDecision>, ApiError> {
    let guard = cp.inner.read().expect("lock poisoned");
    let decision = ComputeFabric::schedule_workload(&guard.compute, &spec)?;
    Ok(Json(decision))
}

async fn submit_nixbuild(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Json(req): Json<NixBuildSubmitReq>,
) -> Result<Response, ApiError> {
    cp.nixbuild_policy.validate(&req)?;

    let host_id = HostId::new(req.host_id.clone());
    let session_id = SessionId::new(req.session_id.clone());

    if let Some(identity) = resolve_caller_spiffe(peer.as_deref(), &headers, cp.mtls_enforced)? {
        if !identity.authorizes_session(&host_id, &session_id) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                format!(
                    "SPIFFE identity {identity} is not authorized for host={host_id} session={session_id}"
                ),
            ));
        }
    } else if cp.require_spiffe_auth {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "missing required X-SPIFFE-ID header",
        ));
    }

    let ts = now_ms();
    let cap_req = cp.nixbuild_policy.to_capability_request(&req, ts);

    let (decision, remaining_session_budget, pending_approval) = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let requested_ttl_secs = 1800;
        if let Err(err) = guard.compute_broker.check_provider_quota(
            "nixbuild",
            0,
            ts,
            requested_ttl_secs,
            req.estimated_cost_units,
            None,
            None,
        ) {
            guard.compute_broker.push_audit(
                vakhta_core::compute_broker::ComputeAuditKind::QuotaExceeded,
                session_id.clone(),
                format!("session:{session_id}"),
                "nixbuild",
                err.to_string(),
                serde_json::json!({
                    "provider": "nixbuild",
                    "estimated_cost_units": req.estimated_cost_units,
                }),
                ts,
            );
            cp.persist_locked(guard)?;
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                err.to_string(),
            ));
        }
        let decision = guard.broker.evaluate(cap_req);
        if let BrokerDecision::Allow { ref lease_id, .. } = decision {
            guard.compute_broker.record_provider_usage(
                "nixbuild",
                req.estimated_cost_units,
                session_id.clone(),
                lease_id.clone(),
                ts,
            );
        }
        let pending = if let BrokerDecision::RequireApproval(ref approval) = decision {
            cp.restate.register(
                approval.awakeable_id.clone(),
                approval.request.session_id.to_string(),
                approval.created_at_ms,
            );
            Some(approval.as_ref().clone())
        } else {
            None
        };
        let session_limit = guard
            .broker
            .budget
            .session_limits
            .get(&session_id)
            .copied()
            .unwrap_or(guard.broker.budget.default_session_limit);
        let session_spent = guard
            .broker
            .budget
            .session_spent
            .get(&session_id)
            .copied()
            .unwrap_or(0);
        let remaining = session_limit.saturating_sub(session_spent);
        cp.persist_locked(guard)?;
        (decision, remaining, pending)
    };

    if let Some(approval) = pending_approval {
        cp.start_approval_escalation(&approval).await?;
    }

    match decision {
        BrokerDecision::Allow {
            lease_id,
            expires_at_ms,
        } => {
            let grant = cp.nixbuild_policy.build_grant(
                &req,
                lease_id,
                expires_at_ms,
                remaining_session_budget,
            );
            Ok((StatusCode::OK, Json(grant)).into_response())
        }
        BrokerDecision::RequireApproval(approval) => {
            Ok((StatusCode::ACCEPTED, Json(approval)).into_response())
        }
        BrokerDecision::Deny { reason } => Err(ApiError::new(StatusCode::FORBIDDEN, reason)),
    }
}

#[derive(Debug, Deserialize)]
struct CasPutJsonReq {
    base64: String,
    #[serde(default)]
    mime_type: Option<String>,
}

async fn put_cas_object(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiError> {
    let _principal = cp.caller_principal(peer.as_deref(), &headers)?;
    let is_json = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("application/json"));

    let (raw_bytes, mime_type) = if is_json {
        let req: CasPutJsonReq = serde_json::from_slice(&body).map_err(|e| {
            ApiError::new(StatusCode::BAD_REQUEST, format!("invalid CAS JSON: {e}"))
        })?;
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(req.base64.trim())
            .map_err(|e| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    format!("invalid base64 payload: {e}"),
                )
            })?;
        (decoded, req.mime_type)
    } else {
        (body.to_vec(), None)
    };

    let size = raw_bytes.len();
    let report = cp.cas.put(&raw_bytes)?;
    let blob_ref = format!("blob:sha256:{}", report.digest);
    Ok(Json(serde_json::json!({
        "digest": report.digest,
        "blob_ref": blob_ref,
        "bytes": size,
        "mime_type": mime_type,
        "written_backends": report.written_backends,
    })))
}

async fn get_cas_object(
    State(cp): State<Arc<ControlPlane>>,
    Path(digest): Path<String>,
) -> Result<Vec<u8>, ApiError> {
    let bytes = cp.cas.get(&digest)?;
    Ok(bytes)
}

#[derive(Debug, Deserialize)]
struct DriverAcquireReq {
    driver_id: String,
    #[serde(default = "default_driver_lease_ttl_ms")]
    lease_ttl_ms: u64,
    #[serde(default)]
    force: bool,
    #[serde(default)]
    tool_locality: ToolLocality,
    #[serde(default = "default_driver_drain_timeout_ms")]
    drain_timeout_ms: u64,
}

fn default_driver_lease_ttl_ms() -> u64 {
    30_000
}

fn default_driver_drain_timeout_ms() -> u64 {
    15_000
}

#[derive(Debug, Deserialize)]
struct DriverHeartbeatReq {
    driver_id: String,
    epoch: u64,
    #[serde(default)]
    lease_ttl_ms: Option<u64>,
    #[serde(default)]
    tool_locality: Option<ToolLocality>,
}

#[derive(Debug, Deserialize)]
struct DriverCheckpointDeltaReq {
    kind: DeltaKind,
    summary: String,
    #[serde(default)]
    artifact_text: Option<String>,
    #[serde(default)]
    payload: Value,
}

#[derive(Debug, Deserialize)]
struct DriverCheckpointReq {
    driver_id: String,
    epoch: u64,
    #[serde(default)]
    checkpoint_text: Option<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    deltas: Vec<DriverCheckpointDeltaReq>,
}

#[derive(Debug, Deserialize)]
struct DriverReleaseReq {
    driver_id: String,
    epoch: u64,
    #[serde(default)]
    checkpoint_text: Option<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    resume_on_runner: bool,
    #[serde(default)]
    continuation_prompt: Option<String>,
}

/// Inspect a JSONL checkpoint and return a continuation prompt if the last conversational
/// message represents an unfinished turn (e.g., an unanswered user prompt or pending tool result).
fn checkpoint_unfinished_turn_prompt(checkpoint_text: &str) -> Option<String> {
    for raw_line in checkpoint_text.lines().rev() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(entry) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if entry.get("type").and_then(Value::as_str) != Some("message") {
            continue;
        }
        let Some(msg) = entry.get("message") else {
            continue;
        };
        let role = msg.get("role").and_then(Value::as_str).unwrap_or("");
        if role == "user" {
            return Some(
                "Continue and complete the pending user request from the replayed session checkpoint."
                    .to_string(),
            );
        }
        if role == "toolResult" || role == "tool_result" {
            return Some(
                "Continue executing from the latest tool result in the replayed session checkpoint."
                    .to_string(),
            );
        }
        if role == "assistant" {
            let stop_reason = msg.get("stopReason").and_then(Value::as_str).unwrap_or("");
            if matches!(stop_reason, "toolUse" | "aborted" | "interrupted") {
                return Some(
                    "Continue and complete the interrupted assistant turn from the replayed session checkpoint."
                        .to_string(),
                );
            }
            return None;
        }
    }
    None
}

fn authorize_session_driver(
    cp: &ControlPlane,
    peer: Option<&MtlsPeerIdentity>,
    headers: &HeaderMap,
    raw_id: &str,
) -> Result<(AuthzPrincipal, SessionId), ApiError> {
    let principal = cp.caller_principal(peer, headers)?;
    let sid = cp.resolve_session_id(&principal, raw_id)?;
    let session = {
        let guard = cp.inner.read().expect("lock poisoned");
        guard.sessions.get(&sid).cloned().ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?
    };
    let res = cp.session_authz_resource(&session);
    cp.authorize(&principal, VakhtaAction::SessionSteer, res)?;
    Ok((principal, sid))
}

async fn driver_acquire(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<DriverAcquireReq>,
) -> Result<Json<Value>, ApiError> {
    let driver_id = req.driver_id.trim().to_string();
    if driver_id.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "driver_id is required",
        ));
    }
    let (principal, sid) = authorize_session_driver(&cp, peer.as_deref(), &headers, &id)?;

    if !req.force && cp.runner_pool.is_steer_in_flight(&sid) {
        let timeout = Duration::from_millis(req.drain_timeout_ms.min(60_000));
        let drained = cp.runner_pool.wait_for_steer_drain(&sid, timeout).await;
        if !drained {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                format!(
                    "remote turn still in flight for session {sid} after {}ms drain timeout (pass force=true to interrupt)",
                    timeout.as_millis()
                ),
            ));
        }
    }

    let now = now_ms();
    let (lease, emitted_deltas, session_snapshot): (DriverLease, Vec<SemanticDelta>, SessionState) = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let session = guard.sessions.get_mut(&sid).ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?;
        let mut deltas = Vec::new();
        if session.status == SessionStatus::Pending || session.host_id.is_unassigned() {
            let candidate = if let Some(pinned) = session.pinned_host_id.clone() {
                cp.runner_pool
                    .is_runner_alive(&pinned, now)
                    .then_some(pinned)
            } else {
                cp.runner_pool
                    .list(now)
                    .into_iter()
                    .find(|r| r.alive)
                    .map(|r| r.host_id)
            };
            if let Some(target_host) = candidate {
                if let Ok(claim_delta) = session.claim_by_host(target_host, now) {
                    deltas.push(claim_delta);
                }
            }
        }
        let (lease, delta) = session.acquire_driver_lease(
            driver_id,
            principal.spiffe_id.clone(),
            req.tool_locality,
            req.lease_ttl_ms,
            req.force,
            now,
        )?;
        deltas.push(delta);
        let snapshot = session.clone();
        cp.persist_locked(guard)?;
        (lease, deltas, snapshot)
    };

    if req.force {
        cp.runner_pool.mark_steer_finished(&sid);
    }
    for delta in &emitted_deltas {
        cp.publish_delta(delta);
    }

    let checkpoint_text = if let Some(ref digest) = session_snapshot.checkpoint_cas_digest {
        cp.cas
            .get(digest)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
    } else {
        None
    };
    let blob_digests = checkpoint_text
        .as_deref()
        .map(extract_blob_sha256_digests)
        .unwrap_or_default();

    let preferred_model = session_snapshot.preferred_model.clone().or_else(|| {
        session_snapshot.deltas.iter().rev().find_map(|d| {
            d.payload
                .get("model")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        })
    });

    Ok(Json(serde_json::json!({
        "lease": lease,
        "session": session_snapshot,
        "checkpoint_cas_digest": session_snapshot.checkpoint_cas_digest,
        "checkpoint_text": checkpoint_text,
        "blob_digests": blob_digests,
        "preferred_model": preferred_model,
    })))
}

async fn driver_heartbeat(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<DriverHeartbeatReq>,
) -> Result<Json<Value>, ApiError> {
    let (_principal, sid) = authorize_session_driver(&cp, peer.as_deref(), &headers, &id)?;
    let (lease, host_id, session_epoch) = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let session = guard.sessions.get_mut(&sid).ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?;
        let lease = session.heartbeat_driver_lease(
            req.driver_id.trim(),
            req.epoch,
            req.lease_ttl_ms,
            req.tool_locality,
            now_ms(),
        )?;
        let host_id = session.host_id.clone();
        let session_epoch = session.epoch;
        cp.persist_locked(guard)?;
        (lease, host_id, session_epoch)
    };
    Ok(Json(serde_json::json!({
        "ok": true,
        "lease": lease,
        "host_id": host_id,
        "session_epoch": session_epoch,
    })))
}

async fn driver_checkpoint(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<DriverCheckpointReq>,
) -> Result<Json<Value>, ApiError> {
    let (_principal, sid) = authorize_session_driver(&cp, peer.as_deref(), &headers, &id)?;

    let checkpoint_digest = if let Some(text) = req
        .checkpoint_text
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        let report = cp.cas.put(text.as_bytes())?;
        Some(report.digest)
    } else {
        None
    };

    let mut prepared_deltas: Vec<(DeltaKind, String, Option<String>, Value)> = Vec::new();
    for item in req.deltas {
        let art_digest = if let Some(art) = item.artifact_text.as_deref().filter(|s| !s.is_empty())
        {
            let report = cp.cas.put(art.as_bytes())?;
            Some(report.digest)
        } else {
            None
        };
        prepared_deltas.push((item.kind, item.summary, art_digest, item.payload));
    }

    let (emitted, lease, session_snapshot) = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let session = guard.sessions.get_mut(&sid).ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?;
        let lease = session.heartbeat_driver_lease(
            req.driver_id.trim(),
            req.epoch,
            None,
            None,
            now_ms(),
        )?;
        if let Some(ref digest) = checkpoint_digest {
            session.checkpoint_cas_digest = Some(digest.clone());
        }
        if let Some(model_name) = req
            .model
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            session.preferred_model = Some(model_name.to_string());
        }
        let current_epoch = session.epoch;
        let mut emitted = Vec::new();
        for (kind, summary, art_digest, payload) in prepared_deltas {
            let delta = session.append_delta(
                current_epoch,
                kind,
                summary,
                art_digest,
                payload,
                now_ms(),
            )?;
            emitted.push(delta);
        }
        if emitted.is_empty() {
            if let Some(summary) = req
                .summary
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let delta = session.append_delta(
                    current_epoch,
                    DeltaKind::TurnDigest,
                    summary.to_string(),
                    checkpoint_digest.clone(),
                    serde_json::json!({
                        "driver_id": req.driver_id,
                        "model": session.preferred_model,
                    }),
                    now_ms(),
                )?;
                emitted.push(delta);
            }
        }
        let snapshot = session.clone();
        cp.persist_locked(guard)?;
        (emitted, lease, snapshot)
    };

    for delta in &emitted {
        cp.publish_delta(delta);
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "lease": lease,
        "checkpoint_cas_digest": session_snapshot.checkpoint_cas_digest,
        "emitted_deltas": emitted.len(),
    })))
}

async fn driver_release(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<DriverReleaseReq>,
) -> Result<Json<Value>, ApiError> {
    let (_principal, sid) = authorize_session_driver(&cp, peer.as_deref(), &headers, &id)?;

    let checkpoint_digest = if let Some(text) = req
        .checkpoint_text
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        let report = cp.cas.put(text.as_bytes())?;
        Some(report.digest)
    } else {
        None
    };

    let now = now_ms();
    let (delta, restack_steer, effective_digest) = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let session = guard.sessions.get_mut(&sid).ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?;
        let delta = session.release_driver_lease(
            req.driver_id.trim(),
            req.epoch,
            checkpoint_digest.clone(),
            req.summary,
            now,
        )?;
        let effective_digest = session.checkpoint_cas_digest.clone();
        // Ensure the session can be claimed by an alive runner host when its current host is
        // unassigned or offline (unless pinned to a different host).
        let current_host_alive = !session.host_id.is_unassigned()
            && cp.runner_pool.is_runner_alive(&session.host_id, now);
        if !current_host_alive && session.pinned_host_id.is_none() {
            session.host_id = HostId::unassigned();
            session.status = SessionStatus::Pending;
        }

        let explicit_prompt = req
            .continuation_prompt
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let inferred_prompt = req
            .checkpoint_text
            .as_deref()
            .and_then(checkpoint_unfinished_turn_prompt)
            .or_else(|| {
                effective_digest.as_deref().and_then(|d| {
                    cp.cas
                        .get(d)
                        .ok()
                        .and_then(|bytes| String::from_utf8(bytes).ok())
                        .and_then(|text| checkpoint_unfinished_turn_prompt(&text))
                })
            });
        let restack_prompt = if req.resume_on_runner {
            explicit_prompt.or(inferred_prompt).or_else(|| {
                Some("Continue the restacked session from the latest checkpoint.".to_string())
            })
        } else {
            inferred_prompt
        };

        let restack_steer = if let Some(prompt) = restack_prompt {
            let intent = SteeringIntent {
                request_id: format!("restack-{now}"),
                session_id: sid.clone(),
                prompt: prompt.clone(),
                requested_by: "vakhta:restack".to_string(),
                timestamp_ms: now,
            };
            match session.apply_steering(&intent) {
                Ok(receipt) => Some((intent.request_id, prompt, receipt.delta)),
                Err(_) => None,
            }
        } else {
            None
        };
        cp.persist_locked(guard)?;
        (delta, restack_steer, effective_digest)
    };

    cp.publish_delta(&delta);
    let mut restacked = false;
    if let Some((request_id, prompt, steer_delta)) = restack_steer {
        if let Some(ref sd) = steer_delta {
            cp.publish_delta(sd);
        }
        cp.runner_pool
            .enqueue_steer(sid.clone(), request_id, prompt);
        restacked = true;
    }
    cp.runner_pool.notify();
    Ok(Json(serde_json::json!({
        "ok": true,
        "checkpoint_cas_digest": effective_digest,
        "restacked": restacked,
        "delta": delta,
    })))
}

#[derive(Debug, Deserialize)]
pub struct CapabilityHttpReq {
    pub request_id: String,
    #[serde(default = "default_deployment")]
    pub deployment: String,
    pub host_id: String,
    pub session_id: String,
    pub capability: Capability,
    pub resource: String,
    pub justification: String,
    #[serde(default)]
    pub estimated_cost_units: u64,
}

fn default_deployment() -> String {
    "default".to_string()
}

async fn request_capability(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Json(req): Json<CapabilityHttpReq>,
) -> Result<Json<BrokerDecision>, ApiError> {
    let host_id = HostId::new(req.host_id);
    let session_id = SessionId::new(req.session_id);

    // Authenticate SPIFFE identity when presented or when SPIFFE auth is enforced.
    if let Some(identity) = resolve_caller_spiffe(peer.as_deref(), &headers, cp.mtls_enforced)? {
        if !identity.authorizes_session(&host_id, &session_id) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                format!(
                    "SPIFFE identity {identity} is not authorized for host={host_id} session={session_id}"
                ),
            ));
        }
    } else if cp.require_spiffe_auth {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "missing required X-SPIFFE-ID header",
        ));
    }

    let cap_req = CapabilityRequest {
        request_id: req.request_id,
        deployment: req.deployment,
        host_id,
        session_id,
        capability: req.capability,
        resource: req.resource,
        justification: req.justification,
        estimated_cost_units: req.estimated_cost_units,
        timestamp_ms: now_ms(),
    };

    let (decision, pending_approval) = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let decision = guard.broker.evaluate(cap_req);
        let pending = if let BrokerDecision::RequireApproval(ref approval) = decision {
            cp.restate.register(
                approval.awakeable_id.clone(),
                approval.request.session_id.to_string(),
                approval.created_at_ms,
            );
            Some(approval.as_ref().clone())
        } else {
            None
        };
        cp.persist_locked(guard)?;
        (decision, pending)
    };

    if let Some(approval) = pending_approval {
        cp.start_approval_escalation(&approval).await?;
    }

    Ok(Json(decision))
}

#[derive(Debug, Deserialize)]
pub struct SetTrustModeReq {
    pub scope: TrustScope,
    pub mode: TrustMode,
}

async fn set_trust_mode(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Json(req): Json<SetTrustModeReq>,
) -> Result<Json<Value>, ApiError> {
    let resource = trust_scope_resource(&req.scope);
    enforce_guest_stepup(
        &cp,
        peer.as_deref(),
        &headers,
        StepUpAction::SetTrustMode,
        &resource,
    )?;
    let mut guard = cp.inner.write().expect("lock poisoned");
    guard.broker.trust_policy.set(req.scope.clone(), req.mode);
    cp.persist_locked(guard)?;
    Ok(Json(serde_json::json!({
        "scope": req.scope,
        "mode": req.mode,
    })))
}

async fn list_approvals(State(cp): State<Arc<ControlPlane>>) -> Json<Vec<ApprovalRequest>> {
    let guard = cp.inner.read().expect("lock poisoned");
    Json(guard.broker.approvals.values().cloned().collect())
}

#[derive(Debug, Deserialize)]
pub struct ResolveApprovalReq {
    pub approved: bool,
    #[serde(default = "default_operator")]
    pub actor: String,
    #[serde(default)]
    pub reason: Option<String>,
}

async fn resolve_approval(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<ResolveApprovalReq>,
) -> Result<Json<ApprovalRequest>, ApiError> {
    enforce_guest_stepup(
        &cp,
        peer.as_deref(),
        &headers,
        StepUpAction::ResolveApproval,
        &id,
    )?;
    let ts = now_ms();
    let (resolved, restate_action, activated_cloud) = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let resolved =
            guard
                .broker
                .resolve_approval(&id, req.approved, req.actor, req.reason, ts)?;
        let (action, cloud_instance) = match &resolved.status {
            ApprovalStatus::Approved {
                lease_id,
                expires_at_ms,
                actor,
                ..
            } => {
                let activated = guard.cloud.activate_after_approval(&id, ts);
                (
                    Some((
                        resolved.awakeable_id.clone(),
                        Ok(serde_json::json!({
                            "approved": true,
                            "actor": actor,
                            "lease_id": lease_id,
                            "expires_at_ms": expires_at_ms,
                        })),
                    )),
                    activated,
                )
            }
            ApprovalStatus::Rejected { reason, .. } => {
                let _ = guard.cloud.reject_pending_for_approval(&id);
                (
                    Some((resolved.awakeable_id.clone(), Err(reason.clone()))),
                    None,
                )
            }
            ApprovalStatus::Pending => (None, None),
        };
        cp.persist_locked(guard)?;
        (resolved, action, cloud_instance)
    };

    if let Some((awakeable_id, outcome)) = restate_action {
        let idem_key = format!("approval-resolve-{}", resolved.approval_id);
        match outcome {
            Ok(payload) => {
                cp.restate
                    .resolve_and_dispatch(&awakeable_id, payload, ts, Some(&idem_key))
                    .await?;
            }
            Err(reason) => {
                cp.restate
                    .reject_and_dispatch(&awakeable_id, reason, ts, Some(&idem_key))
                    .await?;
            }
        }
    }

    if let Some(cloud_inst) = activated_cloud {
        let approver = match &resolved.status {
            ApprovalStatus::Approved { actor, .. } => actor.clone(),
            _ => "operator".to_string(),
        };
        let _ = launch_approved_cloud_instance(&cp, &cloud_inst, &approver).await;

        let timer_idem = format!("cloud-teardown-ttl-{}", cloud_inst.instance_id);
        cp.restate
            .send_delayed_session_handler(
                cloud_inst.session_id.as_str(),
                "teardown_cloud_instance",
                cloud_inst.ttl_ms,
                serde_json::json!({
                    "instance_id": cloud_inst.instance_id,
                    "approval_request_id": cloud_inst.approval_request_id,
                    "provider": cloud_inst.provider,
                    "host_id": cloud_inst.host_id,
                    "reason": "ttl_expired",
                }),
                Some(&timer_idem),
            )
            .await?;
        let mut guard = cp.inner.write().expect("lock poisoned");
        let _ = guard
            .cloud
            .mark_teardown_timer_scheduled(&cloud_inst.instance_id);
        cp.persist_locked(guard)?;
    }

    Ok(Json(resolved))
}

async fn list_audit(State(cp): State<Arc<ControlPlane>>) -> Json<Vec<AuditEntry>> {
    let guard = cp.inner.read().expect("lock poisoned");
    Json(guard.broker.audit_log.clone())
}

#[derive(Debug, Deserialize)]
pub struct AddNoteReq {
    pub session_id: String,
    pub scope: Scope,
    pub provenance: Provenance,
    pub content: String,
    #[serde(default)]
    pub embedding: Vec<f32>,
    #[serde(default)]
    pub valid_from_ms: Option<u64>,
    #[serde(default)]
    pub valid_until_ms: Option<u64>,
    #[serde(default)]
    pub supersedes: Option<String>,
    #[serde(default)]
    pub summary_block_id: Option<String>,
    #[serde(default)]
    pub store_in_cas: bool,
}

async fn add_memory_note(
    State(cp): State<Arc<ControlPlane>>,
    Json(req): Json<AddNoteReq>,
) -> Result<(StatusCode, Json<MemoryNote>), ApiError> {
    if req.content.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "note content cannot be empty",
        ));
    }
    let supersedes = match req.supersedes {
        Some(raw) => Some(NoteId::parse_wire(&raw)?),
        None => None,
    };
    let cas_digest = if req.store_in_cas {
        Some(cp.cas.put(req.content.as_bytes())?.digest)
    } else {
        None
    };

    let ts = now_ms();
    let note = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let seq = guard.memory.next_seq.max(1);
        guard.memory.next_seq = seq.saturating_add(1);
        let sid = SessionId::new(req.session_id);
        let note = MemoryNote {
            id: NoteId::new(ts, sid.clone(), seq),
            author_session: sid,
            scope: req.scope,
            provenance: req.provenance,
            content: req.content,
            embedding: req.embedding,
            valid_from_ms: req.valid_from_ms.unwrap_or(ts),
            valid_until_ms: req.valid_until_ms,
            supersedes,
            summary_block_id: req.summary_block_id,
            cas_digest,
            quarantine: QuarantineStatus::Clear,
            tombstone: None,
        };
        guard.memory.insert_note(note.clone());
        cp.persist_locked(guard)?;
        note
    };

    Ok((StatusCode::CREATED, Json(note)))
}

async fn query_memory(
    State(cp): State<Arc<ControlPlane>>,
    Json(query): Json<MemoryQuery>,
) -> Json<Vec<RankedMemory>> {
    let guard = cp.inner.read().expect("lock poisoned");
    Json(guard.memory.query(&query, now_ms()))
}

#[derive(Debug, Deserialize)]
pub struct MemoryFeedbackReq {
    pub note_id: String,
    pub rater_session: String,
    pub kind: FeedbackKind,
    #[serde(default = "default_weight")]
    pub weight: f64,
    #[serde(default)]
    pub reason: Option<String>,
}

const fn default_weight() -> f64 {
    1.0
}

#[derive(Debug, Serialize, Deserialize)]
pub struct MemoryFeedbackResp {
    pub note_id: String,
    pub quarantined: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert: Option<AdminReviewAlert>,
}

async fn memory_feedback(
    State(cp): State<Arc<ControlPlane>>,
    Json(req): Json<MemoryFeedbackReq>,
) -> Result<Json<MemoryFeedbackResp>, ApiError> {
    let note_id = NoteId::parse_wire(&req.note_id)?;
    let mut guard = cp.inner.write().expect("lock poisoned");
    let alert = guard.memory.record_feedback(
        &note_id,
        SessionId::new(req.rater_session),
        req.kind,
        req.weight,
        req.reason,
        now_ms(),
    )?;
    let quarantined = guard
        .memory
        .notes
        .get(&note_id)
        .is_some_and(|n| n.quarantine != QuarantineStatus::Clear);
    cp.persist_locked(guard)?;

    Ok(Json(MemoryFeedbackResp {
        note_id: note_id.to_wire(),
        quarantined,
        alert,
    }))
}

#[derive(Debug, Deserialize)]
pub struct ScrubReq {
    #[serde(default = "default_operator")]
    pub actor: String,
    #[serde(default)]
    pub reason: Option<String>,
}

async fn scrub_memory_note(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<ScrubReq>,
) -> Result<Json<ScrubResult>, ApiError> {
    enforce_guest_stepup(
        &cp,
        peer.as_deref(),
        &headers,
        StepUpAction::ScrubMemory,
        &id,
    )?;
    let note_id = NoteId::parse_wire(&id)?;
    let result = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let res = guard
            .memory
            .confirm_dangerous(&note_id, req.actor, req.reason, now_ms())?;
        if let Some(ref digest) = res.scrubbed_cas_digest {
            let _ = cp.cas.tombstone_and_scrub(digest)?;
        }
        cp.persist_locked(guard)?;
        res
    };

    Ok(Json(result))
}

async fn list_memory_alerts(State(cp): State<Arc<ControlPlane>>) -> Json<Vec<AdminReviewAlert>> {
    let guard = cp.inner.read().expect("lock poisoned");
    Json(guard.memory.alerts.values().cloned().collect())
}

#[derive(Debug, Deserialize)]
pub struct SignCsrHttpReq {
    pub csr_pem: String,
    pub metadata: HardwareCsrMetadata,
    #[serde(default)]
    pub common_name: Option<String>,
    #[serde(default = "default_cert_justification")]
    pub justification: String,
}

#[derive(Debug, Deserialize)]
pub struct SignSshHttpReq {
    pub public_key: String,
    pub metadata: HardwareCsrMetadata,
    #[serde(default)]
    pub valid_principals: Vec<String>,
    #[serde(default = "default_cert_justification")]
    pub justification: String,
}

fn default_cert_justification() -> String {
    "short-lived workload certificate rotation".to_string()
}

fn identity_host_session(identity: &SpiffeIdentity) -> (HostId, SessionId) {
    match &identity.principal {
        SpiffePrincipal::Session {
            host_id,
            session_id,
        } => (host_id.clone(), session_id.clone()),
        SpiffePrincipal::Human { user } => (
            HostId::new("control-plane"),
            SessionId::new(format!("human-{user}")),
        ),
        SpiffePrincipal::Guest { guest_id } => (
            HostId::new("guest-edge"),
            SessionId::new(format!("guest-{guest_id}")),
        ),
    }
}

fn verify_caller_matches_spiffe(
    cp: &ControlPlane,
    peer: Option<&MtlsPeerIdentity>,
    headers: &HeaderMap,
    identity: &SpiffeIdentity,
) -> Result<(), ApiError> {
    if let Some(caller_id) = resolve_caller_spiffe(peer, headers, cp.mtls_enforced)? {
        if caller_id != *identity && !matches!(caller_id.principal, SpiffePrincipal::Human { .. }) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                format!("caller {caller_id} cannot mint credentials for {identity}"),
            ));
        }
    } else if cp.require_spiffe_auth {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "missing required X-SPIFFE-ID header",
        ));
    }
    Ok(())
}

async fn resolve_openbao_token(
    cp: &ControlPlane,
    openbao: &OpenBaoClient,
    headers: &HeaderMap,
) -> Result<String, ApiError> {
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        if let Some(jwt) = auth.strip_prefix("Bearer ").map(str::trim) {
            if !jwt.is_empty() {
                let lease = openbao.login_spiffe_jwt(jwt).await?;
                return Ok(lease.client_token);
            }
        }
    }
    cp.openbao_ephemeral_token
        .clone()
        .ok_or_else(|| ApiError::from(OpenBaoError::AuthRequired))
}

async fn sign_csr(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Json(req): Json<SignCsrHttpReq>,
) -> Result<Response, ApiError> {
    let openbao = cp.openbao.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "OpenBao PKI backend is not configured",
        )
    })?;

    let identity = SpiffeIdentity::parse(&req.metadata.spiffe_id)?;
    verify_caller_matches_spiffe(&cp, peer.as_deref(), &headers, &identity)?;
    let validated_ttl = openbao
        .ttl_policy()
        .validate_x509_ttl(Some(req.metadata.requested_ttl_secs))?;

    let (host_id, session_id) = identity_host_session(&identity);
    let ts = now_ms();
    let cap_req = CapabilityRequest {
        request_id: format!("cert-x509-{ts}"),
        deployment: "default".to_string(),
        host_id,
        session_id,
        capability: Capability::CertSign,
        resource: format!(
            "x509:{}:{:?}:{}s",
            identity.to_uri(),
            req.metadata.key_kind,
            validated_ttl
        ),
        justification: req.justification,
        estimated_cost_units: 1,
        timestamp_ms: ts,
    };

    let (decision, pending_approval) = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let decision = guard.broker.evaluate(cap_req);
        let pending = if let BrokerDecision::RequireApproval(ref approval) = decision {
            cp.restate.register(
                approval.awakeable_id.clone(),
                approval.request.session_id.to_string(),
                approval.created_at_ms,
            );
            Some(approval.as_ref().clone())
        } else {
            None
        };
        cp.persist_locked(guard)?;
        (decision, pending)
    };

    if let Some(approval) = pending_approval {
        cp.start_approval_escalation(&approval).await?;
    }

    match decision {
        BrokerDecision::Deny { reason } => Err(ApiError::new(StatusCode::FORBIDDEN, reason)),
        BrokerDecision::RequireApproval(approval) => {
            Ok((StatusCode::ACCEPTED, Json(approval)).into_response())
        }
        BrokerDecision::Allow { .. } => {
            let token = resolve_openbao_token(&cp, openbao, &headers).await?;
            let signed: SignedX509Cert = openbao
                .sign_pki_csr(
                    &token,
                    &SignCsrRequest {
                        csr_pem: req.csr_pem,
                        metadata: req.metadata,
                        common_name: req.common_name,
                    },
                )
                .await?;
            Ok((StatusCode::OK, Json(signed)).into_response())
        }
    }
}

async fn sign_ssh(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Json(req): Json<SignSshHttpReq>,
) -> Result<Response, ApiError> {
    let openbao = cp.openbao.as_ref().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "OpenBao SSH CA backend is not configured",
        )
    })?;

    let identity = SpiffeIdentity::parse(&req.metadata.spiffe_id)?;
    verify_caller_matches_spiffe(&cp, peer.as_deref(), &headers, &identity)?;
    let validated_ttl = openbao
        .ttl_policy()
        .validate_ssh_ttl(Some(req.metadata.requested_ttl_secs))?;

    let (host_id, session_id) = identity_host_session(&identity);
    let ts = now_ms();
    let cap_req = CapabilityRequest {
        request_id: format!("cert-ssh-{ts}"),
        deployment: "default".to_string(),
        host_id,
        session_id,
        capability: Capability::CertSign,
        resource: format!(
            "ssh:{}:{:?}:{}s",
            identity.to_uri(),
            req.metadata.key_kind,
            validated_ttl
        ),
        justification: req.justification,
        estimated_cost_units: 1,
        timestamp_ms: ts,
    };

    let (decision, pending_approval) = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let decision = guard.broker.evaluate(cap_req);
        let pending = if let BrokerDecision::RequireApproval(ref approval) = decision {
            cp.restate.register(
                approval.awakeable_id.clone(),
                approval.request.session_id.to_string(),
                approval.created_at_ms,
            );
            Some(approval.as_ref().clone())
        } else {
            None
        };
        cp.persist_locked(guard)?;
        (decision, pending)
    };

    if let Some(approval) = pending_approval {
        cp.start_approval_escalation(&approval).await?;
    }

    match decision {
        BrokerDecision::Deny { reason } => Err(ApiError::new(StatusCode::FORBIDDEN, reason)),
        BrokerDecision::RequireApproval(approval) => {
            Ok((StatusCode::ACCEPTED, Json(approval)).into_response())
        }
        BrokerDecision::Allow { .. } => {
            let token = resolve_openbao_token(&cp, openbao, &headers).await?;
            let signed: SignedSshCert = openbao
                .sign_ssh_public_key(
                    &token,
                    &SignSshRequest {
                        public_key: req.public_key,
                        metadata: req.metadata,
                        valid_principals: req.valid_principals,
                    },
                )
                .await?;
            Ok((StatusCode::OK, Json(signed)).into_response())
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct SearchQuery {
    pub q: String,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default = "default_search_limit")]
    pub limit: usize,
    #[serde(default)]
    pub deep: Option<bool>,
}

/// Combined hit returned when `GET /v1/search?deep=true` inspects both digests and CAS transcripts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeepSearchHit {
    pub session_id: SessionId,
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_digest: Option<String>,
    pub snippet: String,
    pub source: String,
    pub rank: f64,
}

const fn default_search_limit() -> usize {
    20
}

fn tokenize_search_terms(query: &str) -> Vec<String> {
    query
        .split(|c: char| !c.is_alphanumeric() && c != '_' && c != ':')
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

fn extract_context_snippet(text: &str, match_byte_offset: usize, target_chars: usize) -> String {
    let total_bytes = text.len();
    let clamped_offset = match_byte_offset.min(total_bytes);

    // Count characters before the match so we can slice a ~160-char window safely on UTF-8 boundaries.
    let before_chars = text[..clamped_offset].chars().count();
    let lead = target_chars / 3;
    let start_char = before_chars.saturating_sub(lead);

    let mut char_indices = text.char_indices();
    let start_byte = char_indices
        .nth(start_char)
        .map_or(total_bytes, |(idx, _)| idx);
    let end_byte = text[start_byte..]
        .char_indices()
        .nth(target_chars)
        .map_or(total_bytes, |(rel, _)| start_byte + rel);

    let raw_slice = &text[start_byte..end_byte];
    let normalized = raw_slice.split_whitespace().collect::<Vec<_>>().join(" ");
    let prefix = if start_byte > 0 { "..." } else { "" };
    let suffix = if end_byte < total_bytes { "..." } else { "" };
    format!("{prefix}{normalized}{suffix}")
}

fn search_in_memory_digests(
    snapshot: &ControlPlaneSnapshot,
    needle_tokens: &[String],
    session_filter: Option<&SessionId>,
    limit: usize,
) -> Vec<TurnDigestSearchHit> {
    let mut hits = Vec::new();
    for (sid, session) in &snapshot.sessions {
        if let Some(target) = session_filter {
            if sid != target {
                continue;
            }
        }
        for delta in &session.deltas {
            let hay = delta.summary.to_ascii_lowercase();
            let matched = needle_tokens
                .iter()
                .filter(|tok| hay.contains(tok.as_str()))
                .count();
            if matched > 0 {
                let rank = (matched as f64) / (needle_tokens.len() as f64);
                hits.push(TurnDigestSearchHit {
                    delta: delta.clone(),
                    rank,
                });
            }
        }
    }
    hits.sort_by(|a, b| {
        b.rank
            .total_cmp(&a.rank)
            .then_with(|| b.delta.timestamp_ms.cmp(&a.delta.timestamp_ms))
            .then_with(|| b.delta.seq.cmp(&a.delta.seq))
    });
    hits.truncate(limit);
    hits
}

async fn search_digests(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Query(query): Query<SearchQuery>,
) -> Result<Response, ApiError> {
    let deep = query.deep.unwrap_or(false);
    if deep {
        let resource = query.session_id.as_deref().unwrap_or("*");
        enforce_guest_stepup(
            &cp,
            peer.as_deref(),
            &headers,
            StepUpAction::ReadDeepArchive,
            resource,
        )?;
    }
    if query.q.trim().is_empty() || query.limit == 0 {
        return if deep {
            Ok(Json(Vec::<DeepSearchHit>::new()).into_response())
        } else {
            Ok(Json(Vec::<TurnDigestSearchHit>::new()).into_response())
        };
    }

    let session_filter = query.session_id.as_deref().map(SessionId::new);
    let needle_tokens = tokenize_search_terms(&query.q);
    if needle_tokens.is_empty() {
        return if deep {
            Ok(Json(Vec::<DeepSearchHit>::new()).into_response())
        } else {
            Ok(Json(Vec::<TurnDigestSearchHit>::new()).into_response())
        };
    }

    let mut principal = cp.caller_principal(peer.as_deref(), &headers)?;
    if deep && principal.kind == "guest" {
        principal
            .attributes
            .insert("step_up_verified".to_string(), Value::Bool(true));
    }
    let allowed_session_ids: BTreeSet<SessionId> = {
        let guard = cp.inner.read().expect("lock poisoned");
        guard
            .sessions
            .iter()
            .filter(|(_, session)| {
                let res = cp.session_authz_resource(session);
                cp.is_authorized(&principal, VakhtaAction::SessionReadTranscript, res)
            })
            .map(|(sid, _)| sid.clone())
            .collect()
    };

    let digest_hits: Vec<TurnDigestSearchHit> = if let Some(ref pg) = cp.pg {
        pg.search_digests_fts(&query.q, session_filter.as_ref(), query.limit)
            .await?
    } else {
        let guard = cp.inner.read().expect("lock poisoned");
        search_in_memory_digests(&guard, &needle_tokens, session_filter.as_ref(), query.limit)
    }
    .into_iter()
    .filter(|hit| allowed_session_ids.contains(&hit.delta.session_id))
    .collect();

    if !deep {
        return Ok(Json(digest_hits).into_response());
    }

    let mut combined: Vec<(u64, DeepSearchHit)> = digest_hits
        .into_iter()
        .map(|hit| {
            let ts = hit.delta.timestamp_ms;
            (
                ts,
                DeepSearchHit {
                    session_id: hit.delta.session_id,
                    seq: hit.delta.seq,
                    cas_digest: hit.delta.cas_digest,
                    snippet: extract_context_snippet(&hit.delta.summary, 0, 160),
                    source: "digest".to_string(),
                    rank: hit.rank,
                },
            )
        })
        .collect();

    // Collect CAS-backed deltas while holding a brief read lock, then read CAS objects lock-free.
    let cas_candidates: Vec<(SessionId, u64, u64, String)> = {
        let guard = cp.inner.read().expect("lock poisoned");
        let mut items = Vec::new();
        for (sid, session) in &guard.sessions {
            if !allowed_session_ids.contains(sid) {
                continue;
            }
            if let Some(ref target) = session_filter {
                if sid != target {
                    continue;
                }
            }
            for delta in &session.deltas {
                if let Some(ref digest) = delta.cas_digest {
                    items.push((sid.clone(), delta.seq, delta.timestamp_ms, digest.clone()));
                }
            }
        }
        items
    };

    for (sid, seq, timestamp_ms, digest) in cas_candidates {
        let Ok(bytes) = cp.cas.get(&digest) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        let lower = text.to_ascii_lowercase();

        let mut first_match: Option<usize> = None;
        let mut all_matched = true;
        for token in &needle_tokens {
            if let Some(pos) = lower.find(token.as_str()) {
                first_match = Some(first_match.map_or(pos, |best| best.min(pos)));
            } else {
                all_matched = false;
                break;
            }
        }

        if all_matched {
            let snippet = extract_context_snippet(&text, first_match.unwrap_or(0), 160);
            combined.push((
                timestamp_ms,
                DeepSearchHit {
                    session_id: sid,
                    seq,
                    cas_digest: Some(digest),
                    snippet,
                    source: "cas_artifact".to_string(),
                    rank: 1.0,
                },
            ));
        }
    }

    combined.sort_by(|(ts_a, a), (ts_b, b)| {
        b.rank
            .total_cmp(&a.rank)
            .then_with(|| ts_b.cmp(ts_a))
            .then_with(|| b.seq.cmp(&a.seq))
            .then_with(|| a.source.cmp(&b.source))
    });
    combined.truncate(query.limit);
    let results: Vec<DeepSearchHit> = combined.into_iter().map(|(_, hit)| hit).collect();
    Ok(Json(results).into_response())
}

#[derive(Debug, Deserialize)]
pub struct CreateStepUpChallengeReq {
    #[serde(default, alias = "spiffe_id")]
    pub guest_spiffe_id: Option<String>,
    pub action: StepUpAction,
    pub resource: String,
    #[serde(default)]
    pub justification: Option<String>,
}

async fn create_stepup_challenge(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Json(req): Json<CreateStepUpChallengeReq>,
) -> Result<(StatusCode, Json<StepUpChallenge>), ApiError> {
    let caller_id = resolve_caller_spiffe(peer.as_deref(), &headers, cp.mtls_enforced)?;

    let guest_identity = match req.guest_spiffe_id {
        Some(raw) => {
            let parsed = SpiffeIdentity::parse(&raw)?;
            if let Some(ref caller) = caller_id {
                if matches!(caller.principal, SpiffePrincipal::Guest { .. }) && *caller != parsed {
                    return Err(ApiError::new(
                        StatusCode::FORBIDDEN,
                        format!("guest caller {caller} cannot request step-up for {parsed}"),
                    ));
                }
            }
            parsed
        }
        None => caller_id.ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "guest_spiffe_id or X-SPIFFE-ID header is required",
            )
        })?,
    };

    let (challenge, notification) = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let challenge =
            guard
                .stepup
                .create_challenge(guest_identity, req.action, req.resource, now_ms())?;
        let notif = ApprovalNotification::for_stepup(&challenge, req.justification.as_deref());
        cp.persist_locked(guard)?;
        (challenge, notif)
    };

    let _ = cp.notifier.notify(notification).await;
    Ok((StatusCode::CREATED, Json(challenge)))
}

async fn list_stepup_challenges(State(cp): State<Arc<ControlPlane>>) -> Json<Vec<StepUpChallenge>> {
    let guard = cp.inner.read().expect("lock poisoned");
    Json(guard.stepup.list_challenges(now_ms()))
}

#[derive(Debug, Deserialize)]
pub struct VerifyStepUpReq {
    #[serde(default)]
    pub approver_spiffe_id: Option<String>,
    #[serde(default = "default_stepup_method")]
    pub method: StepUpVerificationMethod,
    #[serde(default)]
    pub grant_ttl_secs: Option<u64>,
}

const fn default_stepup_method() -> StepUpVerificationMethod {
    StepUpVerificationMethod::SecondDeviceApproval
}

#[derive(Debug, Deserialize, Default)]
pub struct RejectStepUpReq {
    #[serde(default)]
    pub approver_spiffe_id: Option<String>,
}

fn resolve_human_approver(
    cp: &ControlPlane,
    peer: Option<&MtlsPeerIdentity>,
    headers: &HeaderMap,
    body_approver: Option<&str>,
) -> Result<SpiffeIdentity, ApiError> {
    if let Some(caller_id) = resolve_caller_spiffe(peer, headers, cp.mtls_enforced)? {
        if !matches!(caller_id.principal, SpiffePrincipal::Human { .. }) {
            return Err(ApiError::from(StepUpError::ApproverNotHuman(
                caller_id.to_uri(),
            )));
        }
        if let Some(raw_body) = body_approver {
            let body_id = SpiffeIdentity::parse(raw_body)?;
            if body_id != caller_id {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    format!(
                        "caller SPIFFE identity {caller_id} does not match approver_spiffe_id {body_id}"
                    ),
                ));
            }
        }
        return Ok(caller_id);
    }

    if cp.require_spiffe_auth {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "missing required X-SPIFFE-ID header",
        ));
    }

    let raw_body = body_approver.ok_or_else(|| {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "human approver X-SPIFFE-ID header or approver_spiffe_id is required",
        )
    })?;
    let body_id = SpiffeIdentity::parse(raw_body)?;
    if !matches!(body_id.principal, SpiffePrincipal::Human { .. }) {
        return Err(ApiError::from(StepUpError::ApproverNotHuman(
            body_id.to_uri(),
        )));
    }
    Ok(body_id)
}

async fn verify_stepup_challenge(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<VerifyStepUpReq>,
) -> Result<Json<StepUpGrant>, ApiError> {
    let approver = resolve_human_approver(
        &cp,
        peer.as_deref(),
        &headers,
        req.approver_spiffe_id.as_deref(),
    )?;
    let grant_ttl_ms = req.grant_ttl_secs.map(|s| s.saturating_mul(1_000));

    let grant = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let grant = guard.stepup.verify_challenge_with_ttl(
            &id,
            &approver,
            req.method,
            grant_ttl_ms,
            now_ms(),
        )?;
        cp.persist_locked(guard)?;
        grant
    };

    Ok(Json(grant))
}

async fn reject_stepup_challenge(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<RejectStepUpReq>,
) -> Result<Json<StepUpChallenge>, ApiError> {
    let approver = resolve_human_approver(
        &cp,
        peer.as_deref(),
        &headers,
        req.approver_spiffe_id.as_deref(),
    )?;

    let rejected = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let rejected = guard.stepup.reject_challenge(&id, &approver, now_ms())?;
        cp.persist_locked(guard)?;
        rejected
    };

    Ok(Json(rejected))
}

// ---------------------------------------------------------------------------
// Public Tabnet Access Knock Requests, Approval Attenuation & Ephemeral Grants
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct CreateTabRequestHttp {
    requester_name: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    client_ip: Option<String>,
    #[serde(default)]
    user_agent: Option<String>,
    #[serde(default)]
    requested_permissions: Vec<String>,
    #[serde(default)]
    requested_session_ids: Option<Vec<String>>,
    #[serde(default)]
    requested_ttl_secs: Option<u64>,
    #[serde(default)]
    device_enrollment: Option<TabDeviceEnrollment>,
}

#[derive(Debug, Deserialize)]
struct ApproveTabRequestHttp {
    #[serde(default)]
    approver_spiffe_id: Option<String>,
    #[serde(default)]
    read_only: bool,
    #[serde(default)]
    narrow_permissions: Option<Vec<String>>,
    #[serde(default)]
    deny_permissions: Vec<String>,
    #[serde(default)]
    session_ids: Option<Vec<String>>,
    #[serde(default)]
    ttl_secs: Option<u64>,
    #[serde(default)]
    reconnect_grace_secs: Option<u64>,
    #[serde(default)]
    enroll_device: bool,
    #[serde(default)]
    enroll_label: Option<String>,
    #[serde(default)]
    enroll_max_cert_ttl_secs: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct DenyOrRevokeTabRequestHttp {
    #[serde(default)]
    approver_spiffe_id: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FetchTabCredentialsHttp {
    grant_token: String,
}

#[derive(Debug, Deserialize)]
struct TabRequestSecretQuery {
    #[serde(default)]
    claim_secret: Option<String>,
}

fn sample_authz_resource_for_action(action: VakhtaAction, owner_spiffe_id: &str) -> AuthzResource {
    match action {
        VakhtaAction::SessionCreate
        | VakhtaAction::SessionList
        | VakhtaAction::SessionReadMetadata
        | VakhtaAction::SessionReadTranscript
        | VakhtaAction::SessionSteer
        | VakhtaAction::SessionAttachPty
        | VakhtaAction::SessionFork
        | VakhtaAction::SessionShare
        | VakhtaAction::SessionTerminate
        | VakhtaAction::SessionMigrate
        | VakhtaAction::SessionOverride => AuthzResource::Session {
            session_id: "*".to_string(),
            owner_spiffe_id: owner_spiffe_id.to_string(),
            origin_owner_spiffe_id: owner_spiffe_id.to_string(),
            host_id: "unassigned".to_string(),
            halted_by_revocation: false,
            runner_tenancy: "shared".to_string(),
            runner_owner_spiffe_id: String::new(),
            runner_allow_collaborators: true,
        },
        VakhtaAction::RunnerView
        | VakhtaAction::RunnerSchedule
        | VakhtaAction::RunnerRegister
        | VakhtaAction::RunnerManage => AuthzResource::Runner {
            host_id: "*".to_string(),
            owner_spiffe_id: owner_spiffe_id.to_string(),
            tenancy: "shared".to_string(),
            isolation_tier: "standard".to_string(),
            allow_collaborators: true,
        },
        _ => AuthzResource::Global,
    }
}

async fn create_tab_request(
    State(cp): State<Arc<ControlPlane>>,
    Json(req): Json<CreateTabRequestHttp>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let (view, claim_secret) = cp
        .tab_access
        .create_request(
            CreateTabRequestInput {
                requester_name: req.requester_name,
                reason: req.reason,
                client_ip: req.client_ip,
                user_agent: req.user_agent,
                requested_permissions: req.requested_permissions,
                requested_session_ids: req.requested_session_ids,
                requested_ttl_secs: req.requested_ttl_secs,
                device_enrollment: req.device_enrollment,
            },
            now_ms(),
        )
        .map_err(|msg| ApiError::new(StatusCode::BAD_REQUEST, msg))?;

    let scope_desc = view
        .requested_session_ids
        .as_ref()
        .map_or_else(|| "all approver sessions".to_string(), |ids| ids.join(", "));
    let ip_desc = view.client_ip.as_deref().unwrap_or("unknown-ip");
    let enroll_hint = view
        .device_enrollment
        .as_ref()
        .map(|e| {
            format!(
                " · device-key: {} ({}) [add --enroll-device]",
                e.label, e.key_kind
            )
        })
        .unwrap_or_default();
    let detail = format!(
        "Tabnet access knock {} from '{}' ({ip_desc}) · SAS {} · perms [{}] · scope: {} · ttl: {}s · reason: {}{} · run: vakhta tab-requests approve {}",
        view.request_id,
        view.requester_name,
        view.sas_code,
        view.requested_permissions.join(", "),
        scope_desc,
        view.requested_ttl_secs,
        if view.reason.is_empty() {
            "-"
        } else {
            view.reason.as_str()
        },
        enroll_hint,
        view.request_id
    );
    let _ = cp
        .notifier
        .notify(ApprovalNotification {
            approval_id: view.request_id.clone(),
            awakeable_id: format!("tab-sas-{}", view.sas_code),
            session_id: scope_desc,
            host_id: "tabnet-edge".to_string(),
            capability: Capability::EphemeralLeaseFallback,
            resource: format!("tabnet:{}", view.request_id),
            justification: detail,
            trust_mode: TrustMode::Untrusted,
        })
        .await;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "request": view,
            "claim_secret": claim_secret,
        })),
    ))
}

async fn list_tab_requests(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
) -> Result<Json<Vec<TabAccessRequestView>>, ApiError> {
    let caller = resolve_caller_spiffe(peer.as_deref(), &headers, cp.mtls_enforced)?;
    if let Some(ref id) = caller {
        if matches!(id.principal, SpiffePrincipal::Guest { .. }) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "only human operators can list pending tab access requests",
            ));
        }
    }
    Ok(Json(cp.tab_access.list_requests(now_ms())))
}

async fn get_tab_request(
    State(cp): State<Arc<ControlPlane>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(query): Query<TabRequestSecretQuery>,
) -> Result<Json<Value>, ApiError> {
    let secret = headers
        .get("x-tab-claim-secret")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            query
                .claim_secret
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
    let Some((view, grant_token)) = cp.tab_access.get_request(&id, secret, now_ms()) else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("tab access request '{id}' not found"),
        ));
    };
    Ok(Json(serde_json::json!({
        "request": view,
        "grant_token": grant_token,
    })))
}

struct TabStatusSseStream {
    initial: Option<TabStatusEvent>,
    live: BroadcastStream<TabStatusEvent>,
    include_grant_token: bool,
}

impl Stream for TabStatusSseStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let format_ev = |ev: TabStatusEvent, include_token: bool| {
            let token = if include_token { ev.grant_token } else { None };
            let data = serde_json::to_string(&serde_json::json!({
                "request": ev.view,
                "grant_token": token,
            }))
            .unwrap_or_else(|_| "{}".to_string());
            Event::default().event("tab_status").data(data)
        };
        if let Some(ev) = self.initial.take() {
            return Poll::Ready(Some(Ok(format_ev(ev, self.include_grant_token))));
        }
        loop {
            match Pin::new(&mut self.live).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Err(_))) => continue,
                Poll::Ready(Some(Ok(ev))) => {
                    return Poll::Ready(Some(Ok(format_ev(ev, self.include_grant_token))));
                }
            }
        }
    }
}

async fn stream_tab_request_events(
    State(cp): State<Arc<ControlPlane>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(query): Query<TabRequestSecretQuery>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let secret = headers
        .get("x-tab-claim-secret")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            query
                .claim_secret
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
    let rx = cp.tab_access.subscribe(&id);
    let Some((view, grant_token)) = cp.tab_access.get_request(&id, secret, now_ms()) else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("tab access request '{id}' not found"),
        ));
    };
    let include_grant_token = secret.is_some_and(|s| cp.tab_access.verify_claim_secret(&id, s));
    let stream = TabStatusSseStream {
        initial: Some(TabStatusEvent { view, grant_token }),
        live: BroadcastStream::new(rx),
        include_grant_token,
    };
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

fn resolve_tab_approver_principal(
    cp: &ControlPlane,
    peer: Option<&MtlsPeerIdentity>,
    headers: &HeaderMap,
    body_approver: Option<&str>,
) -> Result<AuthzPrincipal, ApiError> {
    if cp.mtls_enforced || cp.require_spiffe_auth || peer.is_some() || body_approver.is_some() {
        let approver = resolve_human_approver(cp, peer, headers, body_approver)?;
        return Ok(AuthzPrincipal::from_spiffe(Some(&approver)));
    }
    cp.caller_principal(peer, headers)
}

struct FinalizedTabCredentials {
    cert_pem: Option<String>,
    key_pem: Option<String>,
    control_plane_url: Option<String>,
    nebula_bundle: Option<TabNebulaPeerBundle>,
}

async fn finalize_tab_credentials(
    cp: &ControlPlane,
    request_id: &str,
    grant_spiffe_id: &str,
    nebula_group: &str,
    ttl_secs: u64,
    ts: u64,
) -> FinalizedTabCredentials {
    let (cert_pem, key_pem) =
        if let (Some(openbao), Some(token)) = (&cp.openbao, &cp.openbao_ephemeral_token) {
            match openbao
                .issue_ephemeral_client_cert(token, grant_spiffe_id, ttl_secs)
                .await
            {
                Ok((c, k)) => (Some(c), Some(k)),
                Err(err) => {
                    eprintln!(
                        "vakhtad: warning: failed to mint OpenBao cert for {grant_spiffe_id}: {err}"
                    );
                    (None, None)
                }
            }
        } else {
            (None, None)
        };
    let control_plane_url = cp
        .vakhta_nebula_ca
        .as_ref()
        .map(|ca| ca.control_plane_url().to_string());
    let nebula_bundle = if let Some(ca) = cp.vakhta_nebula_ca.clone() {
        let peer_id = request_id.to_string();
        let group = nebula_group.to_string();
        match tokio::task::spawn_blocking(move || {
            ca.mint_client_peer(&peer_id, &group, ttl_secs, ts)
        })
        .await
        {
            Ok(Ok(bundle)) => Some(bundle),
            Ok(Err(err)) => {
                eprintln!(
                    "vakhtad: warning: failed to mint vakhta Nebula cert for {request_id}: {err}"
                );
                None
            }
            Err(err) => {
                eprintln!("vakhtad: warning: Nebula cert task panicked for {request_id}: {err}");
                None
            }
        }
    } else {
        None
    };
    cp.tab_access.finalize_approval_bundle(
        request_id,
        cp.mtls_client_ca_pem.clone(),
        cert_pem.clone(),
        key_pem.clone(),
        control_plane_url.clone(),
        nebula_bundle.clone(),
    );
    FinalizedTabCredentials {
        cert_pem,
        key_pem,
        control_plane_url,
        nebula_bundle,
    }
}

async fn approve_tab_request(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<ApproveTabRequestHttp>,
) -> Result<Json<Value>, ApiError> {
    let approver_principal = resolve_tab_approver_principal(
        &cp,
        peer.as_deref(),
        &headers,
        req.approver_spiffe_id.as_deref(),
    )?;
    if approver_principal.kind == "guest" {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "guest principals cannot approve tab access requests",
        ));
    }

    let approver_uri = approver_principal.spiffe_id.clone();
    let effective_raw_session_ids = match req.session_ids {
        Some(list) => Some(list),
        None => cp
            .tab_access
            .get_request(&id, None, now_ms())
            .and_then(|(v, _)| v.requested_session_ids),
    };
    let resolved_session_ids = match effective_raw_session_ids {
        Some(list) => {
            let mut out = Vec::with_capacity(list.len());
            for raw in list {
                let sid = cp.resolve_session_id(&approver_principal, &raw)?;
                out.push(sid.as_str().to_string());
            }
            Some(out)
        }
        None => None,
    };
    let (view, grant_spiffe_id, grant_ttl_secs) = cp
        .tab_access
        .approve_request(
            &id,
            ApproveTabRequestInput {
                approver_spiffe_id: approver_uri.clone(),
                read_only: req.read_only,
                narrow_permissions: req.narrow_permissions,
                deny_permissions: req.deny_permissions,
                session_ids: resolved_session_ids,
                ttl_secs: req.ttl_secs,
                reconnect_grace_secs: req.reconnect_grace_secs,
            },
            |action| {
                let sample = sample_authz_resource_for_action(action, &approver_uri);
                cp.is_authorized(&approver_principal, action, sample)
            },
            now_ms(),
        )
        .map_err(|msg| ApiError::new(StatusCode::BAD_REQUEST, msg))?;

    let _ = finalize_tab_credentials(
        &cp,
        &id,
        &grant_spiffe_id,
        if view
            .device_enrollment
            .as_ref()
            .is_some_and(|d| d.key_kind.starts_with("android"))
            || view
                .user_agent
                .as_deref()
                .is_some_and(|ua| ua.to_ascii_lowercase().contains("android"))
        {
            "android-client"
        } else {
            "tabnet-client"
        },
        grant_ttl_secs,
        now_ms(),
    )
    .await;

    let enrolled_device = if req.enroll_device {
        if let Some(ref enroll) = view.device_enrollment {
            let key_kind = HardwareKeyKind::parse(&enroll.key_kind).ok_or_else(|| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    format!("unsupported hardware key_kind '{}'", enroll.key_kind),
                )
            })?;
            let algorithm = if enroll.algorithm.trim().is_empty() {
                None
            } else {
                Some(DeviceKeyAlgorithm::parse(&enroll.algorithm).ok_or_else(|| {
                    ApiError::new(
                        StatusCode::BAD_REQUEST,
                        format!("unsupported algorithm '{}'", enroll.algorithm),
                    )
                })?)
            };
            let label = req
                .enroll_label
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&enroll.label)
                .to_string();
            // If this hardware key is already enrolled for the same approver, union its existing
            // default_permissions with the newly approved permissions so escalation approvals
            // cleanly widen the device ceiling instead of dropping previously approved privileges.
            let mut merged_permissions = view.granted_permissions.clone();
            if let Ok((_, _, fp)) =
                crate::device_auth::parse_ec_spki_pem(&enroll.public_key_pem, algorithm)
            {
                if let Some(existing) = cp
                    .device_auth
                    .list_for_owner(&approver_uri)
                    .into_iter()
                    .find(|d| d.public_key_fingerprint == fp)
                {
                    if !existing.default_permissions.is_empty() && !merged_permissions.is_empty() {
                        let mut union: BTreeSet<String> =
                            existing.default_permissions.into_iter().collect();
                        union.extend(merged_permissions);
                        merged_permissions = union.into_iter().collect();
                    }
                }
            }
            let rec = cp
                .device_auth
                .enroll(
                    EnrollDeviceInput {
                        device_id: None,
                        owner_spiffe_id: approver_uri.clone(),
                        label,
                        key_kind,
                        algorithm,
                        public_key_pem: enroll.public_key_pem.clone(),
                        attestation: enroll.attestation.clone().unwrap_or(Value::Null),
                        default_permissions: merged_permissions,
                        max_cert_ttl_secs: req.enroll_max_cert_ttl_secs,
                    },
                    now_ms(),
                )
                .map_err(device_auth_error_to_api)?;
            if let Some(ref pg) = cp.pg {
                pg.upsert_hardware_device(&rec).await?;
            }
            Some(rec)
        } else {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "cannot enroll device: tab access request did not include a device_enrollment key",
            ));
        }
    } else {
        None
    };

    Ok(Json(serde_json::json!({
        "request": view,
        "partial_grant_warning": view.partial_grant_warning,
        "enrolled_device": enrolled_device,
    })))
}

// ---------------------------------------------------------------------------
// Hardware-Backed Device Authentication (TPM 2.0, Android StrongBox/TEE, PIV)
// ---------------------------------------------------------------------------

fn device_auth_error_to_api(err: DeviceAuthError) -> ApiError {
    let status = match err {
        DeviceAuthError::InvalidInput(_) => StatusCode::BAD_REQUEST,
        DeviceAuthError::NotFound(_) => StatusCode::NOT_FOUND,
        DeviceAuthError::Revoked(_) => StatusCode::FORBIDDEN,
        DeviceAuthError::InvalidChallenge(_) | DeviceAuthError::SignatureFailed(_) => {
            StatusCode::UNAUTHORIZED
        }
    };
    ApiError::new(status, err.to_string())
}

#[derive(Debug, Deserialize)]
struct EnrollHardwareDeviceHttp {
    #[serde(default)]
    device_id: Option<String>,
    label: String,
    key_kind: String,
    #[serde(default)]
    algorithm: Option<String>,
    public_key_pem: String,
    #[serde(default)]
    attestation: Option<Value>,
    #[serde(default)]
    default_permissions: Vec<String>,
    #[serde(default)]
    max_cert_ttl_secs: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct CreateDeviceChallengeHttp {
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    public_key_fingerprint: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ExchangeDeviceChallengeHttp {
    challenge_id: String,
    device_id: String,
    signature_b64: String,
    #[serde(default = "default_device_grant_mode")]
    grant_mode: String,
    #[serde(default)]
    csr_pem: Option<String>,
    #[serde(default)]
    requested_ttl_secs: Option<u64>,
    #[serde(default)]
    requested_permissions: Vec<String>,
    #[serde(default)]
    requested_session_ids: Option<Vec<String>>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    client_ip: Option<String>,
    #[serde(default)]
    user_agent: Option<String>,
    #[serde(default)]
    reconnect_grace_secs: Option<u64>,
}

fn default_device_grant_mode() -> String {
    "mtls_cert".to_string()
}

async fn list_hardware_devices(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
) -> Result<Json<Vec<HardwareDeviceRecord>>, ApiError> {
    let caller = resolve_tab_approver_principal(&cp, peer.as_deref(), &headers, None)?;
    if caller.kind == "guest" {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "guest principals cannot list enrolled hardware devices",
        ));
    }
    Ok(Json(cp.device_auth.list_for_owner(&caller.spiffe_id)))
}

async fn enroll_hardware_device(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Json(req): Json<EnrollHardwareDeviceHttp>,
) -> Result<(StatusCode, Json<HardwareDeviceRecord>), ApiError> {
    let caller = resolve_tab_approver_principal(&cp, peer.as_deref(), &headers, None)?;
    if caller.kind != "human" {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only human principals can enroll hardware authentication devices",
        ));
    }
    let key_kind = HardwareKeyKind::parse(&req.key_kind).ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            format!("unsupported hardware key_kind '{}'", req.key_kind),
        )
    })?;
    let algorithm = match req
        .algorithm
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(DeviceKeyAlgorithm::parse(raw).ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("unsupported device key algorithm '{raw}'"),
            )
        })?),
        None => None,
    };

    let rec = cp
        .device_auth
        .enroll(
            EnrollDeviceInput {
                device_id: req.device_id,
                owner_spiffe_id: caller.spiffe_id,
                label: req.label,
                key_kind,
                algorithm,
                public_key_pem: req.public_key_pem,
                attestation: req.attestation.unwrap_or(Value::Null),
                default_permissions: req.default_permissions,
                max_cert_ttl_secs: req.max_cert_ttl_secs,
            },
            now_ms(),
        )
        .map_err(device_auth_error_to_api)?;

    if let Some(ref pg) = cp.pg {
        pg.upsert_hardware_device(&rec).await?;
    }
    Ok((StatusCode::CREATED, Json(rec)))
}

#[derive(Debug, Deserialize)]
struct UpdateHardwareDevicePermissionsHttp {
    #[serde(default)]
    permissions: Vec<String>,
    #[serde(default)]
    merge: bool,
}

async fn update_hardware_device_permissions(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
    Json(req): Json<UpdateHardwareDevicePermissionsHttp>,
) -> Result<Json<HardwareDeviceRecord>, ApiError> {
    let caller = resolve_tab_approver_principal(&cp, peer.as_deref(), &headers, None)?;
    if caller.kind != "human" {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only human principals can update hardware device permissions",
        ));
    }
    let updated = cp
        .device_auth
        .update_permissions_for_owner(&caller.spiffe_id, &device_id, req.permissions, req.merge)
        .map_err(device_auth_error_to_api)?;
    if let Some(ref pg) = cp.pg {
        pg.upsert_hardware_device(&updated).await?;
    }
    Ok(Json(updated))
}

async fn revoke_hardware_device(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let caller = resolve_tab_approver_principal(&cp, peer.as_deref(), &headers, None)?;
    if caller.kind != "human" {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only human principals can revoke hardware devices",
        ));
    }
    let removed = cp
        .device_auth
        .revoke_for_owner(&caller.spiffe_id, &device_id)
        .map_err(device_auth_error_to_api)?;
    if let Some(ref pg) = cp.pg {
        let _ = pg.delete_hardware_device(&removed.device_id).await?;
    }
    Ok(Json(serde_json::json!({
        "revoked": true,
        "device_id": removed.device_id,
    })))
}

async fn create_device_challenge(
    State(cp): State<Arc<ControlPlane>>,
    Json(req): Json<CreateDeviceChallengeHttp>,
) -> Result<Json<DeviceChallengeView>, ApiError> {
    let challenge = cp
        .device_auth
        .create_challenge(
            req.device_id.as_deref(),
            req.public_key_fingerprint.as_deref(),
            now_ms(),
        )
        .map_err(device_auth_error_to_api)?;
    Ok(Json(challenge))
}

async fn exchange_device_challenge(
    State(cp): State<Arc<ControlPlane>>,
    headers: HeaderMap,
    Json(req): Json<ExchangeDeviceChallengeHttp>,
) -> Result<Json<Value>, ApiError> {
    let ts = now_ms();
    let device = cp
        .device_auth
        .verify_and_consume_challenge(&req.challenge_id, &req.device_id, &req.signature_b64, ts)
        .map_err(device_auth_error_to_api)?;

    if let Some(ref pg) = cp.pg {
        let _ = pg.upsert_hardware_device(&device).await;
    }

    match req.grant_mode.trim() {
        "mtls_cert" => {
            let csr_pem = req
                .csr_pem
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "csr_pem is required when grant_mode is 'mtls_cert'",
                    )
                })?;
            let openbao = cp.openbao.as_ref().ok_or_else(|| {
                ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "OpenBao PKI backend is not configured",
                )
            })?;
            let token = resolve_openbao_token(&cp, openbao, &headers).await?;
            let policy_max = openbao.ttl_policy().max_x509_ttl_secs;
            let effective_ttl = req
                .requested_ttl_secs
                .unwrap_or(openbao.ttl_policy().default_x509_ttl_secs)
                .min(device.max_cert_ttl_secs)
                .min(policy_max)
                .max(60);
            let key_kind =
                HardwareKeyKind::parse(&device.key_kind).unwrap_or(HardwareKeyKind::Tpm2);
            let signed = openbao
                .sign_pki_csr(
                    &token,
                    &SignCsrRequest {
                        csr_pem: csr_pem.to_string(),
                        metadata: HardwareCsrMetadata {
                            key_kind,
                            spiffe_id: device.owner_spiffe_id.clone(),
                            requested_ttl_secs: effective_ttl,
                            attestation_evidence: Some(format!(
                                "device_id={} fp={}",
                                device.device_id, device.public_key_fingerprint
                            )),
                        },
                        common_name: None,
                    },
                )
                .await?;
            Ok(Json(serde_json::json!({
                "device_id": device.device_id,
                "spiffe_id": device.owner_spiffe_id,
                "key_kind": device.key_kind,
                "ttl_secs": effective_ttl,
                "certificate_pem": signed.certificate_pem,
                "issuing_ca_pem": signed.issuing_ca_pem,
                "serial_number": signed.serial_number,
                "not_after_unix": signed.not_after_unix,
            })))
        }
        "tab_grant" => {
            let owner_spiffe = SpiffeIdentity::parse(&device.owner_spiffe_id)?;
            let owner_principal = AuthzPrincipal::from_spiffe(Some(&owner_spiffe));
            let resolved_session_ids = match req.requested_session_ids {
                Some(list) if !list.is_empty() => {
                    let mut out = Vec::with_capacity(list.len());
                    for raw in list {
                        let sid = cp.resolve_session_id(&owner_principal, &raw)?;
                        out.push(sid.as_str().to_string());
                    }
                    Some(out)
                }
                _ => None,
            };
            let ttl_secs = req
                .requested_ttl_secs
                .unwrap_or(device.max_cert_ttl_secs)
                .min(device.max_cert_ttl_secs);
            let owner_uri = device.owner_spiffe_id.clone();
            let (view, grant_token, grant_spiffe_id, effective_ttl_secs) = cp
                .tab_access
                .issue_direct_grant(
                    DirectTabGrantInput {
                        requester_name: device.label.clone(),
                        reason: req
                            .reason
                            .unwrap_or_else(|| format!("hardware auth ({})", device.key_kind)),
                        approver_spiffe_id: owner_uri.clone(),
                        client_ip: req.client_ip,
                        user_agent: req.user_agent,
                        requested_permissions: req.requested_permissions,
                        allowed_device_permissions: device.default_permissions.clone(),
                        session_ids: resolved_session_ids,
                        ttl_secs,
                        reconnect_grace_secs: req.reconnect_grace_secs,
                    },
                    |action| {
                        let sample = sample_authz_resource_for_action(action, &owner_uri);
                        cp.is_authorized(&owner_principal, action, sample)
                    },
                    ts,
                )
                .map_err(|msg| ApiError::new(StatusCode::BAD_REQUEST, msg))?;

            let nebula_group = if device.key_kind.starts_with("android") {
                "android-client"
            } else {
                "tabnet-client"
            };
            let creds = finalize_tab_credentials(
                &cp,
                &view.request_id,
                &grant_spiffe_id,
                nebula_group,
                effective_ttl_secs,
                ts,
            )
            .await;

            Ok(Json(serde_json::json!({
                "device_id": device.device_id,
                "key_kind": device.key_kind,
                "request": view,
                "grant_token": grant_token,
                "credentials": {
                    "spiffe_id": grant_spiffe_id,
                    "ca_cert_pem": cp.mtls_client_ca_pem,
                    "client_cert_pem": creds.cert_pem,
                    "client_key_pem": creds.key_pem,
                    "control_plane_url": creds.control_plane_url,
                    "nebula": creds.nebula_bundle,
                },
            })))
        }
        other => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            format!("unsupported grant_mode '{other}' (expected 'mtls_cert' or 'tab_grant')"),
        )),
    }
}

async fn deny_tab_request(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<DenyOrRevokeTabRequestHttp>,
) -> Result<Json<TabAccessRequestView>, ApiError> {
    let approver = resolve_tab_approver_principal(
        &cp,
        peer.as_deref(),
        &headers,
        req.approver_spiffe_id.as_deref(),
    )?;
    if approver.kind == "guest" {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "guest principals cannot deny tab access requests",
        ));
    }
    let denied = cp
        .tab_access
        .deny_request(&id, req.reason, now_ms())
        .map_err(|msg| ApiError::new(StatusCode::BAD_REQUEST, msg))?;
    Ok(Json(denied))
}

async fn revoke_tab_request(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<DenyOrRevokeTabRequestHttp>,
) -> Result<Json<TabAccessRequestView>, ApiError> {
    let tab_secret = headers
        .get("x-tab-claim-secret")
        .or_else(|| headers.get("x-tab-grant-token"))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let self_revoking =
        tab_secret.is_some_and(|s| cp.tab_access.verify_claim_or_grant_secret(&id, s));
    if !self_revoking {
        let approver = resolve_tab_approver_principal(
            &cp,
            peer.as_deref(),
            &headers,
            req.approver_spiffe_id.as_deref(),
        )?;
        if approver.kind == "guest" {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "only an approver or the tab holder can revoke a tab grant",
            ));
        }
    }

    let now = now_ms();
    let revoked = cp
        .tab_access
        .revoke_request(&id, req.reason, now)
        .map_err(|msg| ApiError::new(StatusCode::NOT_FOUND, msg))?;

    // Immediately release any driver leases held by this revoked tab's SPIFFE identity
    // so another driver can attach without waiting for lease TTL expiration, and automatically
    // restack any interrupted turn onto an eligible runner host in the pool.
    if let Some(ref spiffe_id) = revoked.grant_spiffe_id {
        let (released_deltas, checkpoint_candidates) = {
            let mut guard = cp.inner.write().expect("lock poisoned");
            let mut deltas = Vec::new();
            let mut candidates: Vec<(SessionId, String)> = Vec::new();
            for session in guard.sessions.values_mut() {
                if let Some(ref lease) = session.driver_lease {
                    if lease.driver_spiffe_id == *spiffe_id {
                        let driver_id = lease.driver_id.clone();
                        let epoch = lease.epoch.value();
                        if let Ok(delta) = session.release_driver_lease(
                            &driver_id,
                            epoch,
                            None,
                            Some("tab grant revoked".to_string()),
                            now,
                        ) {
                            deltas.push(delta);
                            let current_host_alive = !session.host_id.is_unassigned()
                                && cp.runner_pool.is_runner_alive(&session.host_id, now);
                            if !current_host_alive && session.pinned_host_id.is_none() {
                                session.host_id = HostId::unassigned();
                                session.status = SessionStatus::Pending;
                            }
                            if let Some(digest) = session.checkpoint_cas_digest.clone() {
                                candidates.push((session.session_id.clone(), digest));
                            }
                        }
                    }
                }
            }
            if !deltas.is_empty() {
                let _ = cp.persist_locked(guard);
            }
            (deltas, candidates)
        };

        // Fetch CAS checkpoints outside `cp.inner.write()` so remote S3/disk CAS I/O never
        // blocks other control-plane requests.
        let restack_prompts: Vec<(SessionId, String)> = checkpoint_candidates
            .into_iter()
            .filter_map(|(sid, digest)| {
                cp.cas
                    .get(&digest)
                    .ok()
                    .and_then(|bytes| String::from_utf8(bytes).ok())
                    .and_then(|text| checkpoint_unfinished_turn_prompt(&text))
                    .map(|prompt| (sid, prompt))
            })
            .collect();

        let restack_jobs = if restack_prompts.is_empty() {
            Vec::new()
        } else {
            let mut guard = cp.inner.write().expect("lock poisoned");
            let mut jobs: Vec<(SessionId, String, String, Option<SemanticDelta>)> = Vec::new();
            for (sid, prompt) in restack_prompts {
                if let Some(session) = guard.sessions.get_mut(&sid) {
                    let intent = SteeringIntent {
                        request_id: format!("restack-tab-{now}-{}", session.next_seq),
                        session_id: session.session_id.clone(),
                        prompt: prompt.clone(),
                        requested_by: "vakhta:restack".to_string(),
                        timestamp_ms: now,
                    };
                    if let Ok(receipt) = session.apply_steering(&intent) {
                        jobs.push((
                            session.session_id.clone(),
                            intent.request_id,
                            prompt,
                            receipt.delta,
                        ));
                    }
                }
            }
            if !jobs.is_empty() {
                let _ = cp.persist_locked(guard);
            }
            jobs
        };

        if !released_deltas.is_empty() || !restack_jobs.is_empty() {
            for delta in &released_deltas {
                cp.publish_delta(delta);
            }
            for (sid, req_id, prompt, steer_delta) in restack_jobs {
                if let Some(ref sd) = steer_delta {
                    cp.publish_delta(sd);
                }
                cp.runner_pool.enqueue_steer(sid, req_id, prompt);
            }
            cp.runner_pool.notify();
        }
    }

    Ok(Json(revoked))
}

async fn fetch_tab_request_credentials(
    State(cp): State<Arc<ControlPlane>>,
    Path(id): Path<String>,
    Json(req): Json<FetchTabCredentialsHttp>,
) -> Result<Json<TabShellCredentials>, ApiError> {
    let creds = cp
        .tab_access
        .fetch_shell_credentials(&id, &req.grant_token, now_ms())
        .map_err(|msg| ApiError::new(StatusCode::FORBIDDEN, msg))?;
    Ok(Json(creds))
}

// ---------------------------------------------------------------------------
// Multi-Cloud Provisioning, Attestation Key Release & TTL Teardown
// ---------------------------------------------------------------------------

async fn provision_cloud(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Json(req): Json<CloudProvisionHttpReq>,
) -> Result<(StatusCode, Json<CloudProvisionResp>), ApiError> {
    if req.request_id.trim().is_empty() || req.session_id.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "request_id and session_id are required",
        ));
    }

    let resource = format!(
        "cloud:{}:{}:{}",
        req.provider.as_str(),
        req.region.trim(),
        req.instance_type.trim()
    );
    enforce_guest_stepup(
        &cp,
        peer.as_deref(),
        &headers,
        StepUpAction::ProvisionCloud,
        &resource,
    )?;

    if let Some(identity) = resolve_caller_spiffe(peer.as_deref(), &headers, cp.mtls_enforced)? {
        if let SpiffePrincipal::Session {
            session_id: id_session,
            ..
        } = &identity.principal
        {
            if id_session.as_str() != req.session_id.trim() {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    format!(
                        "SPIFFE identity {identity} is not authorized for session={}",
                        req.session_id
                    ),
                ));
            }
        }
    } else if cp.require_spiffe_auth {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "missing required X-SPIFFE-ID header",
        ));
    }

    let spec = req.to_provision_spec();
    let ts = now_ms();
    let cap_req = req.to_capability_request(ts);

    let (instance, approval) = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let provider_key = spec.provider.as_str();
        let active_cloud_for_provider = guard
            .cloud
            .list_instances()
            .into_iter()
            .filter(|i| {
                i.provider == spec.provider
                    && i.status != vakhta_core::cloud::CloudInstanceStatus::Terminated
            })
            .count() as u32;
        let requested_ttl_secs = spec
            .ttl_ms
            .unwrap_or(guard.cloud.policy.default_ttl_ms)
            .div_ceil(1000);
        if let Err(err) = guard.compute_broker.check_provider_quota(
            provider_key,
            active_cloud_for_provider,
            ts,
            requested_ttl_secs,
            spec.estimated_cost_units,
            Some(&spec.region),
            Some(&spec.instance_type),
        ) {
            guard.compute_broker.push_audit(
                vakhta_core::compute_broker::ComputeAuditKind::QuotaExceeded,
                spec.session_id.clone(),
                format!("session:{}", spec.session_id),
                provider_key,
                err.to_string(),
                serde_json::json!({
                    "provider": provider_key,
                    "region": spec.region,
                    "instance_type": spec.instance_type,
                    "requested_ttl_secs": requested_ttl_secs,
                    "estimated_cost_units": spec.estimated_cost_units,
                }),
                ts,
            );
            cp.persist_locked(guard)?;
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                err.to_string(),
            ));
        }
        let _ = guard.cloud.validate_provision(&spec)?;
        let decision = guard.broker.evaluate(cap_req);
        match decision {
            BrokerDecision::RequireApproval(approval) => {
                cp.restate.register(
                    approval.awakeable_id.clone(),
                    approval.request.session_id.to_string(),
                    approval.created_at_ms,
                );
                let instance =
                    guard
                        .cloud
                        .create_pending(&spec, approval.approval_id.clone(), ts)?;
                guard.compute_broker.record_provider_usage(
                    provider_key,
                    spec.estimated_cost_units,
                    spec.session_id.clone(),
                    instance.instance_id.clone(),
                    ts,
                );
                cp.persist_locked(guard)?;
                (instance, *approval)
            }
            BrokerDecision::Deny { reason } => {
                cp.persist_locked(guard)?;
                return Err(ApiError::new(StatusCode::FORBIDDEN, reason));
            }
            BrokerDecision::Allow { .. } => {
                return Err(ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "provision_compute must always require human approval",
                ));
            }
        }
    };

    cp.start_approval_escalation(&approval).await?;

    let awakeable_id = approval.awakeable_id.clone();
    Ok((
        StatusCode::ACCEPTED,
        Json(CloudProvisionResp {
            instance,
            approval,
            awakeable_id,
        }),
    ))
}

async fn list_cloud_instances(State(cp): State<Arc<ControlPlane>>) -> Json<Vec<CloudInstance>> {
    let guard = cp.inner.read().expect("lock poisoned");
    Json(guard.cloud.list_instances())
}

async fn attest_cloud_instance(
    State(cp): State<Arc<ControlPlane>>,
    Path(id): Path<String>,
    Json(report): Json<AttestationReport>,
) -> Result<Json<CloudAttestResp>, ApiError> {
    let ts = now_ms();
    let mut guard = cp.inner.write().expect("lock poisoned");
    let instance = guard
        .cloud
        .verify_attestation_and_release_keys(&id, &report, ts)?;
    if let AttestationStatus::Verified {
        ref measurement, ..
    } = instance.attestation
    {
        guard.compute.allow_cvm_measurement(measurement.clone());
    }
    let host = build_compute_host_for_instance(&instance);
    let registered_host = ComputeFabric::register_host(&mut guard.compute, host)?;
    cp.persist_locked(guard)?;
    Ok(Json(CloudAttestResp {
        instance,
        registered_host,
    }))
}

async fn teardown_cloud_instance(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Option<Json<CloudTeardownReq>>,
) -> Result<Json<CloudTeardownResp>, ApiError> {
    enforce_guest_stepup(
        &cp,
        peer.as_deref(),
        &headers,
        StepUpAction::TeardownCloud,
        &id,
    )?;
    let req = body.map(|Json(v)| v).unwrap_or_default();
    let actor = if req.actor.trim().is_empty() {
        "operator".to_string()
    } else {
        req.actor.trim().to_string()
    };
    let reason = if req.reason.trim().is_empty() {
        "manual_or_ttl_teardown".to_string()
    } else {
        req.reason.trim().to_string()
    };

    let ts = now_ms();
    let instance = destroy_cloud_instance_inner(&cp, &id, &actor, &reason).await?;
    let mut guard = cp.inner.write().expect("lock poisoned");
    let host_marked_unhealthy = guard.compute.hosts.contains_key(&instance.host_id);

    let trust_mode = guard
        .broker
        .trust_policy
        .effective_mode(&instance.host_id, &instance.session_id);
    let audit_req = CapabilityRequest {
        request_id: format!("teardown-{}-{ts}", instance.instance_id),
        deployment: "default".to_string(),
        host_id: instance.host_id.clone(),
        session_id: instance.session_id.clone(),
        capability: Capability::ProvisionCompute,
        resource: format!(
            "cloud:{}:{}",
            instance.provider.as_str(),
            instance.instance_id
        ),
        justification: reason.clone(),
        estimated_cost_units: 0,
        timestamp_ms: ts,
    };
    guard.broker.record_audit(
        &audit_req,
        trust_mode,
        format!(
            "cloud_teardown:{}:by={actor}:{reason}",
            instance.instance_id
        ),
        ts,
    );
    cp.persist_locked(guard)?;

    Ok(Json(CloudTeardownResp {
        instance,
        host_marked_unhealthy,
    }))
}

// ---------------------------------------------------------------------------
// Cross-Agent Topic Pub-Sub (Provenance-Tagged + Live SSE)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct PublishTopicReq {
    pub topic: String,
    pub publisher_session: String,
    pub publisher_host: String,
    pub summary: String,
    #[serde(default)]
    pub payload: Value,
    #[serde(default = "default_pubsub_provenance")]
    pub provenance: Provenance,
}

const fn default_pubsub_provenance() -> Provenance {
    Provenance::TrustedAgent
}

async fn publish_pubsub_message(
    State(cp): State<Arc<ControlPlane>>,
    Json(req): Json<PublishTopicReq>,
) -> Result<(StatusCode, Json<TopicMessage>), ApiError> {
    let session_id = SessionId::new(req.publisher_session);
    let host_id = HostId::new(req.publisher_host);
    let ts = now_ms();

    let message = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let trust_mode = guard
            .broker
            .trust_policy
            .effective_mode(&host_id, &session_id);
        let msg = guard.pubsub.publish(
            &req.topic,
            session_id,
            host_id,
            req.summary,
            req.payload,
            req.provenance,
            trust_mode,
            ts,
        )?;
        cp.persist_locked(guard)?;
        msg
    };

    cp.publish_topic_message(&message);
    Ok((StatusCode::CREATED, Json(message)))
}

#[derive(Debug, Deserialize)]
pub struct PubSubMessagesQuery {
    pub topic: String,
    #[serde(default)]
    pub since_seq: u64,
    #[serde(default = "default_pubsub_limit")]
    pub limit: usize,
}

const fn default_pubsub_limit() -> usize {
    100
}

async fn list_pubsub_messages(
    State(cp): State<Arc<ControlPlane>>,
    Query(query): Query<PubSubMessagesQuery>,
) -> Result<Json<Vec<TopicMessage>>, ApiError> {
    let guard = cp.inner.read().expect("lock poisoned");
    let messages = guard
        .pubsub
        .messages_since(&query.topic, query.since_seq, query.limit)?;
    Ok(Json(messages))
}

#[derive(Debug, Deserialize)]
pub struct PubSubStreamQuery {
    pub topic: String,
    #[serde(default)]
    pub since_seq: u64,
}

struct CatchupAndLiveTopicStream {
    backlog: std::vec::IntoIter<TopicMessage>,
    last_sent_seq: u64,
    live: BroadcastStream<TopicMessage>,
}

impl Stream for CatchupAndLiveTopicStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Some(msg) = self.backlog.next() {
            self.last_sent_seq = self.last_sent_seq.max(msg.seq);
            let data = serde_json::to_string(&msg).unwrap_or_else(|_| "{}".to_string());
            let event = Event::default()
                .id(msg.seq.to_string())
                .event("topic_message")
                .data(data);
            return Poll::Ready(Some(Ok(event)));
        }

        loop {
            match Pin::new(&mut self.live).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Err(_))) => continue,
                Poll::Ready(Some(Ok(msg))) => {
                    if msg.seq <= self.last_sent_seq {
                        continue;
                    }
                    self.last_sent_seq = msg.seq;
                    let data = serde_json::to_string(&msg).unwrap_or_else(|_| "{}".to_string());
                    let event = Event::default()
                        .id(msg.seq.to_string())
                        .event("topic_message")
                        .data(data);
                    return Poll::Ready(Some(Ok(event)));
                }
            }
        }
    }
}

async fn stream_pubsub_topic(
    State(cp): State<Arc<ControlPlane>>,
    Query(query): Query<PubSubStreamQuery>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let topic = validate_topic_name(&query.topic)?;
    // Subscribe before taking the backlog snapshot so no message drops between catch-up and live.
    let rx = cp.topic_channel_for(&topic).subscribe();
    let backlog = {
        let guard = cp.inner.read().expect("lock poisoned");
        guard
            .pubsub
            .messages_since(&topic, query.since_seq, usize::MAX)?
    };

    let stream = CatchupAndLiveTopicStream {
        backlog: backlog.into_iter(),
        last_sent_seq: query.since_seq,
        live: BroadcastStream::new(rx),
    };
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

#[derive(Debug, Deserialize)]
pub struct CreateSubscriptionReq {
    pub session_id: String,
    pub topic: String,
}

async fn create_pubsub_subscription(
    State(cp): State<Arc<ControlPlane>>,
    Json(req): Json<CreateSubscriptionReq>,
) -> Result<(StatusCode, Json<TopicSubscription>), ApiError> {
    let mut guard = cp.inner.write().expect("lock poisoned");
    let sub = guard
        .pubsub
        .subscribe(SessionId::new(req.session_id), &req.topic, now_ms())?;
    cp.persist_locked(guard)?;
    Ok((StatusCode::CREATED, Json(sub)))
}

#[derive(Debug, Deserialize, Default)]
pub struct ListSubscriptionsQuery {
    #[serde(default)]
    pub topic: Option<String>,
}

async fn list_pubsub_subscriptions(
    State(cp): State<Arc<ControlPlane>>,
    Query(query): Query<ListSubscriptionsQuery>,
) -> Result<Json<Vec<TopicSubscription>>, ApiError> {
    let guard = cp.inner.read().expect("lock poisoned");
    let subs = match query.topic {
        Some(ref topic) if !topic.trim().is_empty() => guard.pubsub.subscriptions_for(topic)?,
        _ => guard.pubsub.all_subscriptions(),
    };
    Ok(Json(subs))
}

// ---------------------------------------------------------------------------
// 3-Tier Approval Escalation Ladder & Default-Deny Timeout
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct EscalateApprovalReq {
    pub tier: EscalationTier,
}

/// Response returned by `POST /v1/approvals/{id}/escalate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalateApprovalResp {
    pub approval_id: String,
    pub tier: EscalationTier,
    pub already_resolved: bool,
    pub deduplicated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<EscalationEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<ApprovalRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminated_cloud_instance_id: Option<String>,
}

async fn escalate_approval(
    State(cp): State<Arc<ControlPlane>>,
    Path(id): Path<String>,
    Json(req): Json<EscalateApprovalReq>,
) -> Result<Json<EscalateApprovalResp>, ApiError> {
    let ts = now_ms();

    let existing = {
        let guard = cp.inner.read().expect("lock poisoned");
        guard
            .broker
            .approvals
            .get(&id)
            .cloned()
            .ok_or_else(|| ApiError::from(BrokerError::ApprovalNotFound(id.clone())))?
    };

    if existing.status != ApprovalStatus::Pending {
        return Ok(Json(EscalateApprovalResp {
            approval_id: id,
            tier: req.tier,
            already_resolved: true,
            deduplicated: false,
            event: None,
            approval: Some(existing),
            terminated_cloud_instance_id: None,
        }));
    }

    if req.tier == EscalationTier::DefaultDenyTimeout {
        let timeout_reason = "approval timed out under default-deny policy".to_string();
        let (resolved, event, terminated_cloud_instance_id) = {
            let mut guard = cp.inner.write().expect("lock poisoned");
            // Re-check under write lock to prevent TOCTOU races with concurrent human resolution.
            let current = guard
                .broker
                .approvals
                .get(&id)
                .cloned()
                .ok_or_else(|| ApiError::from(BrokerError::ApprovalNotFound(id.clone())))?;
            if current.status != ApprovalStatus::Pending {
                return Ok(Json(EscalateApprovalResp {
                    approval_id: id,
                    tier: req.tier,
                    already_resolved: true,
                    deduplicated: false,
                    event: None,
                    approval: Some(current),
                    terminated_cloud_instance_id: None,
                }));
            }

            let resolved = guard.broker.resolve_approval(
                &id,
                false,
                "system:default_deny_timeout",
                Some(timeout_reason.clone()),
                ts,
            )?;
            let (event, _) = guard.escalation.record_dispatch(
                resolved.approval_id.clone(),
                resolved.awakeable_id.clone(),
                EscalationTier::DefaultDenyTimeout,
                EscalationTier::DefaultDenyTimeout.default_channel(),
                ts,
            );
            let terminated_id = guard
                .cloud
                .reject_pending_for_approval(&id)
                .map(|inst| inst.instance_id);
            cp.persist_locked(guard)?;
            (resolved, event, terminated_id)
        };

        let idem_key = format!("approval-timeout-{}", resolved.approval_id);
        cp.restate
            .reject_and_dispatch(&resolved.awakeable_id, timeout_reason, ts, Some(&idem_key))
            .await?;

        return Ok(Json(EscalateApprovalResp {
            approval_id: id,
            tier: req.tier,
            already_resolved: false,
            deduplicated: false,
            event: Some(event),
            approval: Some(resolved),
            terminated_cloud_instance_id,
        }));
    }

    // Check voice enablement and idempotency before dispatching external tier webhooks.
    {
        let guard = cp.inner.read().expect("lock poisoned");
        if req.tier == EscalationTier::Tier3Voice && !guard.escalation.policy.voice_enabled {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "voice escalation is disabled by policy",
            ));
        }
        if let Some(existing_event) = guard
            .escalation
            .events_for(&id)
            .into_iter()
            .find(|ev| ev.tier == req.tier)
        {
            return Ok(Json(EscalateApprovalResp {
                approval_id: id,
                tier: req.tier,
                already_resolved: false,
                deduplicated: true,
                event: Some(existing_event),
                approval: Some(existing),
                terminated_cloud_instance_id: None,
            }));
        }
    }

    let alert = EscalationAlert::opaque_from_approval(&existing, req.tier);
    let channel = cp
        .tiered_notifier
        .send_escalation(alert)
        .await
        .unwrap_or_else(|_| req.tier.default_channel().to_string());

    let (event, fresh) = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let (ev, is_new) = guard.escalation.record_dispatch(
            existing.approval_id.clone(),
            existing.awakeable_id.clone(),
            req.tier,
            channel,
            ts,
        );
        cp.persist_locked(guard)?;
        (ev, is_new)
    };

    Ok(Json(EscalateApprovalResp {
        approval_id: id,
        tier: req.tier,
        already_resolved: false,
        deduplicated: !fresh,
        event: Some(event),
        approval: Some(existing),
        terminated_cloud_instance_id: None,
    }))
}

async fn list_approval_escalations(
    State(cp): State<Arc<ControlPlane>>,
    Path(id): Path<String>,
) -> Result<Json<Vec<EscalationEvent>>, ApiError> {
    let guard = cp.inner.read().expect("lock poisoned");
    if !guard.broker.approvals.contains_key(&id) {
        return Err(ApiError::from(BrokerError::ApprovalNotFound(id)));
    }
    Ok(Json(guard.escalation.events_for(&id)))
}

// ---------------------------------------------------------------------------
// Live Runner Pool (Register, Heartbeat, Long-Poll Work Dispatch, PTY Reply)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct RegisterRunnerReq {
    pub host_id: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default = "default_runner_lease_ttl_ms")]
    pub lease_ttl_ms: u64,
    #[serde(default = "default_runner_max_concurrency")]
    pub max_concurrency: usize,
    /// `"fleet"` (default) or `"personal"` (bound to caller's SPIFFE identity).
    #[serde(default)]
    pub tenancy: Option<String>,
    /// `"host_process"`, `"os_user"`, `"container"`, or `"microvm"`.
    #[serde(default)]
    pub isolation_tier: Option<String>,
    /// For personal runners, whether invited collaborators may steer/PTY sessions on this machine.
    #[serde(default)]
    pub allow_collaborators: bool,
    #[serde(default)]
    pub attestation_kind: Option<String>,
}

const fn default_runner_lease_ttl_ms() -> u64 {
    15_000
}

const fn default_runner_max_concurrency() -> usize {
    16
}

#[derive(Debug, Deserialize)]
pub struct RunnerHeartbeatReq {
    pub host_id: String,
    #[serde(default)]
    pub active_sessions: Vec<SessionId>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RunnerHeartbeatResp {
    pub ok: bool,
    pub reaped_hosts: Vec<HostId>,
    pub released_sessions: Vec<SessionId>,
}

#[derive(Debug, Deserialize)]
pub struct RunnerPollReq {
    pub host_id: String,
    #[serde(default = "default_runner_poll_timeout_ms")]
    pub timeout_ms: u64,
}

const fn default_runner_poll_timeout_ms() -> u64 {
    10_000
}

const MAX_RUNNER_POLL_TIMEOUT_MS: u64 = 60_000;
const REMOTE_PTY_CLAIM_TIMEOUT: Duration = Duration::from_secs(5);
const REMOTE_PTY_OP_TIMEOUT: Duration = Duration::from_secs(35);

#[derive(Debug, Serialize, Deserialize)]
pub struct RunnerPollResp {
    pub work: Option<RunnerWorkItem>,
}

async fn register_runner(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Json(req): Json<RegisterRunnerReq>,
) -> Result<Json<RunnerInfo>, ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    cp.authorize(
        &principal,
        VakhtaAction::RunnerRegister,
        AuthzResource::Global,
    )?;
    let trimmed = req.host_id.trim();
    if trimmed.is_empty() || trimmed == HostId::UNASSIGNED {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "host_id must be a non-empty runner identifier",
        ));
    }
    if req.lease_ttl_ms == 0 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "lease_ttl_ms must be greater than zero",
        ));
    }

    let tenancy = match req
        .tenancy
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None | Some("fleet") => "fleet".to_string(),
        Some("personal") => "personal".to_string(),
        Some(other) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("invalid runner tenancy '{other}' (expected fleet or personal)"),
            ));
        }
    };
    let isolation_tier = match req
        .isolation_tier
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None | Some("host_process") => "host_process".to_string(),
        Some("os_user") => "os_user".to_string(),
        Some("container") => "container".to_string(),
        Some("microvm") => "microvm".to_string(),
        Some(other) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!(
                    "invalid isolation_tier '{other}' (expected host_process, os_user, container, or microvm)"
                ),
            ));
        }
    };
    let owner_spiffe_id = if tenancy == "personal" {
        Some(principal.spiffe_id.clone())
    } else {
        None
    };
    let ts = now_ms();
    let info = cp.runner_pool.register_with_tenancy(
        HostId::new(trimmed),
        req.capabilities,
        req.lease_ttl_ms,
        req.max_concurrency,
        owner_spiffe_id.clone(),
        tenancy.clone(),
        isolation_tier.clone(),
        req.allow_collaborators,
        req.attestation_kind.clone(),
        ts,
    );
    if let Some(ref pg) = cp.pg {
        let _ = pg
            .upsert_runner_registry(&RunnerRegistryRecord {
                host_id: trimmed.to_string(),
                owner_spiffe_id,
                tenancy,
                isolation_tier,
                allow_collaborators: req.allow_collaborators,
                attestation_kind: req.attestation_kind,
                updated_at_ms: ts,
            })
            .await;
    }
    Ok(Json(info))
}

async fn runner_heartbeat(
    State(cp): State<Arc<ControlPlane>>,
    Json(req): Json<RunnerHeartbeatReq>,
) -> Result<Json<RunnerHeartbeatResp>, ApiError> {
    let trimmed = req.host_id.trim();
    if trimmed.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "host_id is required",
        ));
    }

    let host_id = HostId::new(trimmed);
    let now = now_ms();
    let active: BTreeSet<SessionId> = req.active_sessions.into_iter().collect();
    let ok = cp.runner_pool.heartbeat(&host_id, active, now);
    let (reaped_hosts, released_sessions) = cp.reap_expired_runners(now).await?;

    Ok(Json(RunnerHeartbeatResp {
        ok,
        reaped_hosts,
        released_sessions,
    }))
}

async fn list_runners(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
) -> Result<Json<Vec<RunnerView>>, ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    let mut visible: Vec<RunnerView> = cp
        .runner_pool
        .list(now_ms())
        .into_iter()
        .filter(|runner| {
            cp.is_authorized(
                &principal,
                VakhtaAction::RunnerView,
                AuthzResource::Runner {
                    host_id: runner.host_id.as_str().to_string(),
                    owner_spiffe_id: runner.owner_spiffe_id.clone().unwrap_or_default(),
                    tenancy: runner.tenancy.clone(),
                    isolation_tier: runner.isolation_tier.clone(),
                    allow_collaborators: runner.allow_collaborators,
                },
            )
        })
        .collect();
    if !visible.is_empty() {
        let guard = cp.inner.read().expect("control plane lock poisoned");
        for runner in &mut visible {
            runner.auto_renew_cert = cp.is_auto_renew_host(runner.host_id.as_str());
            for session in guard.sessions.values() {
                if session.status == SessionStatus::Active
                    && !session.halted_by_revocation
                    && session.host_id == runner.host_id
                {
                    runner.active_sessions.insert(session.session_id.clone());
                }
            }
        }
    }
    Ok(Json(visible))
}

const MIN_RUNNER_CERT_TTL_SECS: u64 = 300;
const DEFAULT_RUNNER_CERT_TTL_SECS: u64 = 720 * 3600;
const MAX_RUNNER_CERT_TTL_SECS: u64 = 720 * 3600;

/// Match a runner `host_id` against a configured pattern supporting `*` wildcards (for example `uz801-*`).
#[must_use]
pub fn host_matches_auto_renew_pattern(pattern: &str, host_id: &str) -> bool {
    let pattern = pattern.trim();
    let host_id = host_id.trim();
    if pattern.is_empty() || host_id.is_empty() {
        return false;
    }
    if !pattern.contains('*') {
        return pattern == host_id;
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut rest = host_id;
    if let Some(first) = parts.first() {
        if !first.is_empty() {
            let Some(after) = rest.strip_prefix(first) else {
                return false;
            };
            rest = after;
        }
    }
    if let Some(last) = parts.last() {
        if !last.is_empty() {
            let Some(before) = rest.strip_suffix(last) else {
                return false;
            };
            rest = before;
        }
    }
    if parts.len() <= 2 {
        // Require at least one character for trailing/leading wildcard in non-bare patterns like `uz801-*`
        // so `uz801-*` matches `uz801-0` without matching bare `uz801-`.
        return pattern == "*" || !rest.is_empty();
    }
    for middle in &parts[1..parts.len() - 1] {
        if middle.is_empty() {
            continue;
        }
        let Some(pos) = rest.find(middle) else {
            return false;
        };
        rest = &rest[pos + middle.len()..];
    }
    true
}

#[derive(Debug, Default, Deserialize)]
struct RenewRunnerCertReq {
    #[serde(default)]
    host_id: Option<String>,
    #[serde(default)]
    ip_sans: Option<String>,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

#[derive(Debug, Serialize)]
struct RenewRunnerCertResp {
    host_id: String,
    spiffe_id: String,
    cert_pem: String,
    key_pem: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    ca_pem: String,
    ttl_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    not_after_ms: Option<u64>,
}

#[derive(Debug, Serialize)]
struct RunnerAutoRenewPolicyResp {
    auto_renew_hosts: Vec<String>,
    runner_cert_ttl_secs: u64,
}

async fn get_runner_auto_renew_policy(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
) -> Result<Json<RunnerAutoRenewPolicyResp>, ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    cp.authorize(
        &principal,
        VakhtaAction::RunnerView,
        AuthzResource::Runner {
            host_id: "*".to_string(),
            owner_spiffe_id: String::new(),
            tenancy: "fleet".to_string(),
            isolation_tier: "host_process".to_string(),
            allow_collaborators: false,
        },
    )?;
    Ok(Json(RunnerAutoRenewPolicyResp {
        auto_renew_hosts: cp.auto_renew_hosts.clone(),
        runner_cert_ttl_secs: cp.runner_cert_ttl_secs,
    }))
}

async fn renew_runner_cert(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    payload: Option<Json<RenewRunnerCertReq>>,
) -> Result<Json<RenewRunnerCertResp>, ApiError> {
    let req = payload.map(|Json(v)| v).unwrap_or_default();
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    cp.authorize(
        &principal,
        VakhtaAction::RunnerRegister,
        AuthzResource::Global,
    )?;

    let identity = SpiffeIdentity::parse(&principal.spiffe_id).map_err(|err| {
        ApiError::new(
            StatusCode::FORBIDDEN,
            format!("runner cert renewal requires a valid SPIFFE workload identity: {err}"),
        )
    })?;
    let (cert_host_id, cert_session_id) = match &identity.principal {
        SpiffePrincipal::Session {
            host_id,
            session_id,
        } => (host_id.as_str(), session_id.as_str()),
        _ => {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "runner cert renewal requires a host runner SPIFFE identity",
            ));
        }
    };
    if cert_session_id != cert_host_id {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            format!(
                "only the host runner daemon identity (spiffe://.../host/{cert_host_id}/session/{cert_host_id}) can auto-renew its certificate"
            ),
        ));
    }
    if let Some(requested_host) = req
        .host_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if requested_host != cert_host_id {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                format!(
                    "caller SPIFFE host '{cert_host_id}' cannot renew certificate for '{requested_host}'"
                ),
            ));
        }
    }
    if !cp.is_auto_renew_host(cert_host_id) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            format!("host '{cert_host_id}' is not configured for automatic certificate renewal"),
        ));
    }

    let Some(ref openbao) = cp.openbao else {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "OpenBao PKI is not configured on vakhtad",
        ));
    };
    let Some(ref token) = cp.openbao_ephemeral_token else {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "OpenBao token is not configured on vakhtad",
        ));
    };

    let ttl_secs = req
        .ttl_secs
        .unwrap_or(cp.runner_cert_ttl_secs)
        .clamp(MIN_RUNNER_CERT_TTL_SECS, cp.runner_cert_ttl_secs);
    let spiffe_uri = identity.to_uri();
    let issued = openbao
        .issue_workload_client_cert(token, &spiffe_uri, ttl_secs, req.ip_sans.as_deref())
        .await
        .map_err(|err| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                format!("OpenBao PKI renewal failed for '{cert_host_id}': {err}"),
            )
        })?;
    let not_after_ms = issued.expiration_secs.map(|s| s.saturating_mul(1_000));
    eprintln!(
        "vakhtad auto-renewed runner mTLS cert host_id={cert_host_id} spiffe_id={spiffe_uri} ttl_secs={ttl_secs}"
    );
    Ok(Json(RenewRunnerCertResp {
        host_id: cert_host_id.to_string(),
        spiffe_id: spiffe_uri,
        cert_pem: issued.cert_chain_pem,
        key_pem: issued.key_pem,
        ca_pem: issued.ca_pem,
        ttl_secs,
        not_after_ms,
    }))
}

async fn poll_runner(
    State(cp): State<Arc<ControlPlane>>,
    Json(req): Json<RunnerPollReq>,
) -> Result<Json<RunnerPollResp>, ApiError> {
    let trimmed = req.host_id.trim();
    if trimmed.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "host_id is required",
        ));
    }

    let host_id = HostId::new(trimmed);
    let timeout = Duration::from_millis(req.timeout_ms.min(MAX_RUNNER_POLL_TIMEOUT_MS));
    let deadline = tokio::time::Instant::now() + timeout;

    loop {
        // Register the wakeup before inspecting queues so concurrent enqueues cannot be missed.
        let notified = cp.runner_pool.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let now = now_ms();
        if !cp.runner_pool.touch_runner(&host_id, now) {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                format!("runner {host_id} is not registered"),
            ));
        }
        let _ = cp.reap_expired_runners(now).await?;

        if let Some(work) = cp.try_take_work_for_runner(&host_id, now).await? {
            return Ok(Json(RunnerPollResp { work: Some(work) }));
        }

        let now_inst = tokio::time::Instant::now();
        if now_inst >= deadline {
            return Ok(Json(RunnerPollResp { work: None }));
        }
        let remaining = deadline - now_inst;
        let wait_dur = match cp.runner_pool.time_until_next_expiry(&host_id, now_ms()) {
            Some(next_exp) => remaining.min(next_exp.max(Duration::from_millis(5))),
            None => remaining,
        };

        tokio::select! {
            () = notified => {}
            () = tokio::time::sleep(wait_dur) => {}
        }
    }
}

async fn complete_runner_pty_op(
    State(cp): State<Arc<ControlPlane>>,
    Path(op_id): Path<String>,
    Json(response): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    if cp.runner_pool.complete_pty_op(&op_id, response) {
        Ok(Json(serde_json::json!({ "ok": true })))
    } else {
        Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("pty op {op_id} not found or already completed"),
        ))
    }
}

// ---------------------------------------------------------------------------
// Live PTY Proxy (Remote Runner RPC or Local vakhta-driver Unix Socket)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct PtyOpenReq {
    pub argv: Vec<String>,
    #[serde(default = "default_pty_rows")]
    pub rows: u16,
    #[serde(default = "default_pty_cols")]
    pub cols: u16,
}

const fn default_pty_rows() -> u16 {
    24
}

const fn default_pty_cols() -> u16 {
    80
}

#[derive(Debug, Deserialize)]
pub struct PtyReadReq {
    #[serde(default = "default_pty_timeout_ms")]
    pub timeout_ms: u64,
}

impl Default for PtyReadReq {
    fn default() -> Self {
        Self {
            timeout_ms: default_pty_timeout_ms(),
        }
    }
}

const fn default_pty_timeout_ms() -> u64 {
    200
}

#[derive(Debug, Deserialize)]
pub struct PtyWriteReq {
    pub data: String,
}

#[derive(Debug, Deserialize)]
pub struct PtyResizeReq {
    pub rows: u16,
    pub cols: u16,
}

async fn execute_pty_op(
    cp: &ControlPlane,
    session_id: &SessionId,
    request: Value,
) -> Result<Value, ApiError> {
    execute_pty_op_with_timeout(cp, session_id, request, REMOTE_PTY_OP_TIMEOUT).await
}

async fn execute_pty_op_with_timeout(
    cp: &ControlPlane,
    session_id: &SessionId,
    request: Value,
    op_timeout: Duration,
) -> Result<Value, ApiError> {
    let now = now_ms();
    let _ = cp.reap_expired_runners(now).await?;

    let (status, host_id, epoch) = {
        let guard = cp.inner.read().expect("lock poisoned");
        let session = guard.sessions.get(session_id).ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                format!("session {session_id} not found"),
            )
        })?;
        if session.status == SessionStatus::Terminated {
            return Err(ApiError::from(SessionError::Terminated(session_id.clone())));
        }
        (session.status, session.host_id.clone(), session.epoch)
    };

    if status == SessionStatus::Pending && cp.runner_pool.has_any_alive_runner(now) {
        return cp
            .runner_pool
            .dispatch_pending_session_pty_op(
                session_id.clone(),
                request,
                REMOTE_PTY_CLAIM_TIMEOUT,
                op_timeout,
            )
            .await
            .map_err(|err| ApiError::new(StatusCode::BAD_GATEWAY, err));
    }

    if cp.runner_pool.is_runner_alive(&host_id, now) {
        return cp
            .runner_pool
            .dispatch_pty_op(
                host_id,
                session_id.clone(),
                epoch.value(),
                request,
                op_timeout,
            )
            .await
            .map_err(|err| ApiError::new(StatusCode::BAD_GATEWAY, err));
    }

    Err(ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        format!("no live vakhta-runner available for session {session_id} (host={host_id})"),
    ))
}

async fn record_pty_audit_delta(
    cp: &ControlPlane,
    session_id: &SessionId,
    kind: DeltaKind,
    summary: String,
    payload: Value,
) -> Result<(), ApiError> {
    let delta = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let session = guard.sessions.get_mut(session_id).ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                format!("session {session_id} not found"),
            )
        })?;
        let epoch = session.epoch;
        let delta = session.append_delta(epoch, kind, summary, None, payload, now_ms())?;
        cp.persist_locked(guard)?;
        delta
    };

    cp.publish_delta(&delta);
    if let Some(ref pg) = cp.pg {
        let _ = pg.append_turn_digest(&delta, None).await;
    }
    Ok(())
}

fn authorize_session_pty(
    cp: &ControlPlane,
    peer: Option<&MtlsPeerIdentity>,
    headers: &HeaderMap,
    raw_id: &str,
) -> Result<SessionId, ApiError> {
    let principal = cp.caller_principal(peer, headers)?;
    let sid = cp.resolve_session_id(&principal, raw_id)?;
    let session = {
        let guard = cp.inner.read().expect("lock poisoned");
        guard.sessions.get(&sid).cloned().ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?
    };
    let res = cp.session_authz_resource(&session);
    cp.authorize(&principal, VakhtaAction::SessionAttachPty, res)?;
    Ok(sid)
}

async fn pty_open(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<PtyOpenReq>,
) -> Result<Json<Value>, ApiError> {
    enforce_guest_stepup(
        &cp,
        peer.as_deref(),
        &headers,
        StepUpAction::SteerSession,
        &id,
    )?;
    if req.argv.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "argv must not be empty",
        ));
    }

    let sid = authorize_session_pty(&cp, peer.as_deref(), &headers, &id)?;
    let resp = execute_pty_op(
        &cp,
        &sid,
        serde_json::json!({
            "op": "pty_open",
            "argv": req.argv,
            "rows": req.rows,
            "cols": req.cols,
        }),
    )
    .await?;

    if resp["ok"] == serde_json::json!(true) {
        let cmd_preview: String = req.argv.join(" ").chars().take(160).collect();
        record_pty_audit_delta(
            &cp,
            &sid,
            DeltaKind::ToolCall,
            format!("pty_open {cmd_preview}"),
            serde_json::json!({
                "op": "pty_open",
                "argv": req.argv,
                "rows": req.rows,
                "cols": req.cols,
                "pid": resp["pid"],
                "pty_id": resp["pty_id"],
            }),
        )
        .await?;
    }

    Ok(Json(resp))
}

async fn pty_read(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Option<Json<PtyReadReq>>,
) -> Result<Json<Value>, ApiError> {
    let sid = authorize_session_pty(&cp, peer.as_deref(), &headers, &id)?;
    let req = body.map(|Json(v)| v).unwrap_or_default();
    let resp = execute_pty_op(
        &cp,
        &sid,
        serde_json::json!({
            "op": "pty_read",
            "timeout_ms": req.timeout_ms,
        }),
    )
    .await?;
    Ok(Json(resp))
}

async fn pty_write(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<PtyWriteReq>,
) -> Result<Json<Value>, ApiError> {
    enforce_guest_stepup(
        &cp,
        peer.as_deref(),
        &headers,
        StepUpAction::SteerSession,
        &id,
    )?;
    let sid = authorize_session_pty(&cp, peer.as_deref(), &headers, &id)?;
    let resp = execute_pty_op(
        &cp,
        &sid,
        serde_json::json!({
            "op": "pty_write",
            "data": req.data,
        }),
    )
    .await?;
    Ok(Json(resp))
}

async fn pty_resize(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<PtyResizeReq>,
) -> Result<Json<Value>, ApiError> {
    let sid = authorize_session_pty(&cp, peer.as_deref(), &headers, &id)?;
    let resp = execute_pty_op(
        &cp,
        &sid,
        serde_json::json!({
            "op": "pty_resize",
            "rows": req.rows,
            "cols": req.cols,
        }),
    )
    .await?;
    Ok(Json(resp))
}

async fn pty_close(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let sid = authorize_session_pty(&cp, peer.as_deref(), &headers, &id)?;
    let resp = execute_pty_op(&cp, &sid, serde_json::json!({ "op": "pty_close" })).await?;

    if resp["ok"] == serde_json::json!(true) {
        let exit_code = resp["exit_code"].as_i64().unwrap_or(0);
        record_pty_audit_delta(
            &cp,
            &sid,
            DeltaKind::ToolResult,
            format!("pty_close exit_code={exit_code}"),
            serde_json::json!({
                "op": "pty_close",
                "exit_code": exit_code,
            }),
        )
        .await?;
    }

    Ok(Json(resp))
}

const REMOTE_MCP_OP_TIMEOUT: Duration = Duration::from_secs(315);

fn is_readonly_mcp_tool(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "host_fs_read"
            | "host_fs_list"
            | "host_fs_search"
            | "vakhta_ask_user"
            | "vakhta_list_compute"
    )
}

fn authorize_session_mcp(
    cp: &ControlPlane,
    peer: Option<&MtlsPeerIdentity>,
    headers: &HeaderMap,
    raw_id: &str,
) -> Result<SessionId, ApiError> {
    let principal = cp.caller_principal(peer, headers)?;
    let sid = cp.resolve_session_id(&principal, raw_id)?;
    let session = {
        let guard = cp.inner.read().expect("lock poisoned");
        guard.sessions.get(&sid).cloned().ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?
    };
    let res = cp.session_authz_resource(&session);
    if cp
        .authorize(&principal, VakhtaAction::SessionAttachPty, res.clone())
        .is_ok()
    {
        return Ok(sid);
    }
    cp.authorize(&principal, VakhtaAction::SessionSteer, res)?;
    Ok(sid)
}

fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

fn sanitize_path_slug(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "repo".to_string()
    } else {
        cleaned
    }
}

async fn control_plane_mcp_tool_defs(cp: &ControlPlane) -> Vec<Value> {
    let mut defs = Vec::new();
    if let (Some(openbao), Some(token)) =
        (cp.openbao.as_ref(), cp.openbao_ephemeral_token.as_deref())
    {
        let mount = openbao_kv_mount();
        let providers = list_configured_providers(openbao, token, &mount).await;
        let configured: Vec<String> = providers
            .iter()
            .filter(|p| p.configured)
            .map(|p| match p.account.as_deref() {
                Some(acct) if !acct.is_empty() => format!("{} (account: {})", p.host, acct),
                _ => p.host.clone(),
            })
            .collect();
        let provider_note = if configured.is_empty() {
            "Supported hosts: github.com, git.sr.ht.".to_string()
        } else {
            format!("Configured OpenBao SSH hosts: {}.", configured.join(", "))
        };
        defs.push(serde_json::json!({
            "name": "vakhta_resolve_repo",
            "description": format!(
                "Resolve and unpack a GitHub or SourceHut repository directly onto the session's remote runner host using vakhtad's OpenBao-backed SSH identities (works even without git or SSH keys on the runner). {provider_note}"
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo": {
                        "type": "string",
                        "description": "Repository locator such as github.com/owner/repo or git.sr.ht/~user/repo"
                    },
                    "ref": {
                        "type": "string",
                        "description": "Optional branch, tag, or 40-char commit SHA"
                    },
                    "subpath": {
                        "type": "string",
                        "description": "Optional relative subdirectory or file within the repository"
                    },
                    "dest": {
                        "type": "string",
                        "description": "Optional absolute destination directory on the remote host (defaults to /tmp/vakhta-repos/<session>/<host>/<repo>)"
                    }
                },
                "required": ["repo"]
            }
        }));
    }

    defs.push(serde_json::json!({
        "name": "vakhta_ask_user",
        "description": "Ask the human operator a clarifying question and send an immediate push notification via vakhtad (ntfy). Call this whenever blocked on a decision, missing detail, or confirmation, then end the turn to wait for the user's reply.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "question": {
                    "type": "string",
                    "description": "Clear, concise question for the human operator"
                },
                "options": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Optional list of concrete choices"
                }
            },
            "required": ["question"]
        }
    }));

    defs.extend(compute_mcp_tool_defs());

    defs
}

async fn execute_control_plane_mcp_tool(
    cp: &Arc<ControlPlane>,
    sid: &SessionId,
    rpc_id: &Value,
    tool_name: &str,
    args: &Value,
) -> Result<Option<Value>, ApiError> {
    match tool_name {
        "vakhta_ask_user" => {
            let question = args
                .get("question")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let Some(question) = question else {
                return Ok(Some(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "isError": true,
                        "content": [{ "type": "text", "text": "vakhta_ask_user requires a non-empty 'question' string" }]
                    }
                })));
            };
            let options: Vec<String> = args
                .get("options")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let (epoch, host_id) = {
                let guard = cp.inner.read().expect("lock poisoned");
                let session = guard.sessions.get(sid).ok_or_else(|| {
                    ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
                })?;
                (session.epoch, Some(session.host_id.as_str().to_string()))
            };
            let ts = now_ms();
            let chunk = SessionStreamChunk {
                session_id: sid.clone(),
                epoch,
                request_id: format!("mcp-ask-{ts}"),
                timestamp_ms: ts,
                kind: StreamChunkKind::ToolOutputDelta,
                text: Some(question.clone()),
                tool_call_id: None,
                tool_name: Some("vakhta_ask_user".to_string()),
                payload: serde_json::json!({
                    "event": "agent_question",
                    "source": "mcp_ask_user",
                    "question": question,
                    "options": options,
                    "host_id": host_id,
                }),
            };
            cp.publish_stream_chunk_event(&chunk);

            let alert = AgentQuestionNotification {
                session_id: sid.to_string(),
                host_id,
                request_id: Some(format!("mcp-ask-{ts}")),
                source: "ask_user".to_string(),
                question: question.clone(),
                options: options.clone(),
            };
            let (notified, note_err) = match cp.notifier.notify_question(alert).await {
                Ok(()) => (true, None),
                Err(err) => {
                    eprintln!("vakhtad: ntfy notification failed for mcp ask_user on {sid}: {err}");
                    (false, Some(err))
                }
            };
            let text = serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "notified": notified,
                "question": question,
                "options": options,
                "notification_error": note_err,
                "instruction": "Question notification dispatched to the operator via vakhtad. Repeat your question briefly in your reply and end the turn to wait for their response."
            }))
            .unwrap_or_else(|_| "Question dispatched to operator.".to_string());
            Ok(Some(serde_json::json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "isError": false,
                    "content": [{ "type": "text", "text": text }]
                }
            })))
        }
        "vakhta_resolve_repo" => {
            let Some(repo) = args
                .get("repo")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
            else {
                return Ok(Some(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "isError": true,
                        "content": [{ "type": "text", "text": "vakhta_resolve_repo requires a non-empty 'repo' string (e.g. github.com/owner/repo or git.sr.ht/~user/repo)" }]
                    }
                })));
            };
            let ref_name = args
                .get("ref")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let subpath = args
                .get("subpath")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let custom_dest = args
                .get("dest")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);

            if let Some(ref dest) = custom_dest {
                if !dest.starts_with('/')
                    || dest.contains("..")
                    || dest.contains('\0')
                    || dest == "/"
                {
                    return Ok(Some(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {
                            "isError": true,
                            "content": [{ "type": "text", "text": format!("invalid dest path '{dest}': must be a clean absolute path without '..'") }]
                        }
                    })));
                }
            }

            let Some(openbao) = cp.openbao.as_ref() else {
                return Ok(Some(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "isError": true,
                        "content": [{ "type": "text", "text": "OpenBao backend is not configured on vakhtad" }]
                    }
                })));
            };
            let Some(token) = cp.openbao_ephemeral_token.as_deref() else {
                return Ok(Some(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "isError": true,
                        "content": [{ "type": "text", "text": "OpenBao token is not configured on vakhtad" }]
                    }
                })));
            };
            let mount = openbao_kv_mount();
            let resolved = match resolve_repository_via_openbao(
                openbao,
                token,
                &mount,
                &RepoResolveRequest {
                    repo,
                    ref_name,
                    subpath,
                },
            )
            .await
            {
                Ok(r) => r,
                Err(err) => {
                    return Ok(Some(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {
                            "isError": true,
                            "content": [{ "type": "text", "text": format!("vakhta_resolve_repo failed: {err}") }]
                        }
                    })));
                }
            };

            let safe_sid = sanitize_path_slug(sid.as_str());
            let dest_path = custom_dest.unwrap_or_else(|| {
                let repo_segs: Vec<String> =
                    resolved.repo.split('/').map(sanitize_path_slug).collect();
                format!(
                    "/tmp/vakhta-repos/{}/{}/{}",
                    safe_sid,
                    sanitize_path_slug(&resolved.host),
                    repo_segs.join("/")
                )
            });
            let tmp_b64 = format!("/tmp/.vakhta-repo-{}-{}.b64", safe_sid, now_ms());

            // 1. Transfer base64-encoded tarball directly via host_fs_write (avoids shell ARG_MAX).
            let write_resp = execute_pty_op_with_timeout(
                cp,
                sid,
                serde_json::json!({
                    "op": "mcp",
                    "rpc": {
                        "jsonrpc": "2.0",
                        "id": "vakhta-repo-write",
                        "method": "tools/call",
                        "params": {
                            "name": "host_fs_write",
                            "arguments": {
                                "path": tmp_b64,
                                "content": resolved.archive_tar_gz_b64,
                                "create_dirs": true
                            }
                        }
                    }
                }),
                REMOTE_MCP_OP_TIMEOUT,
            )
            .await?;

            let write_err = write_resp
                .pointer("/rpc/error/message")
                .and_then(Value::as_str)
                .or_else(|| {
                    if write_resp
                        .pointer("/rpc/result/isError")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        write_resp
                            .pointer("/rpc/result/content/0/text")
                            .and_then(Value::as_str)
                    } else {
                        None
                    }
                });
            if let Some(err) = write_err {
                return Ok(Some(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "isError": true,
                        "content": [{ "type": "text", "text": format!("failed to stage repo archive on runner: {err}") }]
                    }
                })));
            }

            // 2. Unpack tarball into dest_path on the runner and remove temporary base64 file.
            let unpack_cmd = format!(
                "set -e; rm -rf {dest}; mkdir -p {dest}; base64 -d {tmp} | tar -xzf - -C {dest}; rm -f {tmp}",
                dest = shell_single_quote(&dest_path),
                tmp = shell_single_quote(&tmp_b64),
            );
            let exec_resp = execute_pty_op_with_timeout(
                cp,
                sid,
                serde_json::json!({
                    "op": "mcp",
                    "rpc": {
                        "jsonrpc": "2.0",
                        "id": "vakhta-repo-unpack",
                        "method": "tools/call",
                        "params": {
                            "name": "host_exec",
                            "arguments": {
                                "command": unpack_cmd,
                                "timeout_secs": 60
                            }
                        }
                    }
                }),
                REMOTE_MCP_OP_TIMEOUT,
            )
            .await?;

            let exec_err = exec_resp
                .pointer("/rpc/error/message")
                .and_then(Value::as_str)
                .or_else(|| {
                    if exec_resp
                        .pointer("/rpc/result/isError")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        exec_resp
                            .pointer("/rpc/result/content/0/text")
                            .and_then(Value::as_str)
                    } else {
                        None
                    }
                });
            if let Some(err) = exec_err {
                return Ok(Some(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {
                        "isError": true,
                        "content": [{ "type": "text", "text": format!("failed to unpack repo archive on runner: {err}") }]
                    }
                })));
            }

            let summary = serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "path": dest_path,
                "host": resolved.host,
                "repo": resolved.repo,
                "ssh_url": resolved.ssh_url,
                "openbao_path": resolved.openbao_path,
                "resolved_ref": resolved.resolved_ref,
                "commit_sha": resolved.commit_sha,
                "subpath": resolved.subpath,
                "file_count": resolved.file_count,
                "archive_bytes": resolved.archive_bytes,
            }))
            .unwrap_or_else(|_| format!("Resolved {} into {dest_path}", resolved.repo));
            Ok(Some(serde_json::json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "isError": false,
                    "content": [{ "type": "text", "text": summary }]
                }
            })))
        }
        _ => execute_compute_mcp_tool(cp, sid, rpc_id, tool_name, args).await,
    }
}

async fn session_mcp(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let rpc_id = req.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = req
        .get("method")
        .and_then(Value::as_str)
        .map(ToString::to_string)
    else {
        return Ok(Json(serde_json::json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "error": {
                "code": -32600,
                "message": "invalid JSON-RPC request: missing method"
            }
        })));
    };

    let sid = authorize_session_mcp(&cp, peer.as_deref(), &headers, &id)?;

    if method.starts_with("notifications/") && req.get("id").is_none() {
        return Ok(Json(serde_json::json!({
            "jsonrpc": "2.0",
            "result": {}
        })));
    }

    let mut audited_tool_name: Option<String> = None;
    if method == "tools/call" {
        enforce_guest_stepup(
            &cp,
            peer.as_deref(),
            &headers,
            StepUpAction::SteerSession,
            &id,
        )?;
        let Some(tool_name) = req
            .pointer("/params/name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
        else {
            return Ok(Json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {
                    "code": -32602,
                    "message": "tools/call missing params.name"
                }
            })));
        };

        let readonly = is_readonly_mcp_tool(&tool_name);
        let now = now_ms();
        let (gated_resp, pending_approval) = {
            let mut guard = cp.inner.write().expect("lock poisoned");
            let host_id = guard
                .sessions
                .get(&sid)
                .ok_or_else(|| {
                    ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
                })?
                .host_id
                .clone();
            let effective_mode = guard.broker.trust_policy.effective_mode(&host_id, &sid);
            let cap_req = CapabilityRequest {
                request_id: format!("mcp-{now}"),
                deployment: default_deployment(),
                host_id,
                session_id: sid.clone(),
                capability: Capability::McpToolCall,
                resource: format!("mcp:{tool_name}"),
                justification: format!("mcp tools/call {tool_name} on session {sid}"),
                estimated_cost_units: 0,
                timestamp_ms: now,
            };

            if !readonly && effective_mode == TrustMode::Untrusted {
                let decision = guard.broker.evaluate(cap_req);
                match decision {
                    BrokerDecision::RequireApproval(approval) => {
                        cp.restate.register(
                            approval.awakeable_id.clone(),
                            approval.request.session_id.to_string(),
                            approval.created_at_ms,
                        );
                        let approval_id = approval.approval_id.clone();
                        let pending = approval.as_ref().clone();
                        cp.persist_locked(guard)?;
                        (
                            Some(serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": rpc_id,
                                "error": {
                                    "code": -32001,
                                    "message": format!("MCP tool '{tool_name}' requires approval in untrusted trust mode"),
                                    "data": {
                                        "tool": tool_name,
                                        "trust_mode": "untrusted",
                                        "approval_id": approval_id,
                                    }
                                }
                            })),
                            Some(pending),
                        )
                    }
                    BrokerDecision::Deny { reason } => {
                        cp.persist_locked(guard)?;
                        (
                            Some(serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": rpc_id,
                                "error": {
                                    "code": -32001,
                                    "message": format!("MCP tool '{tool_name}' denied by policy: {reason}"),
                                    "data": {
                                        "tool": tool_name,
                                        "reason": reason,
                                    }
                                }
                            })),
                            None,
                        )
                    }
                    BrokerDecision::Allow { .. } => {
                        cp.persist_locked(guard)?;
                        (None, None)
                    }
                }
            } else {
                guard.broker.record_audit(
                    &cap_req,
                    effective_mode,
                    format!("allow: mcp:{tool_name}"),
                    now,
                );
                cp.persist_locked(guard)?;
                (None, None)
            }
        };

        if let Some(approval) = pending_approval {
            cp.start_approval_escalation(&approval).await?;
        }
        if let Some(resp) = gated_resp {
            return Ok(Json(resp));
        }
        audited_tool_name = Some(tool_name);
    }

    let mut rpc_resp = if let Some(ref tool_name) = audited_tool_name {
        let args = req
            .pointer("/params/arguments")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));
        if let Some(local_resp) =
            execute_control_plane_mcp_tool(&cp, &sid, &rpc_id, tool_name, &args).await?
        {
            local_resp
        } else {
            let runner_resp = execute_pty_op_with_timeout(
                &cp,
                &sid,
                serde_json::json!({
                    "op": "mcp",
                    "rpc": req,
                }),
                REMOTE_MCP_OP_TIMEOUT,
            )
            .await?;
            if let Some(rpc) = runner_resp.get("rpc") {
                rpc.clone()
            } else {
                let msg = runner_resp["error"]
                    .as_str()
                    .unwrap_or("runner MCP execution failed");
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "error": {
                        "code": -32000,
                        "message": msg
                    }
                })
            }
        }
    } else {
        let runner_resp = execute_pty_op_with_timeout(
            &cp,
            &sid,
            serde_json::json!({
                "op": "mcp",
                "rpc": req,
            }),
            REMOTE_MCP_OP_TIMEOUT,
        )
        .await?;
        if let Some(rpc) = runner_resp.get("rpc") {
            rpc.clone()
        } else {
            let msg = runner_resp["error"]
                .as_str()
                .unwrap_or("runner MCP execution failed");
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {
                    "code": -32000,
                    "message": msg
                }
            })
        }
    };

    if method == "tools/list" {
        let extra_tools = control_plane_mcp_tool_defs(&cp).await;
        if let Some(tools_arr) = rpc_resp
            .pointer_mut("/result/tools")
            .and_then(Value::as_array_mut)
        {
            let existing: BTreeSet<String> = tools_arr
                .iter()
                .filter_map(|t| {
                    t.get("name")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                })
                .collect();
            for tool in extra_tools {
                let name = tool.get("name").and_then(Value::as_str).unwrap_or("");
                if !name.is_empty() && !existing.contains(name) {
                    tools_arr.push(tool);
                }
            }
        }
    }

    if let Some(tool_name) = audited_tool_name {
        let is_error = rpc_resp.get("error").is_some()
            || rpc_resp
                .pointer("/result/isError")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        let args_keys: Vec<String> = req
            .pointer("/params/arguments")
            .and_then(Value::as_object)
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        let status_label = if is_error { "error" } else { "ok" };
        let _ = record_pty_audit_delta(
            &cp,
            &sid,
            DeltaKind::ToolCall,
            format!("mcp:{tool_name} ({status_label})"),
            serde_json::json!({
                "op": "mcp",
                "tool": tool_name,
                "args_keys": args_keys,
                "is_error": is_error,
            }),
        )
        .await;
    }

    Ok(Json(rpc_resp))
}

const MAX_LLM_PROXY_BODY_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Serialize)]
struct ListLlmRoutesResp {
    routes: Vec<PublicLlmRouteView>,
}

#[derive(Debug, Serialize)]
struct ListProviderModelsResp {
    provider: String,
    model_selection_mode: String,
    models: Vec<PublicProviderModelView>,
}

async fn list_llm_providers(
    State(cp): State<Arc<ControlPlane>>,
) -> Result<Json<LlmProvidersCatalog>, ApiError> {
    let catalog = cp.llm_gateway.list_providers_catalog().await?;
    Ok(Json(catalog))
}

#[derive(Debug, Default, Deserialize)]
struct StartOAuthReq {
    #[serde(default)]
    plugin_kind: Option<String>,
}

async fn start_llm_provider_oauth(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    body: Option<Json<StartOAuthReq>>,
) -> Result<Json<OAuthStartSpec>, ApiError> {
    enforce_guest_stepup(
        &cp,
        peer.as_deref(),
        &headers,
        StepUpAction::SetTrustMode,
        &format!("llm:login:{name}"),
    )?;
    let plugin_kind = body.and_then(|Json(req)| req.plugin_kind);
    let spec = cp
        .llm_gateway
        .start_oauth(&name, plugin_kind.as_deref())
        .await?;
    Ok(Json(spec))
}

async fn login_llm_provider(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(mut req): Json<LoginProviderReq>,
) -> Result<Json<LoginProviderResp>, ApiError> {
    enforce_guest_stepup(
        &cp,
        peer.as_deref(),
        &headers,
        StepUpAction::SetTrustMode,
        &format!("llm:login:{name}"),
    )?;
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    cp.authorize(
        &principal,
        VakhtaAction::CredentialCreate,
        AuthzResource::Global,
    )?;
    req.owner_spiffe_id = Some(principal.spiffe_id);
    let resp = cp.llm_gateway.login_provider(&name, req).await?;
    Ok(Json(resp))
}

async fn delete_llm_provider(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    enforce_guest_stepup(
        &cp,
        peer.as_deref(),
        &headers,
        StepUpAction::SetTrustMode,
        &format!("llm:delete:{name}"),
    )?;
    let deleted = cp.llm_gateway.delete_provider(&name).await?;
    if !deleted {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("provider '{name}' not found"),
        ));
    }
    Ok(Json(
        serde_json::json!({ "deleted": true, "provider": name }),
    ))
}

async fn update_llm_provider_budget(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<UpdateProviderBudgetReq>,
) -> Result<Json<ProviderSummaryView>, ApiError> {
    enforce_guest_stepup(
        &cp,
        peer.as_deref(),
        &headers,
        StepUpAction::SetTrustMode,
        &format!("llm:budget:{name}"),
    )?;
    let summary = cp.llm_gateway.update_provider_budget(&name, req).await?;
    Ok(Json(summary))
}

async fn list_llm_credentials(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<Json<Vec<PublicCredentialView>>, ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    let creds: Vec<PublicCredentialView> = cp
        .llm_gateway
        .list_credentials(&name)
        .await?
        .into_iter()
        .filter(|cred| {
            cp.is_authorized(
                &principal,
                VakhtaAction::CredentialReadMetadata,
                AuthzResource::Credential {
                    credential_id: cred.id.clone(),
                    provider_name: cred.provider_name.clone(),
                    owner_spiffe_id: cred.owner_spiffe_id.clone(),
                    scope: cred.scope.clone(),
                },
            )
        })
        .collect();
    Ok(Json(creds))
}

async fn update_llm_credential(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path((name, cred_id)): Path<(String, String)>,
    Json(req): Json<UpdateCredentialReq>,
) -> Result<Json<PublicCredentialView>, ApiError> {
    enforce_guest_stepup(
        &cp,
        peer.as_deref(),
        &headers,
        StepUpAction::SetTrustMode,
        &format!("llm:credential:{name}:{cred_id}"),
    )?;
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    if let Some(existing) = cp.llm_gateway.find_credential(&name, &cred_id).await? {
        let is_revoke_only = req.enabled == Some(false)
            && req.priority.is_none()
            && req.budget_usd.is_none()
            && req.max_requests.is_none()
            && req.window_secs.is_none()
            && !req.clear_cooldown;
        let action = if is_revoke_only {
            VakhtaAction::CredentialRevoke
        } else {
            VakhtaAction::CredentialUpdate
        };
        cp.authorize(
            &principal,
            action,
            AuthzResource::Credential {
                credential_id: existing.id,
                provider_name: existing.provider_name,
                owner_spiffe_id: existing.owner_spiffe_id,
                scope: existing.scope,
            },
        )?;
    }
    let view = cp
        .llm_gateway
        .update_credential(&name, &cred_id, req)
        .await?;
    Ok(Json(view))
}

async fn delete_llm_credential(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path((name, cred_id)): Path<(String, String)>,
) -> Result<Json<Value>, ApiError> {
    enforce_guest_stepup(
        &cp,
        peer.as_deref(),
        &headers,
        StepUpAction::SetTrustMode,
        &format!("llm:credential:{name}:{cred_id}"),
    )?;
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    if let Some(existing) = cp.llm_gateway.find_credential(&name, &cred_id).await? {
        cp.authorize(
            &principal,
            VakhtaAction::CredentialDelete,
            AuthzResource::Credential {
                credential_id: existing.id,
                provider_name: existing.provider_name,
                owner_spiffe_id: existing.owner_spiffe_id,
                scope: existing.scope,
            },
        )?;
    }
    let deleted = cp.llm_gateway.delete_credential(&name, &cred_id).await?;
    if !deleted {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("credential '{cred_id}' for provider '{name}' not found"),
        ));
    }
    Ok(Json(serde_json::json!({
        "deleted": true,
        "provider": name,
        "credential": cred_id
    })))
}

async fn list_llm_provider_models(
    State(cp): State<Arc<ControlPlane>>,
    Path(name): Path<String>,
) -> Result<Json<ListProviderModelsResp>, ApiError> {
    let (mode, models) = cp.llm_gateway.list_provider_models(&name).await?;
    Ok(Json(ListProviderModelsResp {
        provider: name,
        model_selection_mode: mode,
        models,
    }))
}

async fn refresh_llm_provider_models(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<Json<ListProviderModelsResp>, ApiError> {
    enforce_guest_stepup(
        &cp,
        peer.as_deref(),
        &headers,
        StepUpAction::SteerSession,
        &format!("llm:models:{name}"),
    )?;
    let _ = cp.llm_gateway.refresh_provider_models(&name).await?;
    let (mode, models) = cp.llm_gateway.list_provider_models(&name).await?;
    Ok(Json(ListProviderModelsResp {
        provider: name,
        model_selection_mode: mode,
        models,
    }))
}

async fn update_llm_provider_models(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<UpdateProviderModelsReq>,
) -> Result<Json<ListProviderModelsResp>, ApiError> {
    enforce_guest_stepup(
        &cp,
        peer.as_deref(),
        &headers,
        StepUpAction::SetTrustMode,
        &format!("llm:models:{name}"),
    )?;
    let (mode, models) = cp.llm_gateway.update_provider_models(&name, req).await?;
    Ok(Json(ListProviderModelsResp {
        provider: name,
        model_selection_mode: mode,
        models,
    }))
}

async fn list_llm_routes(
    State(cp): State<Arc<ControlPlane>>,
) -> Result<Json<ListLlmRoutesResp>, ApiError> {
    let routes = cp.llm_gateway.public_routes().await?;
    Ok(Json(ListLlmRoutesResp { routes }))
}

async fn get_llm_budgets(
    State(cp): State<Arc<ControlPlane>>,
) -> Result<Json<LlmBudgetReport>, ApiError> {
    let report = cp.llm_gateway.budget_report().await?;
    Ok(Json(report))
}

#[derive(Debug, Default, Deserialize)]
pub struct RecommendLlmModelReq {
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub prompt: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
}

async fn recommend_llm_model(
    State(cp): State<Arc<ControlPlane>>,
    body: Option<Json<RecommendLlmModelReq>>,
) -> Result<Json<Value>, ApiError> {
    let req = body.map(|Json(v)| v).unwrap_or_default();
    let facet = req
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|sid| !sid.is_empty())
        .and_then(|sid| {
            let guard = cp.inner.read().expect("lock poisoned");
            let session_id = SessionId::new(sid);
            if guard.sessions.contains_key(&session_id) {
                Some(guard.classifier.effective(&session_id).facet)
            } else {
                None
            }
        });

    match cp
        .llm_gateway
        .recommend_model(
            req.prompt.as_deref(),
            facet.as_deref(),
            req.profile.as_deref(),
        )
        .await?
    {
        Some(recommendation) => Ok(Json(serde_json::to_value(recommendation).unwrap_or_else(
            |_| serde_json::json!({ "recommendation": null, "available_models": [] }),
        ))),
        None => Ok(Json(serde_json::json!({
            "recommendation": null,
            "available_models": []
        }))),
    }
}

async fn proxy_llm_request(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    Path((route, tail)): Path<(String, String)>,
    req: Request,
) -> Result<Response, ApiError> {
    let (parts, body) = req.into_parts();
    let stepup_resource = format!("llm:{route}");
    enforce_guest_stepup(
        &cp,
        peer.as_deref(),
        &parts.headers,
        StepUpAction::SteerSession,
        &stepup_resource,
    )?;

    let caller_spiffe = resolve_caller_spiffe(peer.as_deref(), &parts.headers, cp.mtls_enforced)?;
    let principal = AuthzPrincipal::from_spiffe(caller_spiffe.as_ref());
    let header_session_id = parts
        .headers
        .get("x-vakhta-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    // Enforce session-bound authorization on LLM inference:
    // - Runner host/session identities execute turns for their assigned sessions.
    // - When bound to a registered session, require `session:steer` on that session.
    // - Ephemeral tab grants CANNOT issue unscoped `llm-gateway` inference; they must bind
    //   to an authorized existing session or create a managed session via `session:create`.
    // - Non-tab callers issuing unscoped gateway requests require `session:create`.
    let is_runner_session = matches!(
        caller_spiffe.as_ref(),
        Some(SpiffeIdentity {
            principal: SpiffePrincipal::Session { .. },
            ..
        })
    );
    let mut resolved_header_session_id = header_session_id.clone();
    if !is_runner_session {
        let explicit_session = match header_session_id
            .as_deref()
            .filter(|sid| *sid != "llm-gateway")
        {
            Some(raw_sid) => match cp.resolve_session_id(&principal, raw_sid) {
                Ok(canonical) => {
                    resolved_header_session_id = Some(canonical.as_str().to_string());
                    let guard = cp.inner.read().expect("lock poisoned");
                    guard.sessions.get(&canonical).cloned()
                }
                Err(err) if err.status == StatusCode::CONFLICT => return Err(err),
                Err(_) => None,
            },
            None => None,
        };
        if let Some(session) = explicit_session {
            let res = cp.session_authz_resource(&session);
            cp.authorize(&principal, VakhtaAction::SessionSteer, res)?;
        } else if TabAccessRegistry::is_tab_principal(&principal.spiffe_id) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "ephemeral tab grants cannot call the LLM proxy without an active vakhta session; attach to an authorized session or request 'session:create'",
            ));
        } else {
            cp.authorize(
                &principal,
                VakhtaAction::SessionCreate,
                AuthzResource::Global,
            )?;
        }
    }

    let header_session_id = resolved_header_session_id;

    let query = parts.uri.query().map(str::to_string);
    let method_str = parts.method.as_str().to_string();

    let body_bytes = axum::body::to_bytes(body, MAX_LLM_PROXY_BODY_BYTES)
        .await
        .map_err(|err| {
            ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("LLM request body exceeds 16 MiB limit or failed to read: {err}"),
            )
        })?;

    let caller_uri = caller_spiffe
        .as_ref()
        .map(SpiffeIdentity::to_uri)
        .unwrap_or_else(|| "anonymous".to_string());
    let (audit_host, audit_session) = match (&caller_spiffe, header_session_id.as_deref()) {
        (
            Some(SpiffeIdentity {
                principal:
                    SpiffePrincipal::Session {
                        host_id,
                        session_id,
                    },
                ..
            }),
            explicit_sid,
        ) => (
            host_id.clone(),
            explicit_sid
                .map(SessionId::new)
                .unwrap_or_else(|| session_id.clone()),
        ),
        (_, explicit_sid) => (
            HostId::new("llm-gateway"),
            SessionId::new(explicit_sid.unwrap_or("llm-gateway")),
        ),
    };

    let billing_scope =
        resolve_llm_billing_scope(&cp, &audit_session, caller_spiffe.as_ref(), &parts.headers)
            .await?;

    let proxy_result = cp
        .llm_gateway
        .proxy_request_with_billing(
            &route,
            parts.method,
            &tail,
            query.as_deref(),
            &parts.headers,
            body_bytes.to_vec(),
            Some(audit_session.as_str().to_string()),
            caller_uri.clone(),
            billing_scope,
        )
        .await;

    let (status_u16, outcome) = match &proxy_result {
        Ok(resp) => {
            let code = resp.status().as_u16();
            (code, format!("llm_proxy:status={code}:caller={caller_uri}"))
        }
        Err(err) => {
            let code = match err {
                LlmProxyError::InvalidRouteConfig(_)
                | LlmProxyError::UnknownPlugin(_)
                | LlmProxyError::InvalidPath(_) => StatusCode::BAD_REQUEST.as_u16(),
                LlmProxyError::RouteNotFound(_) | LlmProxyError::CredentialNotFound { .. } => {
                    StatusCode::NOT_FOUND.as_u16()
                }
                LlmProxyError::DisallowedPath { .. } | LlmProxyError::ModelNotAllowed { .. } => {
                    StatusCode::FORBIDDEN.as_u16()
                }
                LlmProxyError::BudgetExceeded { .. } => StatusCode::TOO_MANY_REQUESTS.as_u16(),
                LlmProxyError::NoEligibleCredentials { .. } => {
                    StatusCode::SERVICE_UNAVAILABLE.as_u16()
                }
                LlmProxyError::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
                LlmProxyError::SecretResolution(_) | LlmProxyError::UpstreamHttp(_) => {
                    StatusCode::BAD_GATEWAY.as_u16()
                }
            };
            (code, format!("llm_proxy:error={code}:caller={caller_uri}"))
        }
    };

    let ts = now_ms();
    {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let trust_mode = guard
            .broker
            .trust_policy
            .effective_mode(&audit_host, &audit_session);
        let audit_req = CapabilityRequest {
            request_id: format!("llm-{ts}"),
            deployment: "llm-gateway".to_string(),
            host_id: audit_host,
            session_id: audit_session.clone(),
            capability: Capability::LlmCompletion,
            resource: format!("llm:{route}/{tail}"),
            justification: format!("{method_str} /v1/llm/{route}/{tail} caller={caller_uri}"),
            estimated_cost_units: 0,
            timestamp_ms: ts,
        };
        guard
            .broker
            .record_audit(&audit_req, trust_mode, outcome, ts);
    }

    eprintln!(
        "vakhtad llm_proxy route={route} method={method_str} session={} caller={caller_uri} status={status_u16}",
        audit_session
    );

    proxy_result.map_err(ApiError::from)
}

// ---------------------------------------------------------------------------
// Multi-User Billing Resolution, Session Forking, Shares, and Policy API
// ---------------------------------------------------------------------------

async fn resolve_llm_billing_scope(
    cp: &ControlPlane,
    session_id: &SessionId,
    caller_spiffe: Option<&SpiffeIdentity>,
    headers: &HeaderMap,
) -> Result<LlmBillingScope, ApiError> {
    let session_opt = {
        let guard = cp.inner.read().expect("lock poisoned");
        guard.sessions.get(session_id).cloned()
    };

    let Some(session) = session_opt else {
        // Direct human LLM proxy call outside a registered session: bind to the caller's own
        // credentials plus optional org-shared pools.
        if let Some(id) = caller_spiffe {
            if matches!(id.principal, SpiffePrincipal::Human { .. }) {
                return Ok(LlmBillingScope {
                    eligible_owners: vec![id.to_uri()],
                    allow_org_pool: true,
                    actor_spiffe_id: Some(id.to_uri()),
                    split_agreement_id: None,
                    split_allocations_json: None,
                });
            }
        }
        return Ok(LlmBillingScope::default());
    };

    if session.halted_by_revocation {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            format!(
                "session {} was halted by owner revocation and cannot issue LLM requests",
                session.session_id
            ),
        ));
    }

    if session.owner_spiffe_id.is_empty() {
        return Ok(LlmBillingScope::default());
    }

    let explicit_actor = headers
        .get("x-vakhta-actor-spiffe-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let last_steer_actor = session
        .deltas
        .iter()
        .rev()
        .find(|d| d.kind == DeltaKind::SteeringApplied)
        .and_then(|d| d.payload.get("requested_by"))
        .and_then(Value::as_str)
        .filter(|s| s.starts_with("spiffe://"))
        .map(str::to_string);
    let human_caller = caller_spiffe
        .filter(|id| matches!(id.principal, SpiffePrincipal::Human { .. }))
        .map(SpiffeIdentity::to_uri);
    let actor = explicit_actor
        .or(human_caller)
        .or(last_steer_actor)
        .unwrap_or_else(|| session.owner_spiffe_id.clone());

    let active_shares: Vec<SessionShareRecord> = {
        let guard = cp.authz_state.read().expect("authz lock poisoned");
        guard
            .active_collaborative_shares(session.session_id.as_str())
            .into_iter()
            .cloned()
            .collect()
    };

    // 1. Per-turn actor billing: invoking collaborator pays with their own credential.
    if let Some(share) = active_shares
        .iter()
        .find(|s| s.billing_mode == "per_turn_actor" && s.grantee_spiffe_id == actor)
    {
        return Ok(LlmBillingScope {
            eligible_owners: vec![actor.clone()],
            allow_org_pool: true,
            actor_spiffe_id: Some(actor),
            split_agreement_id: Some(share.share_id.clone()),
            split_allocations_json: Some(serde_json::json!({
                "mode": "per_turn_actor",
                "payer": share.grantee_spiffe_id,
            })),
        });
    }

    // 2. Fractional split (`marginal_split` or `entire_session_split`): route using deficit
    //    balancing across consenting participants and record exact allocations in the ledger.
    if let Some(share) = active_shares.iter().find(|s| {
        matches!(
            s.billing_mode.as_str(),
            "marginal_split" | "entire_session_split"
        )
    }) {
        let grantee_pct = share.grantee_cost_pct.min(100);
        let owner_pct = 100u8.saturating_sub(grantee_pct);
        let allocations = serde_json::json!({
            "mode": share.billing_mode,
            "sunk_cost_usd_at_invite": share.sunk_cost_usd_at_invite,
            "shares": {
                share.owner_spiffe_id.clone(): owner_pct,
                share.grantee_spiffe_id.clone(): grantee_pct,
            }
        });

        let eligible_owners = if grantee_pct == 0 {
            vec![share.owner_spiffe_id.clone()]
        } else if grantee_pct == 100 {
            vec![share.grantee_spiffe_id.clone()]
        } else {
            let since_ms = if share.billing_mode == "marginal_split" {
                share.accepted_at_ms.unwrap_or(0)
            } else {
                0
            };
            let spent_map = cp
                .llm_gateway
                .session_spent_by_owner_since(session.session_id.as_str(), since_ms)
                .await
                .unwrap_or_default();
            let owner_spent = spent_map
                .get(&share.owner_spiffe_id)
                .copied()
                .unwrap_or(0.0);
            let grantee_spent = spent_map
                .get(&share.grantee_spiffe_id)
                .copied()
                .unwrap_or(0.0);
            let total = owner_spent + grantee_spent;
            let owner_target = total * (f64::from(owner_pct) / 100.0);
            let grantee_target = total * (f64::from(grantee_pct) / 100.0);
            let owner_deficit = owner_target - owner_spent;
            let grantee_deficit = grantee_target - grantee_spent;

            if grantee_deficit > owner_deficit {
                vec![
                    share.grantee_spiffe_id.clone(),
                    share.owner_spiffe_id.clone(),
                ]
            } else {
                vec![
                    share.owner_spiffe_id.clone(),
                    share.grantee_spiffe_id.clone(),
                ]
            }
        };

        return Ok(LlmBillingScope {
            eligible_owners,
            allow_org_pool: true,
            actor_spiffe_id: Some(actor),
            split_agreement_id: Some(share.share_id.clone()),
            split_allocations_json: Some(allocations),
        });
    }

    // 3. Default strict owner binding: only the session owner's credentials (plus org pools).
    Ok(LlmBillingScope {
        eligible_owners: vec![session.owner_spiffe_id.clone()],
        allow_org_pool: true,
        actor_spiffe_id: Some(actor),
        split_agreement_id: None,
        split_allocations_json: None,
    })
}

#[derive(Debug, Default, Deserialize)]
pub struct ForkSessionReq {
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub host_id: Option<String>,
}

async fn fork_session(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(parent_id): Path<String>,
    body: Option<Json<ForkSessionReq>>,
) -> Result<(StatusCode, Json<SessionSummaryView>), ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    let req = body.map(|Json(v)| v).unwrap_or_default();
    let parent_sid = cp.resolve_session_id(&principal, &parent_id)?;
    let ts = now_ms();

    let new_sid = match req
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(explicit) => SessionId::new(explicit),
        None => {
            let guard = cp.inner.read().expect("lock poisoned");
            cp.generate_unique_session_id(&guard.sessions, ts)
        }
    };

    let explicit_host = req
        .host_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != HostId::UNASSIGNED)
        .map(HostId::new);
    if let Some(ref host) = explicit_host {
        if let Some(runner) = cp.runner_pool.get(host) {
            cp.authorize(
                &principal,
                VakhtaAction::RunnerSchedule,
                AuthzResource::Runner {
                    host_id: runner.host_id.as_str().to_string(),
                    owner_spiffe_id: runner.owner_spiffe_id.unwrap_or_default(),
                    tenancy: runner.tenancy,
                    isolation_tier: runner.isolation_tier,
                    allow_collaborators: runner.allow_collaborators,
                },
            )?;
        }
    }

    let (forked_session, view) = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        if guard.sessions.contains_key(&new_sid) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                format!("session {new_sid} already exists"),
            ));
        }
        let parent = guard.sessions.get(&parent_sid).cloned().ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                format!("parent session {parent_sid} not found"),
            )
        })?;
        let parent_res = cp.session_authz_resource(&parent);
        cp.authorize(&principal, VakhtaAction::SessionFork, parent_res)?;

        let mut child = match explicit_host {
            Some(host) => SessionState::new(new_sid.clone(), host, ts),
            None => SessionState::new_pending(new_sid.clone(), ts),
        };
        child.owner_spiffe_id = principal.spiffe_id.clone();
        child.parent_session_id = Some(parent.session_id.clone());
        child.root_session_id = Some(parent.effective_root_session_id().clone());
        child.origin_owner_spiffe_id = parent.effective_origin_owner().to_string();
        child.checkpoint_cas_digest = parent.checkpoint_cas_digest.clone();
        child.deltas = parent
            .deltas
            .iter()
            .map(|d| {
                let mut cloned = d.clone();
                cloned.session_id = new_sid.clone();
                cloned
            })
            .collect();
        child.next_seq = parent.next_seq;

        let classification = guard.classifier.effective(&parent_sid);
        guard.sessions.insert(new_sid.clone(), child.clone());
        guard
            .classifier
            .apply_automated(new_sid.clone(), classification.clone());
        cp.persist_locked(guard)?;
        (
            child.clone(),
            SessionSummaryView {
                session: child,
                classification,
                has_human_overrides: false,
            },
        )
    };

    let _ = cp.channel_for(&new_sid);
    if let Some(ref pg) = cp.pg {
        pg.upsert_session(&forked_session, &[]).await?;
    }
    Ok((StatusCode::CREATED, Json(view)))
}

#[derive(Debug, Deserialize)]
pub struct CreateSessionShareReq {
    pub grantee_spiffe_id: String,
    /// `"read_only"` or `"collaborative"`.
    pub mode: String,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub invite_brief: Option<String>,
    #[serde(default)]
    pub invite_goal: Option<String>,
    /// `"none"`, `"entire_session_split"`, `"marginal_split"`, or `"per_turn_actor"`.
    #[serde(default)]
    pub billing_mode: Option<String>,
    /// Grantee cost split percentage (`0..=100`).
    #[serde(default)]
    pub grantee_cost_pct: u8,
}

async fn create_session_share(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
    Json(req): Json<CreateSessionShareReq>,
) -> Result<(StatusCode, Json<SessionShareRecord>), ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    let sid = cp.resolve_session_id(&principal, &session_id)?;
    let session_id = sid.as_str().to_string();
    let session = {
        let guard = cp.inner.read().expect("lock poisoned");
        guard.sessions.get(&sid).cloned().ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?
    };
    let res = cp.session_authz_resource(&session);
    cp.authorize(&principal, VakhtaAction::SessionShare, res)?;

    let grantee = req.grantee_spiffe_id.trim();
    if grantee.is_empty() || !grantee.starts_with("spiffe://") {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "grantee_spiffe_id must be a valid spiffe:// URI",
        ));
    }
    let mode = req.mode.trim();
    if !matches!(mode, "read_only" | "collaborative") {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "mode must be 'read_only' or 'collaborative'",
        ));
    }
    if req.grantee_cost_pct > 100 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "grantee_cost_pct must be between 0 and 100 inclusive",
        ));
    }

    let billing_mode = match (mode, req.billing_mode.as_deref().map(str::trim)) {
        ("read_only", None | Some("none")) => "none".to_string(),
        ("read_only", Some(other)) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("read_only shares cannot set billing_mode '{other}'"),
            ));
        }
        ("collaborative", None) => "marginal_split".to_string(),
        (
            "collaborative",
            Some(m @ ("entire_session_split" | "marginal_split" | "per_turn_actor")),
        ) => m.to_string(),
        ("collaborative", Some(other)) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!(
                    "invalid collaborative billing_mode '{other}' (expected entire_session_split, marginal_split, or per_turn_actor)"
                ),
            ));
        }
        _ => unreachable!(),
    };

    let permissions = if !req.permissions.is_empty() {
        for p in &req.permissions {
            if VakhtaAction::parse(p).is_none() {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    format!("unknown permission action '{p}'"),
                ));
            }
        }
        req.permissions
    } else if mode == "read_only" {
        vec![
            VakhtaAction::SessionList.as_str().to_string(),
            VakhtaAction::SessionReadMetadata.as_str().to_string(),
            VakhtaAction::SessionReadTranscript.as_str().to_string(),
        ]
    } else {
        vec![
            VakhtaAction::SessionList.as_str().to_string(),
            VakhtaAction::SessionReadMetadata.as_str().to_string(),
            VakhtaAction::SessionReadTranscript.as_str().to_string(),
            VakhtaAction::SessionSteer.as_str().to_string(),
            VakhtaAction::SessionAttachPty.as_str().to_string(),
            VakhtaAction::SessionFork.as_str().to_string(),
        ]
    };

    let sunk_cost_usd_at_invite = cp
        .llm_gateway
        .session_spent_usd(&session_id)
        .await
        .unwrap_or(0.0);
    let ts = now_ms();
    let seq = GENERATED_SESSION_COUNTER.fetch_add(1, Ordering::Relaxed);
    let share_id = format!("share-{ts:x}-{seq:x}");
    // Read-only shares activate immediately; collaborative shares always require explicit grantee
    // consent to the billing agreement before steering/forking activates.
    let (status, accepted_at_ms, join_turn_seq) = if mode == "read_only" {
        ("accepted".to_string(), Some(ts), Some(session.next_seq))
    } else {
        ("pending".to_string(), None, None)
    };

    let rec = SessionShareRecord {
        share_id: share_id.clone(),
        session_id,
        owner_spiffe_id: if session.owner_spiffe_id.is_empty() {
            principal.spiffe_id.clone()
        } else {
            session.owner_spiffe_id.clone()
        },
        grantee_spiffe_id: grantee.to_string(),
        mode: mode.to_string(),
        permissions,
        invite_brief: req.invite_brief,
        invite_goal: req.invite_goal,
        billing_mode,
        grantee_cost_pct: req.grantee_cost_pct,
        sunk_cost_usd_at_invite,
        join_turn_seq,
        status,
        accepted_at_ms,
        revoked_at_ms: None,
        revoked_by: None,
        revoke_reason: None,
        created_at_ms: ts,
        updated_at_ms: ts,
    };

    if let Some(ref pg) = cp.pg {
        pg.upsert_session_share(&rec).await?;
    }
    cp.authz_state
        .write()
        .expect("authz lock poisoned")
        .session_shares
        .insert(share_id, rec.clone());
    Ok((StatusCode::CREATED, Json(rec)))
}

async fn list_session_shares(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
) -> Result<Json<Vec<SessionShareRecord>>, ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    let sid = cp.resolve_session_id(&principal, &session_id)?;
    let session_id = sid.as_str().to_string();
    let session = {
        let guard = cp.inner.read().expect("lock poisoned");
        guard.sessions.get(&sid).cloned().ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?
    };
    let can_view_all = session.owner_spiffe_id == principal.spiffe_id
        || session.effective_origin_owner() == principal.spiffe_id
        || cp.is_authorized(
            &principal,
            VakhtaAction::SessionShare,
            cp.session_authz_resource(&session),
        );

    let guard = cp.authz_state.read().expect("authz lock poisoned");
    let shares: Vec<SessionShareRecord> = guard
        .session_shares
        .values()
        .filter(|s| {
            s.session_id == session_id
                && (can_view_all || s.grantee_spiffe_id == principal.spiffe_id)
        })
        .cloned()
        .collect();
    Ok(Json(shares))
}

#[derive(Debug, Deserialize)]
pub struct UpsertTagShareRuleReq {
    pub tag: String,
    pub grantee_spiffe_id: String,
    #[serde(default = "default_read_only_mode")]
    pub mode: String,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub billing_mode: Option<String>,
    #[serde(default)]
    pub grantee_cost_pct: u8,
    #[serde(default = "default_true")]
    pub apply_existing: bool,
}

fn default_read_only_mode() -> String {
    "read_only".to_string()
}

fn default_true() -> bool {
    true
}

fn resolve_rule_owner_spiffe(
    cp: &ControlPlane,
    principal: &AuthzPrincipal,
) -> Result<String, ApiError> {
    if TabAccessRegistry::is_tab_principal(&principal.spiffe_id) {
        let grant = cp
            .tab_access
            .resolve_active_grant(&principal.spiffe_id, now_ms())
            .map_err(|reason| ApiError::new(StatusCode::FORBIDDEN, reason))?;
        if !grant
            .granted_permissions
            .contains(VakhtaAction::SessionShare.as_str())
        {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                format!(
                    "ephemeral tab grant '{}' does not include privilege 'session:share'",
                    grant.request_id
                ),
            ));
        }
        return Ok(grant.approver_spiffe_id);
    }
    if principal.kind == "guest" {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "guest principals cannot manage default tag share rules",
        ));
    }
    Ok(principal.spiffe_id.clone())
}

async fn list_tag_share_rules(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
) -> Result<Json<Vec<TagShareRuleRecord>>, ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    let owner = resolve_rule_owner_spiffe(&cp, &principal)?;
    let guard = cp.authz_state.read().expect("authz lock poisoned");
    let rules: Vec<TagShareRuleRecord> = guard
        .tag_share_rules
        .values()
        .filter(|r| r.owner_spiffe_id == owner)
        .cloned()
        .collect();
    Ok(Json(rules))
}

async fn upsert_tag_share_rule(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Json(req): Json<UpsertTagShareRuleReq>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    let owner = resolve_rule_owner_spiffe(&cp, &principal)?;
    let Some(tag) = normalize_session_tag(&req.tag) else {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            format!(
                "invalid session tag '{}' (expected 1..=64 chars in [a-z0-9._:/-])",
                req.tag
            ),
        ));
    };
    let grantee = req.grantee_spiffe_id.trim();
    if grantee.is_empty() || !grantee.starts_with("spiffe://") {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "grantee_spiffe_id must be a valid spiffe:// URI",
        ));
    }
    if grantee == owner {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "grantee_spiffe_id cannot equal the rule owner",
        ));
    }
    let mode = req.mode.trim();
    if !matches!(mode, "read_only" | "collaborative") {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "mode must be 'read_only' or 'collaborative'",
        ));
    }
    if req.grantee_cost_pct > 100 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "grantee_cost_pct must be between 0 and 100 inclusive",
        ));
    }
    let billing_mode = match (mode, req.billing_mode.as_deref().map(str::trim)) {
        ("read_only", None | Some("none")) => "none".to_string(),
        ("read_only", Some(other)) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("read_only rules cannot set billing_mode '{other}'"),
            ));
        }
        ("collaborative", None) => "marginal_split".to_string(),
        (
            "collaborative",
            Some(m @ ("entire_session_split" | "marginal_split" | "per_turn_actor")),
        ) => m.to_string(),
        ("collaborative", Some(other)) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("invalid collaborative billing_mode '{other}'"),
            ));
        }
        _ => unreachable!(),
    };
    let permissions = if !req.permissions.is_empty() {
        for p in &req.permissions {
            if VakhtaAction::parse(p).is_none() {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    format!("unknown permission action '{p}'"),
                ));
            }
        }
        req.permissions
    } else if mode == "read_only" {
        vec![
            VakhtaAction::SessionList.as_str().to_string(),
            VakhtaAction::SessionReadMetadata.as_str().to_string(),
            VakhtaAction::SessionReadTranscript.as_str().to_string(),
        ]
    } else {
        vec![
            VakhtaAction::SessionList.as_str().to_string(),
            VakhtaAction::SessionReadMetadata.as_str().to_string(),
            VakhtaAction::SessionReadTranscript.as_str().to_string(),
            VakhtaAction::SessionSteer.as_str().to_string(),
            VakhtaAction::SessionAttachPty.as_str().to_string(),
            VakhtaAction::SessionFork.as_str().to_string(),
        ]
    };

    let ts = now_ms();
    let rec = {
        let mut guard = cp.authz_state.write().expect("authz lock poisoned");
        let existing_id = guard
            .tag_share_rules
            .values()
            .find(|r| r.owner_spiffe_id == owner && r.tag == tag && r.grantee_spiffe_id == grantee)
            .map(|r| (r.rule_id.clone(), r.created_at_ms));
        let (rule_id, created_at_ms) = match existing_id {
            Some(pair) => pair,
            None => {
                let seq = GENERATED_SESSION_COUNTER.fetch_add(1, Ordering::Relaxed);
                (format!("tagrule-{ts:x}-{seq:x}"), ts)
            }
        };
        let rec = TagShareRuleRecord {
            rule_id: rule_id.clone(),
            owner_spiffe_id: owner.clone(),
            tag: tag.clone(),
            grantee_spiffe_id: grantee.to_string(),
            mode: mode.to_string(),
            permissions,
            billing_mode,
            grantee_cost_pct: req.grantee_cost_pct,
            created_at_ms,
            updated_at_ms: ts,
        };
        guard.tag_share_rules.insert(rule_id, rec.clone());
        rec
    };

    if let Some(ref pg) = cp.pg {
        pg.upsert_tag_share_rule(&rec).await?;
    }

    let mut applied_sessions = Vec::new();
    if req.apply_existing {
        let matching_sessions: Vec<SessionState> = {
            let guard = cp.inner.read().expect("lock poisoned");
            guard
                .sessions
                .values()
                .filter(|s| s.owner_spiffe_id == owner && s.tags.contains(&tag))
                .cloned()
                .collect()
        };
        for session in matching_sessions {
            let _ = cp.reconcile_tag_shares_for_session(&session).await?;
            applied_sessions.push(session.session_id.as_str().to_string());
        }
    }

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "rule": rec,
            "applied_sessions": applied_sessions,
        })),
    ))
}

async fn delete_tag_share_rule(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(rule_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    let owner = resolve_rule_owner_spiffe(&cp, &principal)?;
    let removed = {
        let mut guard = cp.authz_state.write().expect("authz lock poisoned");
        let existing = guard
            .tag_share_rules
            .get(&rule_id)
            .cloned()
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    format!("tag share rule '{rule_id}' not found"),
                )
            })?;
        if existing.owner_spiffe_id != owner {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "cannot delete another user's tag share rule",
            ));
        }
        guard
            .tag_share_rules
            .remove(&rule_id)
            .expect("checked above")
    };

    if let Some(ref pg) = cp.pg {
        let _ = pg.delete_tag_share_rule(&rule_id).await?;
    }

    let owned_sessions: Vec<SessionState> = {
        let guard = cp.inner.read().expect("lock poisoned");
        guard
            .sessions
            .values()
            .filter(|s| s.owner_spiffe_id == removed.owner_spiffe_id)
            .cloned()
            .collect()
    };
    for session in owned_sessions {
        let _ = cp.reconcile_tag_shares_for_session(&session).await?;
    }

    Ok(Json(serde_json::json!({
        "deleted": true,
        "rule": removed,
    })))
}

async fn list_incoming_shares(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
) -> Result<Json<Vec<SessionShareRecord>>, ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    let guard = cp.authz_state.read().expect("authz lock poisoned");
    let shares: Vec<SessionShareRecord> = guard
        .session_shares
        .values()
        .filter(|s| s.grantee_spiffe_id == principal.spiffe_id)
        .cloned()
        .collect();
    Ok(Json(shares))
}

async fn accept_session_share(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path((session_id, share_id)): Path<(String, String)>,
) -> Result<Json<SessionShareRecord>, ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    let sid = cp.resolve_session_id(&principal, &session_id)?;
    let session_id = sid.as_str().to_string();
    let join_turn_seq = {
        let guard = cp.inner.read().expect("lock poisoned");
        let session = guard.sessions.get(&sid).ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?;
        session.next_seq
    };
    let ts = now_ms();
    let updated = {
        let mut guard = cp.authz_state.write().expect("authz lock poisoned");
        let share = guard.session_shares.get_mut(&share_id).ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                format!("share '{share_id}' not found"),
            )
        })?;
        if share.session_id != session_id {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                format!("share '{share_id}' does not belong to session '{session_id}'"),
            ));
        }
        if share.grantee_spiffe_id != principal.spiffe_id {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "only the invited grantee may accept this collaboration agreement",
            ));
        }
        if share.status == "revoked" {
            return Err(ApiError::new(
                StatusCode::GONE,
                "share invitation was revoked by the session owner",
            ));
        }
        share.status = "accepted".to_string();
        share.accepted_at_ms = Some(ts);
        share.join_turn_seq = Some(join_turn_seq);
        share.updated_at_ms = ts;
        share.clone()
    };
    if let Some(ref pg) = cp.pg {
        pg.upsert_session_share(&updated).await?;
    }
    Ok(Json(updated))
}

async fn decline_session_share(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path((session_id, share_id)): Path<(String, String)>,
) -> Result<Json<SessionShareRecord>, ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    let sid = cp.resolve_session_id(&principal, &session_id)?;
    let session_id = sid.as_str().to_string();
    let ts = now_ms();
    let updated = {
        let mut guard = cp.authz_state.write().expect("authz lock poisoned");
        let share = guard.session_shares.get_mut(&share_id).ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                format!("share '{share_id}' not found"),
            )
        })?;
        if share.session_id != session_id {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                format!("share '{share_id}' does not belong to session '{session_id}'"),
            ));
        }
        if share.grantee_spiffe_id != principal.spiffe_id {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "only the invited grantee may decline this collaboration agreement",
            ));
        }
        share.status = "declined".to_string();
        share.updated_at_ms = ts;
        share.clone()
    };
    if let Some(ref pg) = cp.pg {
        pg.upsert_session_share(&updated).await?;
    }
    Ok(Json(updated))
}

#[derive(Debug, Default, Deserialize)]
pub struct RevokeShareReq {
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RevokeShareResp {
    pub revoked: bool,
    pub share_id: String,
    pub session_id: String,
    pub grantee_spiffe_id: String,
    pub halted_forks: Vec<String>,
}

async fn revoke_session_share(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path((session_id, share_id)): Path<(String, String)>,
    body: Option<Json<RevokeShareReq>>,
) -> Result<Json<RevokeShareResp>, ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    let sid = cp.resolve_session_id(&principal, &session_id)?;
    let session_id = sid.as_str().to_string();
    let reason = body
        .and_then(|Json(v)| v.reason)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "owner annulled collaboration agreement".to_string());
    let ts = now_ms();

    let session = {
        let guard = cp.inner.read().expect("lock poisoned");
        guard.sessions.get(&sid).cloned().ok_or_else(|| {
            ApiError::new(StatusCode::NOT_FOUND, format!("session {sid} not found"))
        })?
    };
    let is_owner_or_origin = session.owner_spiffe_id == principal.spiffe_id
        || session.effective_origin_owner() == principal.spiffe_id
        || cp.is_authorized(
            &principal,
            VakhtaAction::SessionShare,
            cp.session_authz_resource(&session),
        );
    if !is_owner_or_origin {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only the session owner or origin owner may annul this share agreement",
        ));
    }

    let grantee_spiffe_id = {
        let mut guard = cp.authz_state.write().expect("authz lock poisoned");
        let share = guard.session_shares.get_mut(&share_id).ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                format!("share '{share_id}' not found"),
            )
        })?;
        if share.session_id != session_id {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                format!("share '{share_id}' does not belong to session '{session_id}'"),
            ));
        }
        share.status = "revoked".to_string();
        share.revoked_at_ms = Some(ts);
        share.revoked_by = Some(principal.spiffe_id.clone());
        share.revoke_reason = Some(reason.clone());
        share.updated_at_ms = ts;
        share.grantee_spiffe_id.clone()
    };

    // Cascade-halt every transitive fork derived from `session_id` owned by `grantee_spiffe_id`.
    let mut halted_forks: Vec<String> = {
        let mut guard = cp.inner.write().expect("lock poisoned");
        let mut to_halt: BTreeSet<SessionId> = BTreeSet::new();
        for (child_sid, s) in &guard.sessions {
            if s.parent_session_id.as_ref() == Some(&sid) && s.owner_spiffe_id == grantee_spiffe_id
            {
                to_halt.insert(child_sid.clone());
            }
        }
        loop {
            let before = to_halt.len();
            let snapshot_ids: Vec<(SessionId, Option<SessionId>)> = guard
                .sessions
                .iter()
                .map(|(k, v)| (k.clone(), v.parent_session_id.clone()))
                .collect();
            for (child_sid, parent_opt) in snapshot_ids {
                if let Some(p) = parent_opt {
                    if to_halt.contains(&p) {
                        to_halt.insert(child_sid);
                    }
                }
            }
            if to_halt.len() == before {
                break;
            }
        }

        let mut halted = Vec::with_capacity(to_halt.len());
        for h_sid in &to_halt {
            if let Some(s) = guard.sessions.get_mut(h_sid) {
                s.halted_by_revocation = true;
                s.halted_reason = Some(reason.clone());
                s.status = SessionStatus::Terminated;
                s.updated_at_ms = ts;
                halted.push(h_sid.as_str().to_string());
            }
        }
        cp.persist_locked(guard)?;
        halted
    };

    for h_sid in &halted_forks {
        cp.runner_pool
            .remove_session(&SessionId::new(h_sid.clone()));
    }

    if let Some(ref pg) = cp.pg {
        let pg_halted = pg
            .revoke_session_share_and_halt_forks(
                &share_id,
                &session_id,
                &grantee_spiffe_id,
                &principal.spiffe_id,
                &reason,
                ts,
            )
            .await?;
        for h in pg_halted {
            if !halted_forks.contains(&h) {
                halted_forks.push(h);
            }
        }
    }
    halted_forks.sort();

    Ok(Json(RevokeShareResp {
        revoked: true,
        share_id,
        session_id,
        grantee_spiffe_id,
        halted_forks,
    }))
}

#[derive(Debug, Deserialize)]
pub struct UpsertBundleReq {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub actions: Vec<String>,
    #[serde(default = "default_wildcard_selector")]
    pub resource_selector: String,
    #[serde(default = "default_permit_effect")]
    pub effect: String,
}

fn default_wildcard_selector() -> String {
    "*".to_string()
}

fn default_permit_effect() -> String {
    "permit".to_string()
}

async fn list_authz_bundles(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
) -> Result<Json<Vec<PermissionBundleRecord>>, ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    cp.authorize(
        &principal,
        VakhtaAction::AuthzPolicyRead,
        AuthzResource::Policy {
            target: "bundles".to_string(),
        },
    )?;
    let guard = cp.authz_state.read().expect("authz lock poisoned");
    Ok(Json(guard.bundles.values().cloned().collect()))
}

async fn upsert_authz_bundle(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Json(req): Json<UpsertBundleReq>,
) -> Result<Json<PermissionBundleRecord>, ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    cp.authorize(
        &principal,
        VakhtaAction::AuthzPolicyManage,
        AuthzResource::Policy {
            target: format!("bundle:{}", req.name),
        },
    )?;
    let name = req.name.trim();
    if name.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "bundle name cannot be empty",
        ));
    }
    if !matches!(req.effect.as_str(), "permit" | "forbid") {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "effect must be 'permit' or 'forbid'",
        ));
    }
    for act in &req.actions {
        if act != "*" && VakhtaAction::parse(act).is_none() {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("unknown atomic permission '{act}'"),
            ));
        }
    }
    let ts = now_ms();
    let rec = PermissionBundleRecord {
        name: name.to_string(),
        description: req.description,
        actions: req.actions,
        resource_selector: req.resource_selector,
        effect: req.effect,
        created_at_ms: ts,
        updated_at_ms: ts,
    };
    if let Some(ref pg) = cp.pg {
        pg.upsert_permission_bundle(&rec).await?;
    }
    cp.authz_state
        .write()
        .expect("authz lock poisoned")
        .bundles
        .insert(name.to_string(), rec.clone());
    Ok(Json(rec))
}

async fn delete_authz_bundle(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    cp.authorize(
        &principal,
        VakhtaAction::AuthzPolicyManage,
        AuthzResource::Policy {
            target: format!("bundle:{name}"),
        },
    )?;
    if let Some(ref pg) = cp.pg {
        pg.delete_permission_bundle(&name).await?;
    }
    let removed = cp
        .authz_state
        .write()
        .expect("authz lock poisoned")
        .bundles
        .remove(&name)
        .is_some();
    Ok(Json(
        serde_json::json!({ "deleted": removed, "name": name }),
    ))
}

#[derive(Debug, Deserialize)]
pub struct CreateGrantReq {
    #[serde(default)]
    pub grant_id: Option<String>,
    pub principal_spiffe_id: String,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub bundle_name: Option<String>,
    #[serde(default = "default_wildcard_selector")]
    pub resource_selector: String,
    #[serde(default = "default_permit_effect")]
    pub effect: String,
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
}

async fn list_authz_grants(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
) -> Result<Json<Vec<PrincipalGrantRecord>>, ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    cp.authorize(
        &principal,
        VakhtaAction::AuthzPolicyRead,
        AuthzResource::Policy {
            target: "grants".to_string(),
        },
    )?;
    let guard = cp.authz_state.read().expect("authz lock poisoned");
    Ok(Json(guard.grants.values().cloned().collect()))
}

async fn create_authz_grant(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Json(req): Json<CreateGrantReq>,
) -> Result<(StatusCode, Json<PrincipalGrantRecord>), ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    cp.authorize(
        &principal,
        VakhtaAction::AuthzPolicyManage,
        AuthzResource::Policy {
            target: "grants".to_string(),
        },
    )?;
    if req.action.is_none() && req.bundle_name.is_none() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "grant must specify either 'action' or 'bundle_name'",
        ));
    }
    if let Some(ref act) = req.action {
        if act != "*" && VakhtaAction::parse(act).is_none() {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("unknown atomic permission '{act}'"),
            ));
        }
    }
    if !matches!(req.effect.as_str(), "permit" | "forbid") {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "effect must be 'permit' or 'forbid'",
        ));
    }
    let ts = now_ms();
    let seq = GENERATED_SESSION_COUNTER.fetch_add(1, Ordering::Relaxed);
    let grant_id = req
        .grant_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("grant-{ts:x}-{seq:x}"));
    let rec = PrincipalGrantRecord {
        grant_id: grant_id.clone(),
        principal_spiffe_id: req.principal_spiffe_id,
        action: req.action,
        bundle_name: req.bundle_name,
        resource_selector: req.resource_selector,
        effect: req.effect,
        conditions: serde_json::json!({}),
        granted_by: principal.spiffe_id,
        expires_at_ms: req.expires_at_ms,
        revoked_at_ms: None,
        created_at_ms: ts,
    };
    if let Some(ref pg) = cp.pg {
        pg.upsert_principal_grant(&rec).await?;
    }
    cp.authz_state
        .write()
        .expect("authz lock poisoned")
        .grants
        .insert(grant_id, rec.clone());
    Ok((StatusCode::CREATED, Json(rec)))
}

async fn revoke_authz_grant(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(grant_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    cp.authorize(
        &principal,
        VakhtaAction::AuthzPolicyManage,
        AuthzResource::Policy {
            target: format!("grant:{grant_id}"),
        },
    )?;
    let ts = now_ms();
    if let Some(ref pg) = cp.pg {
        pg.revoke_principal_grant(&grant_id, ts).await?;
    }
    let mut found = false;
    if let Some(grant) = cp
        .authz_state
        .write()
        .expect("authz lock poisoned")
        .grants
        .get_mut(&grant_id)
    {
        grant.revoked_at_ms = Some(ts);
        found = true;
    }
    Ok(Json(serde_json::json!({
        "revoked": found,
        "grant_id": grant_id,
    })))
}

#[derive(Debug, Deserialize)]
pub struct UpsertCedarPolicyReq {
    #[serde(default)]
    pub description: String,
    pub cedar_src: String,
    #[serde(default = "default_true_flag")]
    pub enabled: bool,
}

const fn default_true_flag() -> bool {
    true
}

async fn list_authz_policies(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
) -> Result<Json<Vec<CedarPolicyRecord>>, ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    cp.authorize(
        &principal,
        VakhtaAction::AuthzPolicyRead,
        AuthzResource::Policy {
            target: "cedar".to_string(),
        },
    )?;
    let guard = cp.authz_state.read().expect("authz lock poisoned");
    Ok(Json(guard.cedar_policies.values().cloned().collect()))
}

async fn upsert_authz_policy(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(policy_id): Path<String>,
    Json(req): Json<UpsertCedarPolicyReq>,
) -> Result<Json<CedarPolicyRecord>, ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    cp.authorize(
        &principal,
        VakhtaAction::AuthzPolicyManage,
        AuthzResource::Policy {
            target: format!("cedar:{policy_id}"),
        },
    )?;
    validate_cedar_policy(&policy_id, &req.cedar_src)?;
    let ts = now_ms();
    let rec = CedarPolicyRecord {
        policy_id: policy_id.clone(),
        description: req.description,
        cedar_src: req.cedar_src,
        enabled: req.enabled,
        updated_by: principal.spiffe_id,
        created_at_ms: ts,
        updated_at_ms: ts,
    };
    if let Some(ref pg) = cp.pg {
        pg.upsert_cedar_policy(&rec).await?;
    }
    cp.authz_state
        .write()
        .expect("authz lock poisoned")
        .cedar_policies
        .insert(policy_id, rec.clone());
    Ok(Json(rec))
}

async fn delete_authz_policy(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(policy_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let principal = cp.caller_principal(peer.as_deref(), &headers)?;
    cp.authorize(
        &principal,
        VakhtaAction::AuthzPolicyManage,
        AuthzResource::Policy {
            target: format!("cedar:{policy_id}"),
        },
    )?;
    if let Some(ref pg) = cp.pg {
        pg.delete_cedar_policy(&policy_id).await?;
    }
    let removed = cp
        .authz_state
        .write()
        .expect("authz lock poisoned")
        .cedar_policies
        .remove(&policy_id)
        .is_some();
    Ok(Json(serde_json::json!({
        "deleted": removed,
        "policy_id": policy_id,
    })))
}

#[derive(Debug, Deserialize)]
pub struct CheckAuthzReq {
    #[serde(default)]
    pub principal_spiffe_id: Option<String>,
    pub action: VakhtaAction,
    pub resource: AuthzResource,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CheckAuthzResp {
    pub engine: String,
    pub decision: AuthzDecision,
}

async fn check_authz_decision(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Json(req): Json<CheckAuthzReq>,
) -> Result<Json<CheckAuthzResp>, ApiError> {
    let caller = cp.caller_principal(peer.as_deref(), &headers)?;
    let target_principal = match req.principal_spiffe_id {
        Some(ref spiffe) if spiffe != &caller.spiffe_id => {
            cp.authorize(
                &caller,
                VakhtaAction::AuthzPolicyRead,
                AuthzResource::Policy {
                    target: "check".to_string(),
                },
            )?;
            let parsed = SpiffeIdentity::parse(spiffe)
                .map_err(|err| ApiError::new(StatusCode::BAD_REQUEST, err.to_string()))?;
            AuthzPrincipal::from_spiffe(Some(&parsed))
        }
        _ => caller,
    };

    let state = cp.authz_state.read().expect("authz lock poisoned");
    let decision = cp.authorizer.authorize(
        &AuthzRequest {
            principal: target_principal,
            action: req.action,
            resource: req.resource,
            now_ms: now_ms(),
        },
        &state,
    )?;
    Ok(Json(CheckAuthzResp {
        engine: cp.authorizer.engine_name().to_string(),
        decision,
    }))
}
