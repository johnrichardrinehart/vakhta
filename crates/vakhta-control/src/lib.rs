pub mod api;
pub mod attestation;
pub mod authz;
pub mod classifier_worker;
pub mod cloud;
pub mod cloud_drivers;
pub mod compute;
pub mod compute_api;
pub mod device_auth;
pub mod llm_plugins;
pub mod llm_proxy;
pub mod mtls;
pub mod nebula_ca;
pub mod nixbuild;
pub mod notifier;
pub mod openbao;
pub mod repos;
pub mod restate;
pub mod runner_pool;
pub mod tab_access;
pub mod tailscale;

pub use api::{
    ControlPlane, ControlPlaneOptions, DeepSearchHit, EscalateApprovalResp, build_router,
    host_matches_auto_renew_pattern,
};
pub use authz::{
    Authorizer, AuthzDecision, AuthzError, AuthzPolicyState, AuthzPrincipal, AuthzRequest,
    AuthzResource, CedarAuthorizer, DEFAULT_LOCAL_HUMAN_SPIFFE_ID, VakhtaAction,
    share_permits_action, validate_cedar_policy,
};
pub use classifier_worker::{
    ClassifierRulesView, ClassifierTrigger, EventDrivenClassifier, LlmClassifierConfig,
};
pub use cloud::{
    CloudAttestResp, CloudProvisionHttpReq, CloudProvisionResp, CloudTeardownReq,
    CloudTeardownResp, build_compute_host_for_instance,
};
pub use cloud_drivers::{
    CloudDriverError, CloudLaunchRequest, CloudLaunchResponse, CloudProviderDriver, ExeDevDriver,
    ExeDevDriverConfig, GceConfidentialDriver, GceDriverConfig, render_reproducible_cloud_init,
};
pub use compute::ComputeFabric;
pub use compute_api::{
    ComputeCatalogResp, ComputeProviderStatusView, ComputeReapReport, PreapproveTailscaleResp,
    ProviderReloadResp, RequestComputeLeaseReq, RequestComputeLeaseResp, StoreArtifactReq,
    reap_expired_compute, reload_compute_providers_from_openbao,
};
pub use device_auth::{
    DEFAULT_DEVICE_MAX_CERT_TTL_SECS, DEVICE_CHALLENGE_TTL_MS, DeviceAuthError, DeviceAuthRegistry,
    DeviceChallengeView, EnrollDeviceInput, parse_ec_spki_pem, verify_ecdsa_spki_signature,
};
pub use llm_plugins::{
    AnthropicPlugin, ClaudeProMaxPlugin, GeminiPlugin, LlmPluginRegistry, LlmProviderPlugin,
    OAuthStartSpec, OAuthTokenBundle, OpenAiCodexPlugin, OpenAiPlugin, ProviderAuthMethodSpec,
    ProviderPluginMetadata, RefuselessPlugin, extract_openai_codex_account_id,
    parse_anthropic_oauth_input, parse_oauth_callback_input,
};
pub use llm_proxy::{
    DEFAULT_MODEL_REFRESH_TTL_MS, LlmBillingScope, LlmBudgetReport, LlmGateway,
    LlmModelBudgetStatus, LlmModelSpec, LlmProvidersCatalog, LlmProxyError, LlmRouteBudgetStatus,
    LoginProviderReq, LoginProviderResp, ModelBudgetPatch, ModelRecommendation, OpenBaoKvRef,
    ProviderSummaryView, PublicCredentialView, PublicLlmRouteView, PublicProviderModelView,
    UpdateCredentialReq, UpdateProviderBudgetReq, UpdateProviderModelsReq,
    extract_model_from_request_body,
};
pub use mtls::{
    MtlsError, MtlsPeerIdentity, MtlsServerConfig, build_server_config,
    cert_meets_min_key_strength, extract_peer_spiffe_identity, extract_spiffe_from_der,
    pq_p384_crypto_provider, serve_mtls,
};
pub use nebula_ca::{
    EphemeralNebulaCa, EphemeralNebulaMesh, EphemeralNebulaPeerBundle, NebulaCaError,
    TabNebulaPeerBundle, VakhtaNebulaNetworkCa, VakhtaNebulaNetworkConfig,
    render_client_nebula_config,
};
pub use nixbuild::{NixBuildGrant, NixBuildPolicy, NixBuildPolicyError, NixBuildSubmitReq};
pub use notifier::{
    AgentQuestionNotification, ApprovalNotification, ApprovalNotifier, EscalationAlert,
    EscalationChannel, HttpNtfyNotifier, HttpTieredNotifier, NtfyAuth, OpenBaoNtfySource,
    RecordingNotifier, RecordingTieredNotifier, TieredNotifier,
};
pub use openbao::{
    OpenBaoAuthLease, OpenBaoClient, OpenBaoConfig, OpenBaoError, OpenBaoHealth, SignCsrRequest,
    SignSshRequest, SignedSshCert, SignedX509Cert,
};
pub use repos::{
    DEFAULT_OPENBAO_KV_MOUNT, GitForgeProvider, ParsedRepoLocator, RepoBrokerError,
    RepoProviderStatus, RepoResolveRequest, RepoResolveResponse, list_configured_providers,
    resolve_repository_via_openbao,
};
pub use restate::{
    AwakeableState, RestateAwakeableRegistry, RestateClient, RestateWireConfig, RestateWireError,
    ScheduledTimer, format_restate_delay,
};
pub use runner_pool::{
    ClaimedWork, PendingPtyOp, PendingSteer, RunnerInfo, RunnerPool, RunnerView, RunnerWorkItem,
};
pub use tab_access::{
    ApproveTabRequestInput, CreateTabRequestInput, DEFAULT_RECONNECT_GRACE_SECS,
    DirectTabGrantInput, TabAccessRegistry, TabAccessRequestView, TabAccessStatus,
    TabDeviceEnrollment, TabShellCredentials, WithheldPermission,
};
pub use tailscale::{
    TailscaleBroker, TailscaleBrokerConfig, TailscaleBrokerError, TailscaleRevokeReport,
    TailscaleSessionLease,
};
