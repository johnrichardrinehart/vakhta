use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::str::FromStr;
use std::sync::OnceLock;

use cedar_policy::{
    Authorizer as CedarEngine, Context, Decision, Entities, Entity, EntityId, EntityTypeName,
    EntityUid, Policy, PolicyId, PolicySet, Request, RestrictedExpression,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use vakhta_core::identity::{SpiffeIdentity, SpiffePrincipal};
use vakhta_storage::pg::{
    AuthzPrincipalRecord, CedarPolicyRecord, PermissionBundleRecord, PrincipalGrantRecord,
    SessionShareRecord, TagShareRuleRecord,
};

/// Default local human principal used when running in local/non-mTLS single-user mode.
pub const DEFAULT_LOCAL_HUMAN_SPIFFE_ID: &str = "spiffe://vakhta.internal/human/local";

/// Errors produced by authorization policy parsing or evaluation.
#[derive(Debug, Error)]
pub enum AuthzError {
    #[error("invalid Cedar policy '{policy_id}': {reason}")]
    InvalidPolicy { policy_id: String, reason: String },
    #[error("authorization evaluation failed: {0}")]
    Evaluation(String),
}

/// Atomic permissions enforced by `vakhtad`.
///
/// Roles (such as `auditor` or `operator_admin`) are operator-defined bundles of these atomic
/// permissions rather than hard-coded checks. Notably, `credential:read_secret` does not exist
/// because secret readback is structurally impossible at the API boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum VakhtaAction {
    #[serde(rename = "session:create")]
    SessionCreate,
    #[serde(rename = "session:list")]
    SessionList,
    #[serde(rename = "session:read_metadata")]
    SessionReadMetadata,
    #[serde(rename = "session:read_transcript")]
    SessionReadTranscript,
    #[serde(rename = "session:steer")]
    SessionSteer,
    #[serde(rename = "session:attach_pty")]
    SessionAttachPty,
    #[serde(rename = "session:fork")]
    SessionFork,
    #[serde(rename = "session:share")]
    SessionShare,
    #[serde(rename = "session:terminate")]
    SessionTerminate,
    #[serde(rename = "session:migrate")]
    SessionMigrate,
    #[serde(rename = "session:override")]
    SessionOverride,

    #[serde(rename = "credential:create")]
    CredentialCreate,
    #[serde(rename = "credential:list")]
    CredentialList,
    #[serde(rename = "credential:read_metadata")]
    CredentialReadMetadata,
    #[serde(rename = "credential:update")]
    CredentialUpdate,
    #[serde(rename = "credential:revoke")]
    CredentialRevoke,
    #[serde(rename = "credential:delete")]
    CredentialDelete,

    #[serde(rename = "runner:view")]
    RunnerView,
    #[serde(rename = "runner:schedule")]
    RunnerSchedule,
    #[serde(rename = "runner:register")]
    RunnerRegister,
    #[serde(rename = "runner:manage")]
    RunnerManage,

    #[serde(rename = "authz:policy_read")]
    AuthzPolicyRead,
    #[serde(rename = "authz:policy_manage")]
    AuthzPolicyManage,

    #[serde(rename = "search:read")]
    SearchRead,
    #[serde(rename = "memory:read")]
    MemoryRead,
    #[serde(rename = "memory:write")]
    MemoryWrite,
}

impl VakhtaAction {
    /// Canonical colon-delimited action identifier used in Postgres grants and Cedar policies.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SessionCreate => "session:create",
            Self::SessionList => "session:list",
            Self::SessionReadMetadata => "session:read_metadata",
            Self::SessionReadTranscript => "session:read_transcript",
            Self::SessionSteer => "session:steer",
            Self::SessionAttachPty => "session:attach_pty",
            Self::SessionFork => "session:fork",
            Self::SessionShare => "session:share",
            Self::SessionTerminate => "session:terminate",
            Self::SessionMigrate => "session:migrate",
            Self::SessionOverride => "session:override",
            Self::CredentialCreate => "credential:create",
            Self::CredentialList => "credential:list",
            Self::CredentialReadMetadata => "credential:read_metadata",
            Self::CredentialUpdate => "credential:update",
            Self::CredentialRevoke => "credential:revoke",
            Self::CredentialDelete => "credential:delete",
            Self::RunnerView => "runner:view",
            Self::RunnerSchedule => "runner:schedule",
            Self::RunnerRegister => "runner:register",
            Self::RunnerManage => "runner:manage",
            Self::AuthzPolicyRead => "authz:policy_read",
            Self::AuthzPolicyManage => "authz:policy_manage",
            Self::SearchRead => "search:read",
            Self::MemoryRead => "memory:read",
            Self::MemoryWrite => "memory:write",
        }
    }

    /// Parse a canonical action string into a `VakhtaAction`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "session:create" => Some(Self::SessionCreate),
            "session:list" => Some(Self::SessionList),
            "session:read_metadata" => Some(Self::SessionReadMetadata),
            "session:read_transcript" => Some(Self::SessionReadTranscript),
            "session:steer" => Some(Self::SessionSteer),
            "session:attach_pty" => Some(Self::SessionAttachPty),
            "session:fork" => Some(Self::SessionFork),
            "session:share" => Some(Self::SessionShare),
            "session:terminate" => Some(Self::SessionTerminate),
            "session:migrate" => Some(Self::SessionMigrate),
            "session:override" => Some(Self::SessionOverride),
            "credential:create" => Some(Self::CredentialCreate),
            "credential:list" => Some(Self::CredentialList),
            "credential:read_metadata" => Some(Self::CredentialReadMetadata),
            "credential:update" => Some(Self::CredentialUpdate),
            "credential:revoke" => Some(Self::CredentialRevoke),
            "credential:delete" => Some(Self::CredentialDelete),
            "runner:view" => Some(Self::RunnerView),
            "runner:schedule" => Some(Self::RunnerSchedule),
            "runner:register" => Some(Self::RunnerRegister),
            "runner:manage" => Some(Self::RunnerManage),
            "authz:policy_read" => Some(Self::AuthzPolicyRead),
            "authz:policy_manage" => Some(Self::AuthzPolicyManage),
            "search:read" => Some(Self::SearchRead),
            "memory:read" => Some(Self::MemoryRead),
            "memory:write" => Some(Self::MemoryWrite),
            _ => None,
        }
    }
}

impl fmt::Display for VakhtaAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Authenticated caller identity passed into an `Authorizer`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthzPrincipal {
    pub spiffe_id: String,
    /// `"human"`, `"session"`, `"guest"`, or `"service"`.
    pub kind: String,
    #[serde(default)]
    pub attributes: BTreeMap<String, Value>,
}

impl AuthzPrincipal {
    /// Construct an `AuthzPrincipal` from an optional verified SPIFFE identity.
    ///
    /// When `identity` is `None` (local single-user / non-mTLS test mode), defaults to the local
    /// single-user human principal.
    #[must_use]
    pub fn from_spiffe(identity: Option<&SpiffeIdentity>) -> Self {
        match identity {
            Some(id) => {
                let kind = match &id.principal {
                    SpiffePrincipal::Human { .. } => "human",
                    SpiffePrincipal::Session { .. } => "session",
                    SpiffePrincipal::Guest { .. } => "guest",
                };
                Self {
                    spiffe_id: id.to_uri(),
                    kind: kind.to_string(),
                    attributes: BTreeMap::new(),
                }
            }
            None => Self {
                spiffe_id: DEFAULT_LOCAL_HUMAN_SPIFFE_ID.to_string(),
                kind: "human".to_string(),
                attributes: BTreeMap::new(),
            },
        }
    }
}

/// Resource target being accessed in an authorization check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuthzResource {
    Session {
        session_id: String,
        owner_spiffe_id: String,
        origin_owner_spiffe_id: String,
        host_id: String,
        halted_by_revocation: bool,
        runner_tenancy: String,
        runner_owner_spiffe_id: String,
        runner_allow_collaborators: bool,
    },
    Credential {
        credential_id: String,
        provider_name: String,
        owner_spiffe_id: String,
        scope: String,
    },
    Runner {
        host_id: String,
        owner_spiffe_id: String,
        tenancy: String,
        isolation_tier: String,
        allow_collaborators: bool,
    },
    Policy {
        target: String,
    },
    Global,
}

impl AuthzResource {
    /// Canonical selector URI used for matching resource selectors (`session:<id>`, etc.).
    #[must_use]
    pub fn resource_uid(&self) -> String {
        match self {
            Self::Session { session_id, .. } => format!("session:{session_id}"),
            Self::Credential { credential_id, .. } => format!("credential:{credential_id}"),
            Self::Runner { host_id, .. } => format!("runner:{host_id}"),
            Self::Policy { target } => format!("policy:{target}"),
            Self::Global => "global".to_string(),
        }
    }

    #[must_use]
    pub fn kind_str(&self) -> &'static str {
        match self {
            Self::Session { .. } => "session",
            Self::Credential { .. } => "credential",
            Self::Runner { .. } => "runner",
            Self::Policy { .. } => "policy",
            Self::Global => "global",
        }
    }

    #[must_use]
    pub fn owner_spiffe_id(&self) -> &str {
        match self {
            Self::Session {
                owner_spiffe_id, ..
            }
            | Self::Credential {
                owner_spiffe_id, ..
            }
            | Self::Runner {
                owner_spiffe_id, ..
            } => owner_spiffe_id.as_str(),
            Self::Policy { .. } | Self::Global => "",
        }
    }
}

/// Complete authorization request evaluated by an `Authorizer`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthzRequest {
    pub principal: AuthzPrincipal,
    pub action: VakhtaAction,
    pub resource: AuthzResource,
    pub now_ms: u64,
}

/// Structured authorization outcome returned by an `Authorizer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthzDecision {
    pub allowed: bool,
    pub reason: String,
    #[serde(default)]
    pub matched_policies: Vec<String>,
}

/// In-memory view of dynamic PostgreSQL authorization state used by `Authorizer` implementations.
#[derive(Debug, Clone, Default)]
pub struct AuthzPolicyState {
    pub principals: BTreeMap<String, AuthzPrincipalRecord>,
    pub bundles: BTreeMap<String, PermissionBundleRecord>,
    pub grants: BTreeMap<String, PrincipalGrantRecord>,
    pub cedar_policies: BTreeMap<String, CedarPolicyRecord>,
    pub session_shares: BTreeMap<String, SessionShareRecord>,
    pub tag_share_rules: BTreeMap<String, TagShareRuleRecord>,
}

impl AuthzPolicyState {
    /// Return whether any active non-revoked grant explicitly grants `authz:policy_manage`.
    #[must_use]
    pub fn has_any_policy_admin_grant(&self, now_ms: u64) -> bool {
        self.grants.values().any(|grant| {
            if grant.effect != "permit" || grant.revoked_at_ms.is_some() {
                return false;
            }
            if grant.expires_at_ms.is_some_and(|exp| exp <= now_ms) {
                return false;
            }
            if grant.action.as_deref() == Some(VakhtaAction::AuthzPolicyManage.as_str()) {
                return true;
            }
            if let Some(bundle_name) = grant.bundle_name.as_deref() {
                if let Some(bundle) = self.bundles.get(bundle_name) {
                    if bundle.effect == "permit" {
                        return bundle
                            .actions
                            .iter()
                            .any(|a| a == VakhtaAction::AuthzPolicyManage.as_str() || a == "*");
                    }
                }
            }
            false
        })
    }

    /// Find an active accepted share for `(session_id, grantee_spiffe_id)` that permits `action`.
    #[must_use]
    pub fn active_share_allowing(
        &self,
        session_id: &str,
        grantee_spiffe_id: &str,
        action: VakhtaAction,
    ) -> Option<&SessionShareRecord> {
        self.session_shares.values().find(|share| {
            share.session_id == session_id
                && share.grantee_spiffe_id == grantee_spiffe_id
                && share.status == "accepted"
                && share.revoked_at_ms.is_none()
                && share_permits_action(share, action)
        })
    }

    /// Return all active accepted collaborative shares for `session_id`.
    #[must_use]
    pub fn active_collaborative_shares(&self, session_id: &str) -> Vec<&SessionShareRecord> {
        self.session_shares
            .values()
            .filter(|share| {
                share.session_id == session_id
                    && share.mode == "collaborative"
                    && share.status == "accepted"
                    && share.revoked_at_ms.is_none()
            })
            .collect()
    }
}

/// Check whether an accepted share record grants `action`.
#[must_use]
pub fn share_permits_action(share: &SessionShareRecord, action: VakhtaAction) -> bool {
    if share.permissions.iter().any(|p| p == action.as_str()) {
        return true;
    }
    match share.mode.as_str() {
        "read_only" => matches!(
            action,
            VakhtaAction::SessionList
                | VakhtaAction::SessionReadMetadata
                | VakhtaAction::SessionReadTranscript
        ),
        "collaborative" => matches!(
            action,
            VakhtaAction::SessionList
                | VakhtaAction::SessionReadMetadata
                | VakhtaAction::SessionReadTranscript
                | VakhtaAction::SessionSteer
                | VakhtaAction::SessionAttachPty
                | VakhtaAction::SessionFork
        ),
        _ => false,
    }
}

/// Swappable authorization engine trait.
///
/// The initial implementation is `CedarAuthorizer` backed by embedded `cedar-policy` and
/// PostgreSQL state, and can be replaced with OPA, OpenFGA, or another PDP without changing
/// control-plane handlers or database schema.
pub trait Authorizer: Send + Sync {
    fn engine_name(&self) -> &'static str;

    fn authorize(
        &self,
        req: &AuthzRequest,
        state: &AuthzPolicyState,
    ) -> Result<AuthzDecision, AuthzError>;
}

/// Validate a raw Cedar policy string before storing it in PostgreSQL.
pub fn validate_cedar_policy(policy_id: &str, cedar_src: &str) -> Result<(), AuthzError> {
    Policy::parse(Some(PolicyId::new(policy_id)), cedar_src).map_err(|err| {
        AuthzError::InvalidPolicy {
            policy_id: policy_id.to_string(),
            reason: err.to_string(),
        }
    })?;
    Ok(())
}

/// In-process Rust Cedar (`cedar-policy`) authorizer backed by PostgreSQL state.
#[derive(Debug, Default)]
pub struct CedarAuthorizer {
    engine: CedarEngine,
}

impl CedarAuthorizer {
    #[must_use]
    pub fn new() -> Self {
        Self {
            engine: CedarEngine::new(),
        }
    }
}

static BUILTIN_POLICY_SET: OnceLock<PolicySet> = OnceLock::new();

fn builtin_policy_set() -> Result<&'static PolicySet, AuthzError> {
    if let Some(cached) = BUILTIN_POLICY_SET.get() {
        return Ok(cached);
    }
    let mut set = PolicySet::new();
    for (id, src) in BUILTIN_CEDAR_POLICIES {
        let pol = Policy::parse(Some(PolicyId::new(*id)), *src).map_err(|err| {
            AuthzError::InvalidPolicy {
                policy_id: (*id).to_string(),
                reason: err.to_string(),
            }
        })?;
        set.add(pol)
            .map_err(|err| AuthzError::Evaluation(err.to_string()))?;
    }
    let _ = BUILTIN_POLICY_SET.set(set);
    Ok(BUILTIN_POLICY_SET
        .get()
        .expect("builtin policy set initialized"))
}

impl Authorizer for CedarAuthorizer {
    fn engine_name(&self) -> &'static str {
        "cedar"
    }

    fn authorize(
        &self,
        req: &AuthzRequest,
        state: &AuthzPolicyState,
    ) -> Result<AuthzDecision, AuthzError> {
        // 1. Built-in structural forbids and base ownership / accepted-share policies (parsed once).
        let mut policy_set = builtin_policy_set()?.clone();

        // 2. Synthesize Cedar policies from active Postgres atomic grants & operator bundles.
        for grant in state.grants.values() {
            if grant.revoked_at_ms.is_some() {
                continue;
            }
            if grant.expires_at_ms.is_some_and(|exp| exp <= req.now_ms) {
                continue;
            }
            let mut actions: BTreeSet<String> = BTreeSet::new();
            let mut effective_effect = grant.effect.as_str();
            let mut effective_selector = grant.resource_selector.as_str();

            if let Some(action) = grant.action.as_deref() {
                actions.insert(action.to_string());
            }
            if let Some(bundle_name) = grant.bundle_name.as_deref() {
                if let Some(bundle) = state.bundles.get(bundle_name) {
                    for act in &bundle.actions {
                        actions.insert(act.clone());
                    }
                    if effective_selector == "*" && bundle.resource_selector != "*" {
                        effective_selector = bundle.resource_selector.as_str();
                    }
                    if bundle.effect == "forbid" {
                        effective_effect = "forbid";
                    }
                }
            }

            if actions.is_empty() {
                continue;
            }
            if !selector_matches_resource(effective_selector, &req.resource) {
                continue;
            }

            let cedar_effect = if effective_effect == "forbid" {
                "forbid"
            } else {
                "permit"
            };
            let principal_escaped = escape_cedar_str(&grant.principal_spiffe_id);
            let resource_uid = escape_cedar_str(&req.resource.resource_uid());

            let action_clause = if actions.contains("*") {
                "action".to_string()
            } else {
                let list = actions
                    .iter()
                    .map(|a| format!("Action::\"{}\"", escape_cedar_str(a)))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("action in [{list}]")
            };

            let src = format!(
                "{cedar_effect}(principal == User::\"{principal_escaped}\", {action_clause}, resource == Resource::\"{resource_uid}\");"
            );
            let pid = format!("grant:{}", grant.grant_id);
            let pol = Policy::parse(Some(PolicyId::new(&pid)), &src).map_err(|err| {
                AuthzError::InvalidPolicy {
                    policy_id: pid.clone(),
                    reason: err.to_string(),
                }
            })?;
            policy_set
                .add(pol)
                .map_err(|err| AuthzError::Evaluation(err.to_string()))?;
        }

        // 3. Add raw operator Cedar policies stored in Postgres `authz_cedar_policies`.
        for rec in state.cedar_policies.values() {
            if !rec.enabled {
                continue;
            }
            let pid = format!("policy:{}", rec.policy_id);
            let pol = Policy::parse(Some(PolicyId::new(&pid)), &rec.cedar_src).map_err(|err| {
                AuthzError::InvalidPolicy {
                    policy_id: rec.policy_id.clone(),
                    reason: err.to_string(),
                }
            })?;
            policy_set
                .add(pol)
                .map_err(|err| AuthzError::Evaluation(err.to_string()))?;
        }

        // 4. Construct Cedar Principal, Action, Resource entities and evaluation Context.
        let principal_uid = make_uid("User", &req.principal.spiffe_id)?;
        let action_uid = make_uid("Action", req.action.as_str())?;
        let resource_uid_str = req.resource.resource_uid();
        let resource_uid = make_uid("Resource", &resource_uid_str)?;

        let is_bootstrap_admin =
            req.principal.kind == "human" && !state.has_any_policy_admin_grant(req.now_ms);
        let mut principal_attrs: HashMap<String, RestrictedExpression> = HashMap::new();
        principal_attrs.insert(
            "spiffe_id".to_string(),
            RestrictedExpression::new_string(req.principal.spiffe_id.clone()),
        );
        principal_attrs.insert(
            "kind".to_string(),
            RestrictedExpression::new_string(req.principal.kind.clone()),
        );
        principal_attrs.insert(
            "is_human".to_string(),
            RestrictedExpression::new_bool(req.principal.kind == "human"),
        );
        principal_attrs.insert(
            "is_session".to_string(),
            RestrictedExpression::new_bool(req.principal.kind == "session"),
        );
        principal_attrs.insert(
            "is_guest".to_string(),
            RestrictedExpression::new_bool(req.principal.kind == "guest"),
        );
        principal_attrs.insert(
            "step_up_verified".to_string(),
            RestrictedExpression::new_bool(
                req.principal
                    .attributes
                    .get("step_up_verified")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            ),
        );
        principal_attrs.insert(
            "is_bootstrap_admin".to_string(),
            RestrictedExpression::new_bool(is_bootstrap_admin),
        );
        principal_attrs.insert(
            "is_single_user_mode".to_string(),
            RestrictedExpression::new_bool(!state.has_any_policy_admin_grant(req.now_ms)),
        );

        // Merge registered principal attributes from Postgres `authz_principals`.
        if let Some(rec) = state.principals.get(&req.principal.spiffe_id) {
            for (k, v) in &rec.attributes {
                if let Some(expr) = json_value_to_cedar_expr(v) {
                    principal_attrs.entry(k.clone()).or_insert(expr);
                }
            }
        }
        for (k, v) in &req.principal.attributes {
            if let Some(expr) = json_value_to_cedar_expr(v) {
                principal_attrs.insert(k.clone(), expr);
            }
        }

        let mut resource_attrs: HashMap<String, RestrictedExpression> = HashMap::new();
        resource_attrs.insert(
            "kind".to_string(),
            RestrictedExpression::new_string(req.resource.kind_str().to_string()),
        );
        resource_attrs.insert(
            "uid".to_string(),
            RestrictedExpression::new_string(resource_uid_str),
        );
        resource_attrs.insert(
            "owner_spiffe_id".to_string(),
            RestrictedExpression::new_string(req.resource.owner_spiffe_id().to_string()),
        );

        let mut is_origin_owner = false;
        let mut has_active_share = false;
        let mut share_allows_action = false;

        match &req.resource {
            AuthzResource::Session {
                session_id,
                owner_spiffe_id,
                origin_owner_spiffe_id,
                host_id,
                halted_by_revocation,
                runner_tenancy,
                runner_owner_spiffe_id,
                runner_allow_collaborators,
            } => {
                let effective_origin = if !origin_owner_spiffe_id.is_empty() {
                    origin_owner_spiffe_id.as_str()
                } else {
                    owner_spiffe_id.as_str()
                };
                is_origin_owner =
                    !effective_origin.is_empty() && effective_origin == req.principal.spiffe_id;
                if state
                    .active_share_allowing(session_id, &req.principal.spiffe_id, req.action)
                    .is_some()
                {
                    has_active_share = true;
                    share_allows_action = true;
                }
                resource_attrs.insert(
                    "session_id".to_string(),
                    RestrictedExpression::new_string(session_id.clone()),
                );
                resource_attrs.insert(
                    "origin_owner_spiffe_id".to_string(),
                    RestrictedExpression::new_string(effective_origin.to_string()),
                );
                resource_attrs.insert(
                    "host_id".to_string(),
                    RestrictedExpression::new_string(host_id.clone()),
                );
                resource_attrs.insert(
                    "halted_by_revocation".to_string(),
                    RestrictedExpression::new_bool(*halted_by_revocation),
                );
                resource_attrs.insert(
                    "runner_tenancy".to_string(),
                    RestrictedExpression::new_string(runner_tenancy.clone()),
                );
                resource_attrs.insert(
                    "runner_owner_spiffe_id".to_string(),
                    RestrictedExpression::new_string(runner_owner_spiffe_id.clone()),
                );
                resource_attrs.insert(
                    "runner_allow_collaborators".to_string(),
                    RestrictedExpression::new_bool(*runner_allow_collaborators),
                );
            }
            AuthzResource::Credential {
                credential_id,
                provider_name,
                scope,
                ..
            } => {
                resource_attrs.insert(
                    "credential_id".to_string(),
                    RestrictedExpression::new_string(credential_id.clone()),
                );
                resource_attrs.insert(
                    "provider_name".to_string(),
                    RestrictedExpression::new_string(provider_name.clone()),
                );
                resource_attrs.insert(
                    "scope".to_string(),
                    RestrictedExpression::new_string(scope.clone()),
                );
            }
            AuthzResource::Runner {
                host_id,
                tenancy,
                isolation_tier,
                allow_collaborators,
                ..
            } => {
                resource_attrs.insert(
                    "host_id".to_string(),
                    RestrictedExpression::new_string(host_id.clone()),
                );
                resource_attrs.insert(
                    "tenancy".to_string(),
                    RestrictedExpression::new_string(tenancy.clone()),
                );
                resource_attrs.insert(
                    "isolation_tier".to_string(),
                    RestrictedExpression::new_string(isolation_tier.clone()),
                );
                resource_attrs.insert(
                    "allow_collaborators".to_string(),
                    RestrictedExpression::new_bool(*allow_collaborators),
                );
            }
            AuthzResource::Policy { target } => {
                resource_attrs.insert(
                    "target".to_string(),
                    RestrictedExpression::new_string(target.clone()),
                );
            }
            AuthzResource::Global => {}
        }

        let owner_str = req.resource.owner_spiffe_id();
        let is_owner = !owner_str.is_empty() && owner_str == req.principal.spiffe_id;
        let is_legacy_unowned = owner_str.is_empty() && req.principal.kind == "human";

        let principal_entity = Entity::new(principal_uid.clone(), principal_attrs, HashSet::new())
            .map_err(|err| AuthzError::Evaluation(err.to_string()))?;
        let resource_entity = Entity::new(resource_uid.clone(), resource_attrs, HashSet::new())
            .map_err(|err| AuthzError::Evaluation(err.to_string()))?;
        let entities = Entities::from_entities([principal_entity, resource_entity], None)
            .map_err(|err| AuthzError::Evaluation(err.to_string()))?;

        let context = Context::from_pairs([
            (
                "is_owner".to_string(),
                RestrictedExpression::new_bool(is_owner),
            ),
            (
                "is_origin_owner".to_string(),
                RestrictedExpression::new_bool(is_origin_owner),
            ),
            (
                "is_legacy_unowned".to_string(),
                RestrictedExpression::new_bool(is_legacy_unowned),
            ),
            (
                "has_active_share".to_string(),
                RestrictedExpression::new_bool(has_active_share),
            ),
            (
                "share_allows_action".to_string(),
                RestrictedExpression::new_bool(share_allows_action),
            ),
        ])
        .map_err(|err| AuthzError::Evaluation(err.to_string()))?;

        let cedar_req = Request::new(principal_uid, action_uid, resource_uid, context, None)
            .map_err(|err| AuthzError::Evaluation(err.to_string()))?;

        let response = self
            .engine
            .is_authorized(&cedar_req, &policy_set, &entities);
        let allowed = response.decision() == Decision::Allow;
        let matched_policies: Vec<String> = response
            .diagnostics()
            .reason()
            .map(ToString::to_string)
            .collect();
        let reason = if allowed {
            format!("allowed by {:?}", matched_policies)
        } else {
            let errs: Vec<String> = response
                .diagnostics()
                .errors()
                .map(ToString::to_string)
                .collect();
            if !matched_policies.is_empty() {
                format!("explicitly forbidden by {:?}", matched_policies)
            } else if !errs.is_empty() {
                format!("denied (policy errors: {})", errs.join("; "))
            } else {
                format!(
                    "denied: principal '{}' lacks '{}' on '{}'",
                    req.principal.spiffe_id,
                    req.action.as_str(),
                    req.resource.resource_uid()
                )
            }
        };

        Ok(AuthzDecision {
            allowed,
            reason,
            matched_policies,
        })
    }
}

/// Built-in base Cedar policies covering structural forbids, ownership, accepted shares,
/// runner isolation, and single-user/bootstrap operation.
const BUILTIN_CEDAR_POLICIES: &[(&str, &str)] = &[
    // Structural forbid: halted forks cannot be steered, attached, or re-forked.
    (
        "builtin:forbid-halted-session-mutation",
        r#"forbid(
            principal,
            action in [Action::"session:steer", Action::"session:attach_pty", Action::"session:fork"],
            resource
        ) when {
            resource.kind == "session" && resource.halted_by_revocation == true
        };"#,
    ),
    // Structural forbid: personal laptop runners only run sessions owned by the runner owner.
    (
        "builtin:forbid-personal-runner-foreign-schedule",
        r#"forbid(
            principal,
            action == Action::"runner:schedule",
            resource
        ) when {
            resource.kind == "runner"
            && resource.tenancy == "personal"
            && resource.owner_spiffe_id != ""
            && principal.spiffe_id != resource.owner_spiffe_id
        };"#,
    ),
    // Structural forbid: external collaborators cannot steer/PTY a session on a personal laptop
    // runner unless the runner owner explicitly opted in (`allow_collaborators == true`).
    (
        "builtin:forbid-personal-runner-collaborator-exec",
        r#"forbid(
            principal,
            action in [Action::"session:steer", Action::"session:attach_pty"],
            resource
        ) when {
            resource.kind == "session"
            && resource.runner_tenancy == "personal"
            && resource.runner_owner_spiffe_id != ""
            && principal.spiffe_id != resource.runner_owner_spiffe_id
            && resource.runner_allow_collaborators == false
        };"#,
    ),
    // Human principals may create their own sessions/credentials, register runners, and view
    // filtered lists/search (items themselves are individually authorized).
    (
        "builtin:permit-human-self-service",
        r#"permit(
            principal,
            action in [
                Action::"session:create",
                Action::"credential:create",
                Action::"runner:register",
                Action::"search:read",
                Action::"memory:read",
                Action::"memory:write"
            ],
            resource
        ) when {
            principal.is_human == true
        };"#,
    ),
    // Session owner (or legacy unowned single-user session) has full control over their session.
    (
        "builtin:permit-session-owner",
        r#"permit(
            principal,
            action in [
                Action::"session:list",
                Action::"session:read_metadata",
                Action::"session:read_transcript",
                Action::"session:steer",
                Action::"session:attach_pty",
                Action::"session:fork",
                Action::"session:share",
                Action::"session:terminate",
                Action::"session:migrate",
                Action::"session:override"
            ],
            resource
        ) when {
            resource.kind == "session" && (context.is_owner == true || context.is_legacy_unowned == true)
        };"#,
    ),
    // Origin owner retains visibility and termination governance over forks derived from their session.
    (
        "builtin:permit-session-origin-owner-governance",
        r#"permit(
            principal,
            action in [Action::"session:list", Action::"session:read_metadata", Action::"session:terminate"],
            resource
        ) when {
            resource.kind == "session" && context.is_origin_owner == true
        };"#,
    ),
    // Accepted session shares grant only the explicitly permitted actions on that session.
    (
        "builtin:permit-accepted-session-share",
        r#"permit(
            principal,
            action in [
                Action::"session:list",
                Action::"session:read_metadata",
                Action::"session:read_transcript",
                Action::"session:steer",
                Action::"session:attach_pty",
                Action::"session:fork"
            ],
            resource
        ) when {
            resource.kind == "session"
            && context.has_active_share == true
            && context.share_allows_action == true
        };"#,
    ),
    // Credential owner (or legacy unowned single-user credential) can manage their own credentials.
    (
        "builtin:permit-credential-owner",
        r#"permit(
            principal,
            action in [
                Action::"credential:list",
                Action::"credential:read_metadata",
                Action::"credential:update",
                Action::"credential:revoke",
                Action::"credential:delete"
            ],
            resource
        ) when {
            resource.kind == "credential"
            && (context.is_owner == true || context.is_legacy_unowned == true)
        };"#,
    ),
    // Fleet runners are visible and schedulable by humans; personal runners only by their owner.
    (
        "builtin:permit-runner-access",
        r#"permit(
            principal,
            action in [Action::"runner:view", Action::"runner:schedule"],
            resource
        ) when {
            resource.kind == "runner"
            && principal.is_human == true
            && (resource.tenancy == "fleet" || context.is_owner == true || context.is_legacy_unowned == true)
        };"#,
    ),
    // Runner owner can manage their own personal runner.
    (
        "builtin:permit-runner-owner-manage",
        r#"permit(
            principal,
            action == Action::"runner:manage",
            resource
        ) when {
            resource.kind == "runner" && context.is_owner == true
        };"#,
    ),
    // Workload session/runner SPIFFE principals may perform operational session & runner calls.
    (
        "builtin:permit-workload-session-principal",
        r#"permit(
            principal,
            action in [
                Action::"session:read_metadata",
                Action::"session:read_transcript",
                Action::"session:steer",
                Action::"session:attach_pty",
                Action::"runner:register",
                Action::"runner:view",
                Action::"memory:read",
                Action::"memory:write"
            ],
            resource
        ) when {
            principal.is_session == true
        };"#,
    ),
    // Guest principals may observe single-user/local sessions and runners read-only. Once
    // corporate multi-user policy administration is enabled (`is_single_user_mode == false`),
    // guests only see sessions explicitly shared or granted to them.
    (
        "builtin:permit-guest-local-observe",
        r#"permit(
            principal,
            action in [
                Action::"session:list",
                Action::"session:read_metadata",
                Action::"session:read_transcript",
                Action::"runner:view"
            ],
            resource
        ) when {
            principal.is_guest == true
            && (resource.kind == "session" || resource.kind == "runner")
            && (
                principal.is_single_user_mode == true
                || resource.owner_spiffe_id == ""
                || resource.owner_spiffe_id == "spiffe://vakhta.internal/human/local"
            )
        };"#,
    ),
    // Guest principals that passed human-verified step-up authentication are permitted the
    // stepped-up session action (still subject to all structural forbid rules).
    (
        "builtin:permit-guest-stepup-verified",
        r#"permit(
            principal,
            action in [
                Action::"session:steer",
                Action::"session:attach_pty",
                Action::"session:terminate",
                Action::"session:read_transcript"
            ],
            resource
        ) when {
            principal.is_guest == true && principal.step_up_verified == true
        };"#,
    ),
    // Initial single-user / bootstrap administration before explicit policy admins are configured.
    (
        "builtin:permit-bootstrap-policy-admin",
        r#"permit(
            principal,
            action in [Action::"authz:policy_read", Action::"authz:policy_manage"],
            resource
        ) when {
            principal.is_bootstrap_admin == true
        };"#,
    ),
];

fn make_uid(entity_type: &str, id: &str) -> Result<EntityUid, AuthzError> {
    let type_name = EntityTypeName::from_str(entity_type)
        .map_err(|err| AuthzError::Evaluation(err.to_string()))?;
    let entity_id =
        EntityId::from_str(id).map_err(|err| AuthzError::Evaluation(err.to_string()))?;
    Ok(EntityUid::from_type_name_and_id(type_name, entity_id))
}

fn escape_cedar_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn json_value_to_cedar_expr(val: &Value) -> Option<RestrictedExpression> {
    match val {
        Value::Bool(b) => Some(RestrictedExpression::new_bool(*b)),
        Value::Number(n) => n.as_i64().map(RestrictedExpression::new_long),
        Value::String(s) => Some(RestrictedExpression::new_string(s.clone())),
        _ => None,
    }
}

fn selector_matches_resource(selector: &str, resource: &AuthzResource) -> bool {
    let sel = selector.trim();
    if sel.is_empty() || sel == "*" {
        return true;
    }
    let uid = resource.resource_uid();
    if sel == uid {
        return true;
    }
    if let Some(prefix) = sel.strip_suffix('*') {
        return uid.starts_with(prefix);
    }
    if sel == resource.kind_str() {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn human(name: &str) -> AuthzPrincipal {
        AuthzPrincipal {
            spiffe_id: format!("spiffe://corp.example/human/{name}"),
            kind: "human".to_string(),
            attributes: BTreeMap::new(),
        }
    }

    fn session_resource(sid: &str, owner: &str, origin_owner: &str, halted: bool) -> AuthzResource {
        AuthzResource::Session {
            session_id: sid.to_string(),
            owner_spiffe_id: format!("spiffe://corp.example/human/{owner}"),
            origin_owner_spiffe_id: format!("spiffe://corp.example/human/{origin_owner}"),
            host_id: "fleet-1".to_string(),
            halted_by_revocation: halted,
            runner_tenancy: "fleet".to_string(),
            runner_owner_spiffe_id: String::new(),
            runner_allow_collaborators: true,
        }
    }

    #[test]
    fn cedar_isolates_employees_and_supports_operator_defined_bundles() {
        let authz = CedarAuthorizer::new();
        let mut state = AuthzPolicyState::default();

        let alice = human("alice");
        let bob = human("bob");
        let admin = human("admin");
        let alice_sess = session_resource("sess-a", "alice", "alice", false);

        // Alice can read & steer her own session.
        assert!(
            authz
                .authorize(
                    &AuthzRequest {
                        principal: alice.clone(),
                        action: VakhtaAction::SessionSteer,
                        resource: alice_sess.clone(),
                        now_ms: 1_000,
                    },
                    &state
                )
                .expect("eval")
                .allowed
        );

        // Bob cannot see Alice's session.
        assert!(
            !authz
                .authorize(
                    &AuthzRequest {
                        principal: bob.clone(),
                        action: VakhtaAction::SessionReadMetadata,
                        resource: alice_sess.clone(),
                        now_ms: 1_000,
                    },
                    &state
                )
                .expect("eval")
                .allowed
        );

        // Operator defines an `operator_admin` bundle with metadata + kill + cred revoke (NO transcript/steer).
        state.bundles.insert(
            "operator_admin".to_string(),
            PermissionBundleRecord {
                name: "operator_admin".to_string(),
                description: "Fleet visibility without private transcripts".to_string(),
                actions: vec![
                    "session:list".to_string(),
                    "session:read_metadata".to_string(),
                    "session:terminate".to_string(),
                    "credential:read_metadata".to_string(),
                    "credential:revoke".to_string(),
                ],
                resource_selector: "*".to_string(),
                effect: "permit".to_string(),
                created_at_ms: 1_000,
                updated_at_ms: 1_000,
            },
        );
        state.grants.insert(
            "g-admin".to_string(),
            PrincipalGrantRecord {
                grant_id: "g-admin".to_string(),
                principal_spiffe_id: admin.spiffe_id.clone(),
                action: None,
                bundle_name: Some("operator_admin".to_string()),
                resource_selector: "*".to_string(),
                effect: "permit".to_string(),
                conditions: serde_json::json!({}),
                granted_by: alice.spiffe_id.clone(),
                expires_at_ms: None,
                revoked_at_ms: None,
                created_at_ms: 1_000,
            },
        );

        assert!(
            authz
                .authorize(
                    &AuthzRequest {
                        principal: admin.clone(),
                        action: VakhtaAction::SessionReadMetadata,
                        resource: alice_sess.clone(),
                        now_ms: 1_000,
                    },
                    &state
                )
                .expect("eval")
                .allowed
        );
        assert!(
            !authz
                .authorize(
                    &AuthzRequest {
                        principal: admin.clone(),
                        action: VakhtaAction::SessionReadTranscript,
                        resource: alice_sess.clone(),
                        now_ms: 1_000,
                    },
                    &state
                )
                .expect("eval")
                .allowed
        );
        assert!(
            !authz
                .authorize(
                    &AuthzRequest {
                        principal: admin,
                        action: VakhtaAction::SessionSteer,
                        resource: alice_sess,
                        now_ms: 1_000,
                    },
                    &state
                )
                .expect("eval")
                .allowed
        );
    }

    #[test]
    fn cedar_enforces_halted_fork_forbid_and_personal_runner_isolation() {
        let authz = CedarAuthorizer::new();
        let state = AuthzPolicyState::default();

        let alice = human("alice");
        let bob = human("bob");

        // Even Bob (owner of halted fork) is structurally forbidden from steering a halted fork.
        let halted_fork = session_resource("sess-fork", "bob", "alice", true);
        assert!(
            !authz
                .authorize(
                    &AuthzRequest {
                        principal: bob.clone(),
                        action: VakhtaAction::SessionSteer,
                        resource: halted_fork,
                        now_ms: 1_000,
                    },
                    &state
                )
                .expect("eval")
                .allowed
        );

        // Personal laptop runner owned by Alice blocks Bob from scheduling.
        let alice_laptop = AuthzResource::Runner {
            host_id: "alice-laptop".to_string(),
            owner_spiffe_id: alice.spiffe_id.clone(),
            tenancy: "personal".to_string(),
            isolation_tier: "host_process".to_string(),
            allow_collaborators: false,
        };
        assert!(
            authz
                .authorize(
                    &AuthzRequest {
                        principal: alice,
                        action: VakhtaAction::RunnerSchedule,
                        resource: alice_laptop.clone(),
                        now_ms: 1_000,
                    },
                    &state
                )
                .expect("eval")
                .allowed
        );
        assert!(
            !authz
                .authorize(
                    &AuthzRequest {
                        principal: bob,
                        action: VakhtaAction::RunnerSchedule,
                        resource: alice_laptop,
                        now_ms: 1_000,
                    },
                    &state
                )
                .expect("eval")
                .allowed
        );
    }
}
