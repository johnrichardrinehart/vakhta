use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read as _;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use vakhta_core::now_ms;

use crate::authz::VakhtaAction;
use crate::nebula_ca::TabNebulaPeerBundle;

/// Default lifetime for an unanswered knock request before default-deny expiry (5 minutes).
pub const DEFAULT_KNOCK_TTL_MS: u64 = 5 * 60 * 1000;

/// Default lifetime for an approved ephemeral tab grant (15 minutes).
pub const DEFAULT_TAB_GRANT_TTL_SECS: u64 = 15 * 60;

/// Hard upper bound for an ephemeral tab grant lifetime (60 minutes).
pub const MAX_TAB_GRANT_TTL_SECS: u64 = 60 * 60;

/// Minimum grant lifetime (60 seconds).
pub const MIN_TAB_GRANT_TTL_SECS: u64 = 60;

/// Default reconnect grace period for unexpected WebSocket drops (30 seconds).
pub const DEFAULT_RECONNECT_GRACE_SECS: u64 = 30;

/// Hard upper bound for reconnect grace period (5 minutes).
pub const MAX_RECONNECT_GRACE_SECS: u64 = 300;

/// Crockford Base32 alphabet without confusing characters (`I`, `L`, `O`, `U`).
const SAS_ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Default read-only privileges requested when a visitor does not customize privileges.
pub const DEFAULT_READ_ONLY_PERMISSIONS: &[&str] = &[
    "session:list",
    "session:read_metadata",
    "session:read_transcript",
    "runner:view",
    "search:read",
];

/// Privileges that are NEVER delegatable to ephemeral browser tabs.
const NON_DELEGATABLE_PERMISSIONS: &[&str] = &[
    "credential:create",
    "credential:list",
    "credential:read_metadata",
    "credential:update",
    "credential:revoke",
    "credential:delete",
    "authz:policy_read",
    "authz:policy_manage",
    "runner:register",
    "runner:manage",
];

static TAB_REQ_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TabAccessStatus {
    Pending,
    Approved,
    Denied,
    Expired,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithheldPermission {
    pub permission: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabAuditEntry {
    pub timestamp_ms: u64,
    pub action: String,
    pub resource: String,
    pub allowed: bool,
}

/// Optional hardware key enrollment proposal attached to a tabnet knock request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabDeviceEnrollment {
    pub label: String,
    pub key_kind: String,
    #[serde(default = "default_enrollment_algorithm")]
    pub algorithm: String,
    pub public_key_pem: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<serde_json::Value>,
}

fn default_enrollment_algorithm() -> String {
    "ecdsa_p256_sha256".to_string()
}

/// Public/operator view of a tabnet knock request and its grant state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabAccessRequestView {
    pub request_id: String,
    pub sas_code: String,
    pub requester_name: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    pub requested_permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_session_ids: Option<Vec<String>>,
    pub requested_ttl_secs: u64,
    pub reconnect_grace_secs: u64,
    pub status: TabAccessStatus,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denied_reason: Option<String>,
    #[serde(default)]
    pub granted_permissions: Vec<String>,
    #[serde(default)]
    pub withheld_permissions: Vec<WithheldPermission>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partial_grant_warning: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub granted_session_ids: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_spiffe_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_enrollment: Option<TabDeviceEnrollment>,
}

/// Secret credentials returned to the approved client (browser `unkernel` or Android app)
/// upon presenting a valid `grant_token`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TabShellCredentials {
    pub request: TabAccessRequestView,
    pub spiffe_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key_pem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_plane_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nebula: Option<TabNebulaPeerBundle>,
}

#[derive(Debug, Clone)]
struct TabAccessRecord {
    view: TabAccessRequestView,
    claim_secret: String,
    grant_token: Option<String>,
    ca_cert_pem: Option<String>,
    client_cert_pem: Option<String>,
    client_key_pem: Option<String>,
    control_plane_url: Option<String>,
    nebula: Option<TabNebulaPeerBundle>,
    audit_log: Vec<TabAuditEntry>,
}

#[derive(Debug, Clone)]
pub struct CreateTabRequestInput {
    pub requester_name: String,
    pub reason: String,
    pub client_ip: Option<String>,
    pub user_agent: Option<String>,
    pub requested_permissions: Vec<String>,
    pub requested_session_ids: Option<Vec<String>>,
    pub requested_ttl_secs: Option<u64>,
    pub device_enrollment: Option<TabDeviceEnrollment>,
}

#[derive(Debug, Clone)]
pub struct DirectTabGrantInput {
    pub requester_name: String,
    pub reason: String,
    pub approver_spiffe_id: String,
    pub client_ip: Option<String>,
    pub user_agent: Option<String>,
    pub requested_permissions: Vec<String>,
    pub allowed_device_permissions: Vec<String>,
    pub session_ids: Option<Vec<String>>,
    pub ttl_secs: u64,
    pub reconnect_grace_secs: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct ApproveTabRequestInput {
    pub approver_spiffe_id: String,
    pub read_only: bool,
    pub narrow_permissions: Option<Vec<String>>,
    pub deny_permissions: Vec<String>,
    pub session_ids: Option<Vec<String>>,
    pub ttl_secs: Option<u64>,
    pub reconnect_grace_secs: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct TabStatusEvent {
    pub view: TabAccessRequestView,
    pub grant_token: Option<String>,
}

/// Active grant check result for an ephemeral `spiffe://.../guest/tab-<id>` principal.
#[derive(Debug, Clone)]
pub struct ActiveTabGrant {
    pub request_id: String,
    pub approver_spiffe_id: String,
    pub granted_permissions: BTreeSet<String>,
    pub granted_session_ids: Option<BTreeSet<String>>,
    pub expires_at_ms: u64,
}

/// In-memory registry of ephemeral tabnet access knock requests, approvals, and live grants.
pub struct TabAccessRegistry {
    records: RwLock<BTreeMap<String, TabAccessRecord>>,
    by_spiffe: RwLock<BTreeMap<String, String>>,
    streams: RwLock<BTreeMap<String, broadcast::Sender<TabStatusEvent>>>,
    default_reconnect_grace_secs: u64,
    trust_domain: String,
}

impl TabAccessRegistry {
    #[must_use]
    pub fn new(trust_domain: impl Into<String>, default_reconnect_grace_secs: u64) -> Self {
        Self {
            records: RwLock::new(BTreeMap::new()),
            by_spiffe: RwLock::new(BTreeMap::new()),
            streams: RwLock::new(BTreeMap::new()),
            default_reconnect_grace_secs: default_reconnect_grace_secs
                .min(MAX_RECONNECT_GRACE_SECS),
            trust_domain: trust_domain.into(),
        }
    }

    #[must_use]
    pub fn default_reconnect_grace_secs(&self) -> u64 {
        self.default_reconnect_grace_secs
    }

    /// Create a new pending knock request, returning `(view, claim_secret)`.
    pub fn create_request(
        &self,
        input: CreateTabRequestInput,
        current_ms: u64,
    ) -> Result<(TabAccessRequestView, String), String> {
        let requester_name = input.requester_name.trim().to_string();
        if requester_name.is_empty() {
            return Err("requester_name must not be empty".to_string());
        }
        if requester_name.len() > 80 {
            return Err("requester_name must be 80 characters or fewer".to_string());
        }

        let requested_permissions = normalize_requested_permissions(input.requested_permissions)?;
        let requested_session_ids = input
            .requested_session_ids
            .map(|ids| {
                ids.into_iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            })
            .filter(|ids| !ids.is_empty());

        let requested_ttl_secs = input
            .requested_ttl_secs
            .unwrap_or(DEFAULT_TAB_GRANT_TTL_SECS)
            .clamp(MIN_TAB_GRANT_TTL_SECS, MAX_TAB_GRANT_TTL_SECS);

        let seq = TAB_REQ_COUNTER.fetch_add(1, Ordering::Relaxed);
        let request_id = format!("tab-{seq:06}");
        let sas_code = generate_sas_code();
        let claim_secret = random_hex(24);

        let view = TabAccessRequestView {
            request_id: request_id.clone(),
            sas_code,
            requester_name,
            reason: input.reason.trim().chars().take(400).collect(),
            client_ip: input.client_ip.filter(|s| !s.trim().is_empty()),
            user_agent: input
                .user_agent
                .map(|s| s.trim().chars().take(200).collect())
                .filter(|s: &String| !s.is_empty()),
            requested_permissions,
            requested_session_ids,
            requested_ttl_secs,
            reconnect_grace_secs: self.default_reconnect_grace_secs,
            status: TabAccessStatus::Pending,
            created_at_ms: current_ms,
            expires_at_ms: current_ms.saturating_add(DEFAULT_KNOCK_TTL_MS),
            approved_by: None,
            denied_reason: None,
            granted_permissions: Vec::new(),
            withheld_permissions: Vec::new(),
            partial_grant_warning: None,
            granted_session_ids: None,
            grant_expires_at_ms: None,
            grant_spiffe_id: None,
            device_enrollment: input.device_enrollment,
        };

        let record = TabAccessRecord {
            view: view.clone(),
            claim_secret: claim_secret.clone(),
            grant_token: None,
            ca_cert_pem: None,
            client_cert_pem: None,
            client_key_pem: None,
            control_plane_url: None,
            nebula: None,
            audit_log: Vec::new(),
        };

        self.records
            .write()
            .expect("tab_access lock poisoned")
            .insert(request_id.clone(), record);
        self.publish_event(
            &request_id,
            TabStatusEvent {
                view: view.clone(),
                grant_token: None,
            },
        );
        Ok((view, claim_secret))
    }

    /// Subscribe to live status updates for a pending or active request.
    pub fn subscribe(&self, request_id: &str) -> broadcast::Receiver<TabStatusEvent> {
        let mut streams = self.streams.write().expect("tab_access streams poisoned");
        streams
            .entry(request_id.to_string())
            .or_insert_with(|| broadcast::channel(32).0)
            .subscribe()
    }

    fn publish_event(&self, request_id: &str, event: TabStatusEvent) {
        let mut streams = self.streams.write().expect("tab_access streams poisoned");
        let tx = streams
            .entry(request_id.to_string())
            .or_insert_with(|| broadcast::channel(32).0);
        let _ = tx.send(event);
    }

    /// Expire stale pending requests and expired grants, then list all views (newest first).
    pub fn list_requests(&self, current_ms: u64) -> Vec<TabAccessRequestView> {
        let mut guard = self.records.write().expect("tab_access lock poisoned");
        for rec in guard.values_mut() {
            refresh_expiry(rec, current_ms);
        }
        let mut out: Vec<TabAccessRequestView> = guard.values().map(|r| r.view.clone()).collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.created_at_ms));
        out
    }

    /// Fetch a single request view; includes `grant_token` only when `claim_secret` matches.
    pub fn get_request(
        &self,
        request_id: &str,
        claim_secret: Option<&str>,
        current_ms: u64,
    ) -> Option<(TabAccessRequestView, Option<String>)> {
        let mut guard = self.records.write().expect("tab_access lock poisoned");
        let rec = guard.get_mut(request_id)?;
        refresh_expiry(rec, current_ms);
        let token = match claim_secret {
            Some(secret)
                if constant_time_eq(secret.as_bytes(), rec.claim_secret.as_bytes())
                    && rec.view.status == TabAccessStatus::Approved =>
            {
                rec.grant_token.clone()
            }
            _ => None,
        };
        Some((rec.view.clone(), token))
    }

    /// Validate that `claim_secret` matches the given request ID.
    pub fn verify_claim_secret(&self, request_id: &str, claim_secret: &str) -> bool {
        let guard = self.records.read().expect("tab_access lock poisoned");
        guard.get(request_id).is_some_and(|rec| {
            constant_time_eq(claim_secret.as_bytes(), rec.claim_secret.as_bytes())
        })
    }

    /// Validate that `grant_token` or `claim_secret` matches the given request ID.
    pub fn verify_claim_or_grant_secret(&self, request_id: &str, secret: &str) -> bool {
        let guard = self.records.read().expect("tab_access lock poisoned");
        guard.get(request_id).is_some_and(|rec| {
            constant_time_eq(secret.as_bytes(), rec.claim_secret.as_bytes())
                || rec
                    .grant_token
                    .as_deref()
                    .is_some_and(|tok| constant_time_eq(secret.as_bytes(), tok.as_bytes()))
        })
    }

    /// Approve a pending request, attenuating privileges against what `approver_allows` permits.
    ///
    /// Returns `(view, grant_spiffe_id, grant_ttl_secs)` so the caller can optionally mint an
    /// ephemeral OpenBao certificate and attach it via [`Self::attach_shell_credentials`].
    pub fn approve_request<F>(
        &self,
        request_id: &str,
        input: ApproveTabRequestInput,
        approver_allows: F,
        current_ms: u64,
    ) -> Result<(TabAccessRequestView, String, u64), String>
    where
        F: Fn(VakhtaAction) -> bool,
    {
        let mut guard = self.records.write().expect("tab_access lock poisoned");
        let rec = guard
            .get_mut(request_id)
            .ok_or_else(|| format!("tab access request '{request_id}' not found"))?;
        refresh_expiry(rec, current_ms);
        if rec.view.status != TabAccessStatus::Pending {
            return Err(format!(
                "tab access request '{request_id}' is {:?}, not pending",
                rec.view.status
            ));
        }

        let effective_ttl_secs = input
            .ttl_secs
            .unwrap_or(rec.view.requested_ttl_secs)
            .clamp(MIN_TAB_GRANT_TTL_SECS, MAX_TAB_GRANT_TTL_SECS);
        let reconnect_grace_secs = input
            .reconnect_grace_secs
            .unwrap_or(self.default_reconnect_grace_secs)
            .min(MAX_RECONNECT_GRACE_SECS)
            .min(effective_ttl_secs);

        let narrow_set: Option<BTreeSet<String>> = if input.read_only {
            Some(
                DEFAULT_READ_ONLY_PERMISSIONS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
            )
        } else {
            input.narrow_permissions.map(|list| {
                list.into_iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
        };
        let deny_set: BTreeSet<String> = input
            .deny_permissions
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let mut granted = Vec::new();
        let mut withheld = Vec::new();
        for perm in &rec.view.requested_permissions {
            if NON_DELEGATABLE_PERMISSIONS.contains(&perm.as_str()) {
                withheld.push(WithheldPermission {
                    permission: perm.clone(),
                    reason: "non-delegatable administrative or credential privilege".to_string(),
                });
                continue;
            }
            let Some(action) = VakhtaAction::parse(perm) else {
                withheld.push(WithheldPermission {
                    permission: perm.clone(),
                    reason: "unknown privilege".to_string(),
                });
                continue;
            };
            if deny_set.contains(perm) || narrow_set.as_ref().is_some_and(|set| !set.contains(perm))
            {
                withheld.push(WithheldPermission {
                    permission: perm.clone(),
                    reason: "narrowed by approver".to_string(),
                });
                continue;
            }
            if !approver_allows(action) {
                withheld.push(WithheldPermission {
                    permission: perm.clone(),
                    reason: "approver does not hold this privilege".to_string(),
                });
                continue;
            }
            granted.push(perm.clone());
        }

        if granted.is_empty() {
            return Err(
                "cannot approve request: zero requested privileges can be granted after attenuation"
                    .to_string(),
            );
        }

        let granted_session_ids = match (input.session_ids, rec.view.requested_session_ids.clone())
        {
            (Some(override_ids), _) => {
                let clean: Vec<String> = override_ids
                    .into_iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if clean.is_empty() { None } else { Some(clean) }
            }
            (None, req_ids) => req_ids,
        };

        let scope_narrowed =
            rec.view.requested_session_ids.is_none() && granted_session_ids.is_some();
        let partial_grant_warning =
            build_partial_grant_warning(&granted, &withheld, scope_narrowed, &granted_session_ids);

        let grant_spiffe_id = format!("spiffe://{}/guest/{}", self.trust_domain, request_id);
        let grant_token = random_hex(24);
        let grant_expires_at_ms =
            current_ms.saturating_add(effective_ttl_secs.saturating_mul(1_000));

        rec.view.status = TabAccessStatus::Approved;
        rec.view.approved_by = Some(input.approver_spiffe_id);
        rec.view.granted_permissions = granted;
        rec.view.withheld_permissions = withheld;
        rec.view.partial_grant_warning = partial_grant_warning;
        rec.view.granted_session_ids = granted_session_ids;
        rec.view.grant_expires_at_ms = Some(grant_expires_at_ms);
        rec.view.grant_spiffe_id = Some(grant_spiffe_id.clone());
        rec.view.reconnect_grace_secs = reconnect_grace_secs;
        rec.grant_token = Some(grant_token.clone());

        let view = rec.view.clone();
        drop(guard);

        self.by_spiffe
            .write()
            .expect("tab_access by_spiffe poisoned")
            .insert(grant_spiffe_id.clone(), request_id.to_string());

        Ok((view, grant_spiffe_id, effective_ttl_secs))
    }

    /// Issue an immediately approved tab grant for a hardware-authenticated enrolled device.
    ///
    /// Returns `(view, grant_token, grant_spiffe_id, effective_ttl_secs)`.
    pub fn issue_direct_grant<F>(
        &self,
        input: DirectTabGrantInput,
        approver_allows: F,
        current_ms: u64,
    ) -> Result<(TabAccessRequestView, String, String, u64), String>
    where
        F: Fn(VakhtaAction) -> bool,
    {
        let requester_name = input.requester_name.trim().to_string();
        if requester_name.is_empty() {
            return Err("requester_name must not be empty".to_string());
        }

        let effective_requested = if input.requested_permissions.is_empty() {
            if input.allowed_device_permissions.is_empty() {
                DEFAULT_READ_ONLY_PERMISSIONS
                    .iter()
                    .map(|p| (*p).to_string())
                    .collect()
            } else {
                input.allowed_device_permissions.clone()
            }
        } else {
            input.requested_permissions
        };
        let requested_permissions = normalize_requested_permissions(effective_requested)?;
        let allowed_device_set: Option<BTreeSet<String>> =
            if input.allowed_device_permissions.is_empty() {
                None
            } else {
                Some(
                    input
                        .allowed_device_permissions
                        .iter()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect(),
                )
            };

        let mut granted = Vec::new();
        let mut withheld = Vec::new();
        for perm in &requested_permissions {
            if let Some(ref allowed_set) = allowed_device_set {
                if !allowed_set.contains(perm) {
                    withheld.push(WithheldPermission {
                        permission: perm.clone(),
                        reason: "not in enrolled device default permissions".to_string(),
                    });
                    continue;
                }
            }
            if NON_DELEGATABLE_PERMISSIONS.contains(&perm.as_str()) {
                withheld.push(WithheldPermission {
                    permission: perm.clone(),
                    reason: "permission is never delegatable to ephemeral tabs".to_string(),
                });
                continue;
            }
            let Some(action) = VakhtaAction::parse(perm) else {
                withheld.push(WithheldPermission {
                    permission: perm.clone(),
                    reason: "unknown permission action".to_string(),
                });
                continue;
            };
            if !approver_allows(action) {
                withheld.push(WithheldPermission {
                    permission: perm.clone(),
                    reason: "device owner does not hold this privilege (no escalation)".to_string(),
                });
                continue;
            }
            granted.push(perm.clone());
        }

        if granted.is_empty() {
            return Err(
                "cannot issue hardware tab grant with zero effective permissions".to_string(),
            );
        }

        let effective_ttl_secs = input
            .ttl_secs
            .clamp(MIN_TAB_GRANT_TTL_SECS, MAX_TAB_GRANT_TTL_SECS);
        let reconnect_grace_secs = input
            .reconnect_grace_secs
            .unwrap_or(self.default_reconnect_grace_secs)
            .min(MAX_RECONNECT_GRACE_SECS);

        let granted_session_ids = input
            .session_ids
            .map(|ids| {
                ids.into_iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            })
            .filter(|ids| !ids.is_empty());

        let partial_grant_warning =
            build_partial_grant_warning(&granted, &withheld, false, &granted_session_ids);

        let seq = TAB_REQ_COUNTER.fetch_add(1, Ordering::Relaxed);
        let request_id = format!("tab-{seq:06}");
        let sas_code = generate_sas_code();
        let claim_secret = random_hex(24);
        let grant_token = random_hex(24);
        let grant_spiffe_id = format!("spiffe://{}/guest/{}", self.trust_domain, request_id);
        let grant_expires_at_ms =
            current_ms.saturating_add(effective_ttl_secs.saturating_mul(1_000));

        let view = TabAccessRequestView {
            request_id: request_id.clone(),
            sas_code,
            requester_name,
            reason: input.reason.trim().chars().take(400).collect(),
            client_ip: input.client_ip.filter(|s| !s.trim().is_empty()),
            user_agent: input
                .user_agent
                .map(|s| s.trim().chars().take(200).collect())
                .filter(|s: &String| !s.is_empty()),
            requested_permissions,
            requested_session_ids: granted_session_ids.clone(),
            requested_ttl_secs: effective_ttl_secs,
            reconnect_grace_secs,
            status: TabAccessStatus::Approved,
            created_at_ms: current_ms,
            expires_at_ms: grant_expires_at_ms,
            approved_by: Some(input.approver_spiffe_id),
            denied_reason: None,
            granted_permissions: granted,
            withheld_permissions: withheld,
            partial_grant_warning,
            granted_session_ids,
            grant_expires_at_ms: Some(grant_expires_at_ms),
            grant_spiffe_id: Some(grant_spiffe_id.clone()),
            device_enrollment: None,
        };

        let record = TabAccessRecord {
            view: view.clone(),
            claim_secret,
            grant_token: Some(grant_token.clone()),
            ca_cert_pem: None,
            client_cert_pem: None,
            client_key_pem: None,
            control_plane_url: None,
            nebula: None,
            audit_log: Vec::new(),
        };

        self.records
            .write()
            .expect("tab_access lock poisoned")
            .insert(request_id.clone(), record);
        self.by_spiffe
            .write()
            .expect("tab_access by_spiffe poisoned")
            .insert(grant_spiffe_id.clone(), request_id);

        Ok((view, grant_token, grant_spiffe_id, effective_ttl_secs))
    }

    /// Attach optional OpenBao ephemeral mTLS cert/key and notify waiting SSE subscribers.
    pub fn finalize_approval(
        &self,
        request_id: &str,
        cert_pem: Option<String>,
        key_pem: Option<String>,
    ) {
        self.finalize_approval_bundle(request_id, None, cert_pem, key_pem, None, None);
    }

    /// Attach ephemeral SPIFFE mTLS cert/key, CA cert, control-plane overlay URL, and ephemeral
    /// Nebula VPN peer bundle, then notify waiting SSE subscribers.
    pub fn finalize_approval_bundle(
        &self,
        request_id: &str,
        ca_cert_pem: Option<String>,
        cert_pem: Option<String>,
        key_pem: Option<String>,
        control_plane_url: Option<String>,
        nebula: Option<TabNebulaPeerBundle>,
    ) {
        let maybe_ev = {
            let mut guard = self.records.write().expect("tab_access lock poisoned");
            if let Some(rec) = guard.get_mut(request_id) {
                rec.ca_cert_pem = ca_cert_pem;
                rec.client_cert_pem = cert_pem;
                rec.client_key_pem = key_pem;
                rec.control_plane_url = control_plane_url;
                rec.nebula = nebula;
                Some(TabStatusEvent {
                    view: rec.view.clone(),
                    grant_token: rec.grant_token.clone(),
                })
            } else {
                None
            }
        };
        if let Some(ev) = maybe_ev {
            self.publish_event(request_id, ev);
        }
    }

    /// Return shell credentials when the relay presents a valid `grant_token` for an approved grant.
    pub fn fetch_shell_credentials(
        &self,
        request_id: &str,
        grant_token: &str,
        current_ms: u64,
    ) -> Result<TabShellCredentials, String> {
        let mut guard = self.records.write().expect("tab_access lock poisoned");
        let rec = guard
            .get_mut(request_id)
            .ok_or_else(|| format!("tab access request '{request_id}' not found"))?;
        refresh_expiry(rec, current_ms);
        if rec.view.status != TabAccessStatus::Approved {
            return Err(format!(
                "tab access grant '{request_id}' is not active ({:?})",
                rec.view.status
            ));
        }
        let expected = rec
            .grant_token
            .as_deref()
            .ok_or_else(|| "missing grant token".to_string())?;
        if !constant_time_eq(grant_token.as_bytes(), expected.as_bytes()) {
            return Err("invalid grant token".to_string());
        }
        let spiffe_id = rec
            .view
            .grant_spiffe_id
            .clone()
            .ok_or_else(|| "missing grant SPIFFE ID".to_string())?;
        Ok(TabShellCredentials {
            request: rec.view.clone(),
            spiffe_id,
            ca_cert_pem: rec.ca_cert_pem.clone(),
            client_cert_pem: rec.client_cert_pem.clone(),
            client_key_pem: rec.client_key_pem.clone(),
            control_plane_url: rec.control_plane_url.clone(),
            nebula: rec.nebula.clone(),
        })
    }

    /// Deny a pending request.
    pub fn deny_request(
        &self,
        request_id: &str,
        reason: Option<String>,
        current_ms: u64,
    ) -> Result<TabAccessRequestView, String> {
        let mut guard = self.records.write().expect("tab_access lock poisoned");
        let rec = guard
            .get_mut(request_id)
            .ok_or_else(|| format!("tab access request '{request_id}' not found"))?;
        refresh_expiry(rec, current_ms);
        if rec.view.status != TabAccessStatus::Pending {
            return Err(format!(
                "tab access request '{request_id}' is {:?}, not pending",
                rec.view.status
            ));
        }
        rec.view.status = TabAccessStatus::Denied;
        rec.view.denied_reason = reason.filter(|s| !s.trim().is_empty());
        let view = rec.view.clone();
        drop(guard);
        self.publish_event(
            request_id,
            TabStatusEvent {
                view: view.clone(),
                grant_token: None,
            },
        );
        Ok(view)
    }

    /// Immediately revoke an approved (or pending) tab grant and wipe in-memory key material.
    pub fn revoke_request(
        &self,
        request_id: &str,
        reason: Option<String>,
        current_ms: u64,
    ) -> Result<TabAccessRequestView, String> {
        let mut guard = self.records.write().expect("tab_access lock poisoned");
        let rec = guard
            .get_mut(request_id)
            .ok_or_else(|| format!("tab access request '{request_id}' not found"))?;
        refresh_expiry(rec, current_ms);
        rec.view.status = TabAccessStatus::Revoked;
        rec.view.denied_reason = reason.filter(|s| !s.trim().is_empty());
        rec.ca_cert_pem = None;
        rec.client_cert_pem = None;
        rec.client_key_pem = None;
        rec.control_plane_url = None;
        rec.nebula = None;
        rec.grant_token = None;
        let view = rec.view.clone();
        drop(guard);
        self.publish_event(
            request_id,
            TabStatusEvent {
                view: view.clone(),
                grant_token: None,
            },
        );
        Ok(view)
    }

    /// Check whether a SPIFFE ID belongs to an ephemeral tab grant (`.../guest/tab-...`).
    #[must_use]
    pub fn is_tab_principal(spiffe_id: &str) -> bool {
        spiffe_id.contains("/guest/tab-")
    }

    /// When a tab grant with a restricted `granted_session_ids` scope creates a new session,
    /// include that newly created session ID in its scope so the tab can immediately drive it.
    pub fn allow_created_session(&self, spiffe_id: &str, session_id: &str) {
        let request_id = {
            let map = self
                .by_spiffe
                .read()
                .expect("tab_access by_spiffe poisoned");
            map.get(spiffe_id).cloned()
        };
        let Some(request_id) = request_id else {
            return;
        };
        let mut guard = self.records.write().expect("tab_access lock poisoned");
        if let Some(rec) = guard.get_mut(&request_id) {
            if let Some(ref mut allowed) = rec.view.granted_session_ids {
                if !allowed.iter().any(|id| id == session_id) {
                    allowed.push(session_id.to_string());
                }
            }
        }
    }

    /// Resolve an active approved grant for an ephemeral tab SPIFFE ID.
    pub fn resolve_active_grant(
        &self,
        spiffe_id: &str,
        current_ms: u64,
    ) -> Result<ActiveTabGrant, String> {
        let request_id = {
            let map = self
                .by_spiffe
                .read()
                .expect("tab_access by_spiffe poisoned");
            map.get(spiffe_id).cloned()
        }
        .ok_or_else(|| format!("unknown ephemeral tab principal '{spiffe_id}'"))?;

        let mut guard = self.records.write().expect("tab_access lock poisoned");
        let rec = guard
            .get_mut(&request_id)
            .ok_or_else(|| format!("tab grant '{request_id}' not found"))?;
        refresh_expiry(rec, current_ms);
        if rec.view.status != TabAccessStatus::Approved {
            return Err(format!(
                "ephemeral tab grant '{request_id}' is {:?}",
                rec.view.status
            ));
        }
        let expires_at_ms = rec.view.grant_expires_at_ms.unwrap_or(0);
        if current_ms >= expires_at_ms {
            rec.view.status = TabAccessStatus::Expired;
            return Err(format!("ephemeral tab grant '{request_id}' has expired"));
        }
        let approver_spiffe_id = rec
            .view
            .approved_by
            .clone()
            .ok_or_else(|| format!("tab grant '{request_id}' missing approver"))?;
        Ok(ActiveTabGrant {
            request_id,
            approver_spiffe_id,
            granted_permissions: rec.view.granted_permissions.iter().cloned().collect(),
            granted_session_ids: rec
                .view
                .granted_session_ids
                .as_ref()
                .map(|ids| ids.iter().cloned().collect()),
            expires_at_ms,
        })
    }

    /// Record an audit event for an ephemeral tab principal API call.
    pub fn record_audit(
        &self,
        request_id: &str,
        action: &str,
        resource: &str,
        allowed: bool,
        current_ms: u64,
    ) {
        let mut guard = self.records.write().expect("tab_access lock poisoned");
        if let Some(rec) = guard.get_mut(request_id) {
            if rec.audit_log.len() >= 1000 {
                rec.audit_log.remove(0);
            }
            rec.audit_log.push(TabAuditEntry {
                timestamp_ms: current_ms,
                action: action.to_string(),
                resource: resource.to_string(),
                allowed,
            });
        }
    }
}

fn refresh_expiry(rec: &mut TabAccessRecord, current_ms: u64) {
    match rec.view.status {
        TabAccessStatus::Pending if current_ms >= rec.view.expires_at_ms => {
            rec.view.status = TabAccessStatus::Expired;
        }
        TabAccessStatus::Approved
            if rec
                .view
                .grant_expires_at_ms
                .is_some_and(|exp| current_ms >= exp) =>
        {
            rec.view.status = TabAccessStatus::Expired;
            rec.ca_cert_pem = None;
            rec.client_cert_pem = None;
            rec.client_key_pem = None;
            rec.control_plane_url = None;
            rec.nebula = None;
            rec.grant_token = None;
        }
        _ => {}
    }
}

fn normalize_requested_permissions(raw: Vec<String>) -> Result<Vec<String>, String> {
    let mut set = BTreeSet::new();
    for item in raw {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if VakhtaAction::parse(trimmed).is_none() {
            return Err(format!("unknown requested privilege '{trimmed}'"));
        }
        set.insert(trimmed.to_string());
    }
    if set.is_empty() {
        for perm in DEFAULT_READ_ONLY_PERMISSIONS {
            set.insert((*perm).to_string());
        }
    }
    Ok(set.into_iter().collect())
}

fn build_partial_grant_warning(
    granted: &[String],
    withheld: &[WithheldPermission],
    scope_narrowed: bool,
    granted_session_ids: &Option<Vec<String>>,
) -> Option<String> {
    if withheld.is_empty() && !scope_narrowed {
        return None;
    }
    let mut parts = Vec::new();
    if !withheld.is_empty() {
        let list = withheld
            .iter()
            .map(|w| format!("{} ({})", w.permission, w.reason))
            .collect::<Vec<_>>()
            .join(", ");
        parts.push(format!("withheld: {list}"));
    }
    if scope_narrowed {
        if let Some(ids) = granted_session_ids {
            parts.push(format!("scoped to sessions: {}", ids.join(", ")));
        }
    }
    Some(format!(
        "Partial grant: {} granted [{}]; {}",
        granted.len(),
        granted.join(", "),
        parts.join("; ")
    ))
}

fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            return buf;
        }
    }
    // Fallback deterministic-entropy mixer if /dev/urandom is unavailable.
    let mut seed = now_ms() ^ 0x9e37_79b9_7f4a_7c15;
    for byte in &mut buf {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        *byte = (seed & 0xff) as u8;
    }
    buf
}

fn generate_sas_code() -> String {
    let bytes = random_bytes(6);
    let mut chars = String::with_capacity(7);
    for (idx, b) in bytes.iter().enumerate() {
        if idx == 3 {
            chars.push('-');
        }
        let ch = SAS_ALPHABET[usize::from(*b) % SAS_ALPHABET.len()] as char;
        chars.push(ch);
    }
    chars
}

fn random_hex(num_bytes: usize) -> String {
    use std::fmt::Write as _;
    let bytes = random_bytes(num_bytes);
    let mut out = String::with_capacity(num_bytes * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_readonly_attenuates_privileges_and_emits_partial_grant_warning() {
        let reg = TabAccessRegistry::new("vakhta.internal", 30);

        // Empty requested_permissions defaults to read-only.
        let (ro_req, _secret) = reg
            .create_request(
                CreateTabRequestInput {
                    requester_name: "Alice".into(),
                    reason: "Check build".into(),
                    client_ip: Some("203.0.113.5".into()),
                    user_agent: None,
                    requested_permissions: vec![],
                    requested_session_ids: None,
                    requested_ttl_secs: None,
                    device_enrollment: None,
                },
                1_000,
            )
            .expect("create ro");
        assert_eq!(ro_req.sas_code.len(), 7);
        assert!(
            ro_req
                .requested_permissions
                .contains(&"session:list".to_string())
        );
        assert!(
            !ro_req
                .requested_permissions
                .contains(&"session:steer".to_string())
        );

        // Request with non-delegatable + unheld privilege produces a partial-grant warning.
        let (req, secret) = reg
            .create_request(
                CreateTabRequestInput {
                    requester_name: "Bob".into(),
                    reason: "Debug".into(),
                    client_ip: None,
                    user_agent: None,
                    requested_permissions: vec![
                        "session:list".into(),
                        "session:steer".into(),
                        "session:terminate".into(),
                        "credential:delete".into(),
                    ],
                    requested_session_ids: None,
                    requested_ttl_secs: Some(600),
                    device_enrollment: None,
                },
                2_000,
            )
            .expect("create");

        let (approved, spiffe, ttl) = reg
            .approve_request(
                &req.request_id,
                ApproveTabRequestInput {
                    approver_spiffe_id: "spiffe://vakhta.internal/human/john".into(),
                    read_only: false,
                    narrow_permissions: None,
                    deny_permissions: vec![],
                    session_ids: None,
                    ttl_secs: Some(300),
                    reconnect_grace_secs: Some(45),
                },
                // Approver holds list + steer, but NOT terminate.
                |act| matches!(act, VakhtaAction::SessionList | VakhtaAction::SessionSteer),
                3_000,
            )
            .expect("approve");
        assert_eq!(ttl, 300);
        assert_eq!(approved.reconnect_grace_secs, 45);
        assert_eq!(
            spiffe,
            format!("spiffe://vakhta.internal/guest/{}", req.request_id)
        );
        assert_eq!(
            approved.granted_permissions,
            vec!["session:list", "session:steer"]
        );
        assert_eq!(approved.withheld_permissions.len(), 2);
        let warn = approved
            .partial_grant_warning
            .as_deref()
            .expect("partial grant warning");
        assert!(warn.contains("credential:delete"));
        assert!(warn.contains("session:terminate"));

        // Claim secret retrieves grant_token; wrong secret does not.
        let (_, no_tok) = reg
            .get_request(&req.request_id, Some("wrong"), 3_100)
            .unwrap();
        assert!(no_tok.is_none());
        let (_, tok) = reg
            .get_request(&req.request_id, Some(&secret), 3_100)
            .unwrap();
        let tok = tok.expect("grant token");
        assert!(
            reg.fetch_shell_credentials(&req.request_id, &tok, 3_200)
                .is_ok()
        );

        // Revoking immediately invalidates active grant and wipes credentials.
        reg.revoke_request(&req.request_id, Some("done".into()), 3_300)
            .expect("revoke");
        assert!(reg.resolve_active_grant(&spiffe, 3_400).is_err());
        assert!(
            reg.fetch_shell_credentials(&req.request_id, &tok, 3_400)
                .is_err()
        );
    }
}
