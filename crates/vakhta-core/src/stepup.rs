use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::File;
use std::io::Read as _;

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::identity::{SpiffeIdentity, SpiffePrincipal};

type HmacSha256 = Hmac<Sha256>;

/// Default lifetime for a pending step-up challenge (5 minutes).
pub const DEFAULT_CHALLENGE_TTL_MS: u64 = 5 * 60 * 1000;

/// Default lifetime for a verified step-up grant (15 minutes).
pub const DEFAULT_GRANT_TTL_MS: u64 = 15 * 60 * 1000;

/// Hard upper bound for any step-up grant lifetime (30 minutes).
pub const MAX_GRANT_TTL_MS: u64 = 30 * 60 * 1000;

const DEFAULT_SIGNING_SECRET: &str = "vakhta-stepup-default-hmac-key";

/// Privileged control-plane action that requires step-up authentication for guest principals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepUpAction {
    SteerSession,
    ResolveApproval,
    SetTrustMode,
    ScrubMemory,
    ReadDeepArchive,
    ProvisionCloud,
    TeardownCloud,
    AnyPrivileged,
}

impl StepUpAction {
    /// Return true when this granted action covers the required action.
    #[must_use]
    pub const fn matches(self, required: Self) -> bool {
        matches!(self, Self::AnyPrivileged) || self as u8 == required as u8
    }

    /// Return the canonical wire label for this action.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SteerSession => "steer_session",
            Self::ResolveApproval => "resolve_approval",
            Self::SetTrustMode => "set_trust_mode",
            Self::ScrubMemory => "scrub_memory",
            Self::ReadDeepArchive => "read_deep_archive",
            Self::ProvisionCloud => "provision_cloud",
            Self::TeardownCloud => "teardown_cloud",
            Self::AnyPrivileged => "any_privileged",
        }
    }
}

/// Lifecycle state of a guest step-up challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepUpChallengeStatus {
    Pending,
    Verified,
    Rejected,
    Expired,
}

/// Strong authentication factor used by a human operator to approve a guest challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepUpVerificationMethod {
    SecondDeviceApproval,
    HardwareFido2Assertion,
    HardwarePivSignature,
}

/// Pending or resolved step-up challenge issued for a guest SPIFFE identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepUpChallenge {
    pub challenge_id: String,
    pub guest_spiffe_id: SpiffeIdentity,
    pub action: StepUpAction,
    pub resource: String,
    pub nonce: String,
    pub status: StepUpChallengeStatus,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_method: Option<StepUpVerificationMethod>,
}

/// Short-lived step-up authorization grant minted after human verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepUpGrant {
    pub token: String,
    pub challenge_id: String,
    pub guest_spiffe_id: SpiffeIdentity,
    pub action: StepUpAction,
    pub resource: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub verified_by: String,
    pub verification_method: StepUpVerificationMethod,
}

/// Errors returned by step-up challenge creation, verification, and authorization.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum StepUpError {
    #[error("only guest SPIFFE principals can request step-up challenges: {0}")]
    NotGuestPrincipal(String),
    #[error("only human SPIFFE principals can verify or reject step-up challenges: {0}")]
    ApproverNotHuman(String),
    #[error("step-up resource must not be empty")]
    EmptyResource,
    #[error("step-up challenge {0} not found")]
    ChallengeNotFound(String),
    #[error("step-up challenge {challenge_id} is not pending (status: {status:?})")]
    ChallengeNotPending {
        challenge_id: String,
        status: StepUpChallengeStatus,
    },
    #[error("step-up challenge {0} has expired")]
    ChallengeExpired(String),
    #[error("requested step-up grant TTL {requested_ms}ms exceeds hard ceiling {max_ms}ms")]
    InvalidGrantTtl { requested_ms: u64, max_ms: u64 },
    #[error("missing X-Step-Up-Token header")]
    MissingToken,
    #[error("step-up grant token is unknown or invalid")]
    GrantNotFound,
    #[error("step-up grant token has expired")]
    GrantExpired,
    #[error("step-up grant token does not match guest identity")]
    GrantIdentityMismatch,
    #[error("step-up grant token does not cover the requested action or resource")]
    GrantScopeMismatch,
}

const fn default_challenge_ttl_ms() -> u64 {
    DEFAULT_CHALLENGE_TTL_MS
}

const fn default_grant_ttl_ms() -> u64 {
    DEFAULT_GRANT_TTL_MS
}

const fn default_max_grant_ttl_ms() -> u64 {
    MAX_GRANT_TTL_MS
}

fn default_signing_secret() -> String {
    DEFAULT_SIGNING_SECRET.to_string()
}

/// Stateful registry managing guest step-up challenges and short-lived HMAC-signed grants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepUpRegistry {
    #[serde(default = "default_challenge_ttl_ms")]
    pub challenge_ttl_ms: u64,
    #[serde(default = "default_grant_ttl_ms")]
    pub grant_ttl_ms: u64,
    #[serde(default = "default_max_grant_ttl_ms")]
    pub max_grant_ttl_ms: u64,
    #[serde(default)]
    pub next_sequence: u64,
    #[serde(default = "default_signing_secret")]
    signing_secret: String,
    #[serde(default)]
    pub challenges: BTreeMap<String, StepUpChallenge>,
    #[serde(default)]
    pub grants: BTreeMap<String, StepUpGrant>,
}

impl Default for StepUpRegistry {
    fn default() -> Self {
        Self {
            challenge_ttl_ms: DEFAULT_CHALLENGE_TTL_MS,
            grant_ttl_ms: DEFAULT_GRANT_TTL_MS,
            max_grant_ttl_ms: MAX_GRANT_TTL_MS,
            next_sequence: 1,
            signing_secret: default_signing_secret(),
            challenges: BTreeMap::new(),
            grants: BTreeMap::new(),
        }
    }
}

impl StepUpRegistry {
    /// Create a registry with an explicit HMAC signing secret for minted grant tokens.
    #[must_use]
    pub fn with_secret(signing_secret: impl Into<String>) -> Self {
        Self {
            signing_secret: signing_secret.into(),
            ..Self::default()
        }
    }

    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_sequence.max(1);
        self.next_sequence = seq.saturating_add(1);
        seq
    }

    /// Create a pending step-up challenge for a guest SPIFFE identity.
    pub fn create_challenge(
        &mut self,
        guest_spiffe_id: SpiffeIdentity,
        action: StepUpAction,
        resource: impl Into<String>,
        now_ms: u64,
    ) -> Result<StepUpChallenge, StepUpError> {
        if !matches!(guest_spiffe_id.principal, SpiffePrincipal::Guest { .. }) {
            return Err(StepUpError::NotGuestPrincipal(guest_spiffe_id.to_uri()));
        }
        let resource = resource.into();
        if resource.trim().is_empty() {
            return Err(StepUpError::EmptyResource);
        }

        let seq = self.alloc_seq();
        let challenge_id = format!("sup-{seq:06}");
        let nonce = generate_nonce(seq, now_ms, &guest_spiffe_id, action, &resource);
        let challenge = StepUpChallenge {
            challenge_id: challenge_id.clone(),
            guest_spiffe_id,
            action,
            resource,
            nonce,
            status: StepUpChallengeStatus::Pending,
            created_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(self.challenge_ttl_ms),
            verified_by: None,
            verification_method: None,
        };
        self.challenges.insert(challenge_id, challenge.clone());
        Ok(challenge)
    }

    /// Verify a pending step-up challenge as a human principal and mint a short-lived grant.
    pub fn verify_challenge(
        &mut self,
        challenge_id: &str,
        approver_spiffe_id: &SpiffeIdentity,
        method: StepUpVerificationMethod,
        now_ms: u64,
    ) -> Result<StepUpGrant, StepUpError> {
        self.verify_challenge_with_ttl(challenge_id, approver_spiffe_id, method, None, now_ms)
    }

    /// Verify a pending step-up challenge with an optional grant TTL bounded by the hard ceiling.
    pub fn verify_challenge_with_ttl(
        &mut self,
        challenge_id: &str,
        approver_spiffe_id: &SpiffeIdentity,
        method: StepUpVerificationMethod,
        grant_ttl_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<StepUpGrant, StepUpError> {
        if !matches!(approver_spiffe_id.principal, SpiffePrincipal::Human { .. }) {
            return Err(StepUpError::ApproverNotHuman(approver_spiffe_id.to_uri()));
        }

        let ceiling_ms = self.max_grant_ttl_ms.min(MAX_GRANT_TTL_MS);
        let ttl_ms = grant_ttl_ms.unwrap_or(self.grant_ttl_ms);
        if ttl_ms == 0 || ttl_ms > ceiling_ms {
            return Err(StepUpError::InvalidGrantTtl {
                requested_ms: ttl_ms,
                max_ms: ceiling_ms,
            });
        }

        let challenge = self
            .challenges
            .get_mut(challenge_id)
            .ok_or_else(|| StepUpError::ChallengeNotFound(challenge_id.to_string()))?;

        if challenge.status != StepUpChallengeStatus::Pending {
            return Err(StepUpError::ChallengeNotPending {
                challenge_id: challenge_id.to_string(),
                status: challenge.status,
            });
        }

        if now_ms >= challenge.expires_at_ms {
            challenge.status = StepUpChallengeStatus::Expired;
            return Err(StepUpError::ChallengeExpired(challenge_id.to_string()));
        }

        let approver_uri = approver_spiffe_id.to_uri();
        challenge.status = StepUpChallengeStatus::Verified;
        challenge.verified_by = Some(approver_uri.clone());
        challenge.verification_method = Some(method);

        let guest_spiffe_id = challenge.guest_spiffe_id.clone();
        let action = challenge.action;
        let resource = challenge.resource.clone();
        let nonce = challenge.nonce.clone();
        let expires_at_ms = now_ms.saturating_add(ttl_ms);

        let grant_seq = self.alloc_seq();
        let mac_hex = self.sign_grant_material(
            grant_seq,
            challenge_id,
            &guest_spiffe_id,
            action,
            &resource,
            &nonce,
            now_ms,
            expires_at_ms,
        );
        let token = format!("vkt-stepup-{grant_seq:06}-{mac_hex}");

        let grant = StepUpGrant {
            token: token.clone(),
            challenge_id: challenge_id.to_string(),
            guest_spiffe_id,
            action,
            resource,
            issued_at_ms: now_ms,
            expires_at_ms,
            verified_by: approver_uri,
            verification_method: method,
        };
        self.grants.insert(token, grant.clone());
        Ok(grant)
    }

    /// Reject a pending step-up challenge as a human principal.
    pub fn reject_challenge(
        &mut self,
        challenge_id: &str,
        approver_spiffe_id: &SpiffeIdentity,
        now_ms: u64,
    ) -> Result<StepUpChallenge, StepUpError> {
        if !matches!(approver_spiffe_id.principal, SpiffePrincipal::Human { .. }) {
            return Err(StepUpError::ApproverNotHuman(approver_spiffe_id.to_uri()));
        }

        let challenge = self
            .challenges
            .get_mut(challenge_id)
            .ok_or_else(|| StepUpError::ChallengeNotFound(challenge_id.to_string()))?;

        if challenge.status != StepUpChallengeStatus::Pending {
            return Err(StepUpError::ChallengeNotPending {
                challenge_id: challenge_id.to_string(),
                status: challenge.status,
            });
        }

        if now_ms >= challenge.expires_at_ms {
            challenge.status = StepUpChallengeStatus::Expired;
            return Err(StepUpError::ChallengeExpired(challenge_id.to_string()));
        }

        challenge.status = StepUpChallengeStatus::Rejected;
        challenge.verified_by = Some(approver_spiffe_id.to_uri());
        Ok(challenge.clone())
    }

    /// Authorize a privileged guest action using a short-lived step-up grant token.
    pub fn authorize(
        &self,
        guest_spiffe_id: &SpiffeIdentity,
        token: &str,
        action: StepUpAction,
        resource: &str,
        now_ms: u64,
    ) -> Result<&StepUpGrant, StepUpError> {
        if !matches!(guest_spiffe_id.principal, SpiffePrincipal::Guest { .. }) {
            return Err(StepUpError::NotGuestPrincipal(guest_spiffe_id.to_uri()));
        }
        let token = token.trim();
        if token.is_empty() {
            return Err(StepUpError::MissingToken);
        }

        let grant = self.grants.get(token).ok_or(StepUpError::GrantNotFound)?;
        if grant.guest_spiffe_id != *guest_spiffe_id {
            return Err(StepUpError::GrantIdentityMismatch);
        }
        if now_ms >= grant.expires_at_ms {
            return Err(StepUpError::GrantExpired);
        }
        if !grant.action.matches(action) {
            return Err(StepUpError::GrantScopeMismatch);
        }
        if grant.resource != "*" && grant.resource != resource {
            return Err(StepUpError::GrantScopeMismatch);
        }

        self.verify_grant_signature(grant)?;
        Ok(grant)
    }

    /// List all challenges, reflecting expired status for overdue pending entries.
    #[must_use]
    pub fn list_challenges(&self, now_ms: u64) -> Vec<StepUpChallenge> {
        self.challenges
            .values()
            .map(|challenge| {
                let mut item = challenge.clone();
                if item.status == StepUpChallengeStatus::Pending && now_ms >= item.expires_at_ms {
                    item.status = StepUpChallengeStatus::Expired;
                }
                item
            })
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_grant_material(
        &self,
        grant_seq: u64,
        challenge_id: &str,
        guest_spiffe_id: &SpiffeIdentity,
        action: StepUpAction,
        resource: &str,
        nonce: &str,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> String {
        let mut mac = HmacSha256::new_from_slice(self.signing_secret.as_bytes())
            .expect("HMAC accepts any key length");
        mac.update(
            format!(
                "{grant_seq}|{challenge_id}|{}|{}|{resource}|{nonce}|{issued_at_ms}|{expires_at_ms}",
                guest_spiffe_id.to_uri(),
                action.as_str()
            )
            .as_bytes(),
        );
        hex_lower(&mac.finalize().into_bytes())
    }

    fn verify_grant_signature(&self, grant: &StepUpGrant) -> Result<(), StepUpError> {
        let challenge = self
            .challenges
            .get(&grant.challenge_id)
            .ok_or(StepUpError::GrantNotFound)?;
        let rest = grant
            .token
            .strip_prefix("vkt-stepup-")
            .ok_or(StepUpError::GrantNotFound)?;
        let (seq_str, sig_hex) = rest.split_once('-').ok_or(StepUpError::GrantNotFound)?;
        let grant_seq: u64 = seq_str.parse().map_err(|_| StepUpError::GrantNotFound)?;
        let sig_bytes = hex_decode(sig_hex).ok_or(StepUpError::GrantNotFound)?;

        let mut mac = HmacSha256::new_from_slice(self.signing_secret.as_bytes())
            .expect("HMAC accepts any key length");
        mac.update(
            format!(
                "{grant_seq}|{}|{}|{}|{}|{}|{}|{}",
                grant.challenge_id,
                grant.guest_spiffe_id.to_uri(),
                grant.action.as_str(),
                grant.resource,
                challenge.nonce,
                grant.issued_at_ms,
                grant.expires_at_ms
            )
            .as_bytes(),
        );
        mac.verify_slice(&sig_bytes)
            .map_err(|_| StepUpError::GrantNotFound)
    }
}

fn generate_nonce(
    seq: u64,
    now_ms: u64,
    guest: &SpiffeIdentity,
    action: StepUpAction,
    resource: &str,
) -> String {
    let mut entropy = [0u8; 16];
    let got_os_random = File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut entropy))
        .is_ok();

    let mut hasher = Sha256::new();
    if got_os_random {
        hasher.update(entropy);
    }
    hasher.update(seq.to_be_bytes());
    hasher.update(now_ms.to_be_bytes());
    hasher.update(guest.to_uri().as_bytes());
    hasher.update(action.as_str().as_bytes());
    hasher.update(resource.as_bytes());
    let digest = hasher.finalize();
    hex_lower(&digest[..16])
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn hex_decode(raw: &str) -> Option<Vec<u8>> {
    if !raw.len().is_multiple_of(2) {
        return None;
    }
    let bytes = raw.as_bytes();
    let (pairs, rem) = bytes.as_chunks::<2>();
    if !rem.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let hi = from_hex_digit(pair[0])?;
        let lo = from_hex_digit(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

const fn from_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guest_id(name: &str) -> SpiffeIdentity {
        SpiffeIdentity::parse(&format!("spiffe://vakhta.internal/guest/{name}"))
            .expect("valid guest SPIFFE ID")
    }

    fn human_id(name: &str) -> SpiffeIdentity {
        SpiffeIdentity::parse(&format!("spiffe://vakhta.internal/human/{name}"))
            .expect("valid human SPIFFE ID")
    }

    fn session_id() -> SpiffeIdentity {
        SpiffeIdentity::parse("spiffe://vakhta.internal/host/h1/session/s1")
            .expect("valid session SPIFFE ID")
    }

    #[test]
    fn rejects_non_guest_challenge_creation_and_empty_resource() {
        let mut reg = StepUpRegistry::default();
        assert!(matches!(
            reg.create_challenge(
                human_id("john"),
                StepUpAction::SteerSession,
                "sess-1",
                1_000
            ),
            Err(StepUpError::NotGuestPrincipal(_))
        ));
        assert!(matches!(
            reg.create_challenge(session_id(), StepUpAction::SteerSession, "sess-1", 1_000),
            Err(StepUpError::NotGuestPrincipal(_))
        ));
        assert!(matches!(
            reg.create_challenge(guest_id("g1"), StepUpAction::SteerSession, "   ", 1_000),
            Err(StepUpError::EmptyResource)
        ));
    }

    #[test]
    fn human_verification_mints_scoped_grant_and_rejects_guest_self_verify() {
        let mut reg = StepUpRegistry::with_secret("unit-test-secret");
        let guest = guest_id("reviewer-1");
        let human = human_id("john");

        let challenge = reg
            .create_challenge(guest.clone(), StepUpAction::SteerSession, "sess-42", 10_000)
            .expect("challenge created");
        assert_eq!(challenge.status, StepUpChallengeStatus::Pending);
        assert_eq!(challenge.expires_at_ms, 10_000 + DEFAULT_CHALLENGE_TTL_MS);

        // Guest cannot self-verify or verify another guest's challenge.
        assert!(matches!(
            reg.verify_challenge(
                &challenge.challenge_id,
                &guest,
                StepUpVerificationMethod::SecondDeviceApproval,
                11_000
            ),
            Err(StepUpError::ApproverNotHuman(_))
        ));
        assert!(matches!(
            reg.verify_challenge(
                &challenge.challenge_id,
                &session_id(),
                StepUpVerificationMethod::HardwareFido2Assertion,
                11_000
            ),
            Err(StepUpError::ApproverNotHuman(_))
        ));

        // Human verifies challenge and receives a signed short-lived grant.
        let grant = reg
            .verify_challenge(
                &challenge.challenge_id,
                &human,
                StepUpVerificationMethod::HardwareFido2Assertion,
                12_000,
            )
            .expect("human verifies challenge");
        assert_eq!(grant.expires_at_ms, 12_000 + DEFAULT_GRANT_TTL_MS);
        assert_eq!(grant.verified_by, human.to_uri());

        // Matching action and resource succeed before expiry.
        assert!(
            reg.authorize(
                &guest,
                &grant.token,
                StepUpAction::SteerSession,
                "sess-42",
                12_500
            )
            .is_ok()
        );

        // Wrong action, wrong resource, wrong guest, or expired time all fail.
        assert!(matches!(
            reg.authorize(
                &guest,
                &grant.token,
                StepUpAction::ScrubMemory,
                "sess-42",
                12_500
            ),
            Err(StepUpError::GrantScopeMismatch)
        ));
        assert!(matches!(
            reg.authorize(
                &guest,
                &grant.token,
                StepUpAction::SteerSession,
                "sess-99",
                12_500
            ),
            Err(StepUpError::GrantScopeMismatch)
        ));
        assert!(matches!(
            reg.authorize(
                &guest_id("other"),
                &grant.token,
                StepUpAction::SteerSession,
                "sess-42",
                12_500
            ),
            Err(StepUpError::GrantIdentityMismatch)
        ));
        assert!(matches!(
            reg.authorize(
                &guest,
                &grant.token,
                StepUpAction::SteerSession,
                "sess-42",
                grant.expires_at_ms
            ),
            Err(StepUpError::GrantExpired)
        ));

        // Re-verifying an already verified challenge fails.
        assert!(matches!(
            reg.verify_challenge(
                &challenge.challenge_id,
                &human,
                StepUpVerificationMethod::SecondDeviceApproval,
                13_000
            ),
            Err(StepUpError::ChallengeNotPending {
                status: StepUpChallengeStatus::Verified,
                ..
            })
        ));
    }

    #[test]
    fn enforces_ttl_ceiling_wildcard_grants_and_rejection_lifecycle() {
        let mut reg = StepUpRegistry::default();
        let guest = guest_id("contractor");
        let human = human_id("alice");

        let c1 = reg
            .create_challenge(guest.clone(), StepUpAction::AnyPrivileged, "*", 1_000)
            .expect("wildcard challenge");

        // Reject TTL above the 30-minute hard ceiling.
        assert!(matches!(
            reg.verify_challenge_with_ttl(
                &c1.challenge_id,
                &human,
                StepUpVerificationMethod::HardwarePivSignature,
                Some(MAX_GRANT_TTL_MS + 1),
                2_000
            ),
            Err(StepUpError::InvalidGrantTtl { .. })
        ));

        // Grant at ceiling covers any action and any resource.
        let grant = reg
            .verify_challenge_with_ttl(
                &c1.challenge_id,
                &human,
                StepUpVerificationMethod::HardwarePivSignature,
                Some(MAX_GRANT_TTL_MS),
                2_000,
            )
            .expect("grant at ceiling");
        assert!(
            reg.authorize(
                &guest,
                &grant.token,
                StepUpAction::ResolveApproval,
                "apr-000007",
                5_000
            )
            .is_ok()
        );
        assert!(
            reg.authorize(
                &guest,
                &grant.token,
                StepUpAction::SetTrustMode,
                "global",
                5_000
            )
            .is_ok()
        );

        // Rejection prevents subsequent verification.
        let c2 = reg
            .create_challenge(guest.clone(), StepUpAction::ScrubMemory, "note-1", 10_000)
            .expect("c2");
        let rejected = reg
            .reject_challenge(&c2.challenge_id, &human, 11_000)
            .expect("reject");
        assert_eq!(rejected.status, StepUpChallengeStatus::Rejected);
        assert!(matches!(
            reg.verify_challenge(
                &c2.challenge_id,
                &human,
                StepUpVerificationMethod::SecondDeviceApproval,
                12_000
            ),
            Err(StepUpError::ChallengeNotPending {
                status: StepUpChallengeStatus::Rejected,
                ..
            })
        ));

        // Challenge expiry transitions pending challenge to Expired.
        let c3 = reg
            .create_challenge(guest, StepUpAction::ReadDeepArchive, "cas-1", 20_000)
            .expect("c3");
        assert!(matches!(
            reg.verify_challenge(
                &c3.challenge_id,
                &human,
                StepUpVerificationMethod::SecondDeviceApproval,
                20_000 + DEFAULT_CHALLENGE_TTL_MS
            ),
            Err(StepUpError::ChallengeExpired(_))
        ));
        assert_eq!(
            reg.challenges[&c3.challenge_id].status,
            StepUpChallengeStatus::Expired
        );
    }
}
