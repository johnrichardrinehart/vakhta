use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::session::{HostId, SessionId};

/// Errors produced by SPIFFE identity validation and short-lived certificate TTL checks.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum IdentityError {
    #[error("SPIFFE ID must start with 'spiffe://': {0}")]
    InvalidScheme(String),
    #[error("SPIFFE ID must not include query or fragment components: {0}")]
    InvalidCharacters(String),
    #[error("invalid SPIFFE trust domain: {0}")]
    InvalidTrustDomain(String),
    #[error("invalid SPIFFE path segment: {0}")]
    InvalidSegment(String),
    #[error("unsupported SPIFFE workload path: {0}")]
    UnsupportedWorkloadPath(String),
    #[error("certificate TTL must be greater than zero seconds")]
    ZeroTtl,
    #[error(
        "requested {kind} TTL {requested_secs}s exceeds policy limit of {max_secs}s (long-lived certificates are forbidden)"
    )]
    TtlExceedsPolicy {
        kind: &'static str,
        requested_secs: u64,
        max_secs: u64,
    },
    #[error(
        "minted certificate validity window ({actual_secs}s) exceeds allowed limit ({allowed_secs}s)"
    )]
    MintedLifetimeExceedsPolicy { actual_secs: u64, allowed_secs: u64 },
    #[error("minted certificate has invalid validity window (not_after <= not_before)")]
    InvalidValidityWindow,
}

/// Principal encoded in a validated vakhta SPIFFE identity URI.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SpiffePrincipal {
    Session {
        host_id: HostId,
        session_id: SessionId,
    },
    Human {
        user: String,
    },
    Guest {
        guest_id: String,
    },
}

/// Validated SPIFFE workload, human, or guest identity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SpiffeIdentity {
    pub trust_domain: String,
    pub principal: SpiffePrincipal,
}

impl SpiffeIdentity {
    /// Parse and validate a SPIFFE URI against the vakhta principal grammar.
    ///
    /// Accepted forms:
    /// - `spiffe://<trust-domain>/host/<host>/session/<session_id>`
    /// - `spiffe://<trust-domain>/human/<user>`
    /// - `spiffe://<trust-domain>/guest/<id>`
    pub fn parse(raw: &str) -> Result<Self, IdentityError> {
        let rest = raw
            .strip_prefix("spiffe://")
            .ok_or_else(|| IdentityError::InvalidScheme(raw.to_string()))?;
        if rest.contains('?') || rest.contains('#') {
            return Err(IdentityError::InvalidCharacters(raw.to_string()));
        }

        let (trust_domain, path) = rest
            .split_once('/')
            .ok_or_else(|| IdentityError::UnsupportedWorkloadPath(raw.to_string()))?;
        validate_trust_domain(trust_domain)?;

        let segments: Vec<&str> = path.split('/').collect();
        for seg in &segments {
            validate_segment(seg)?;
        }

        let principal = match segments.as_slice() {
            ["host", host, "session", session] => SpiffePrincipal::Session {
                host_id: HostId::new(*host),
                session_id: SessionId::new(*session),
            },
            ["human", user] => SpiffePrincipal::Human {
                user: (*user).to_string(),
            },
            ["guest", guest_id] => SpiffePrincipal::Guest {
                guest_id: (*guest_id).to_string(),
            },
            _ => return Err(IdentityError::UnsupportedWorkloadPath(format!("/{path}"))),
        };

        Ok(Self {
            trust_domain: trust_domain.to_string(),
            principal,
        })
    }

    /// Format this identity as a canonical SPIFFE URI.
    #[must_use]
    pub fn to_uri(&self) -> String {
        match &self.principal {
            SpiffePrincipal::Session {
                host_id,
                session_id,
            } => format!(
                "spiffe://{}/host/{}/session/{}",
                self.trust_domain,
                host_id.as_str(),
                session_id.as_str()
            ),
            SpiffePrincipal::Human { user } => {
                format!("spiffe://{}/human/{user}", self.trust_domain)
            }
            SpiffePrincipal::Guest { guest_id } => {
                format!("spiffe://{}/guest/{guest_id}", self.trust_domain)
            }
        }
    }

    /// Return true when this identity matches a capability request for `(host_id, session_id)`.
    ///
    /// Human principals may act across sessions; session principals must match both host and
    /// session identifiers exactly; guest principals cannot impersonate sessions.
    #[must_use]
    pub fn authorizes_session(&self, host_id: &HostId, session_id: &SessionId) -> bool {
        match &self.principal {
            SpiffePrincipal::Session {
                host_id: id_host,
                session_id: id_session,
            } => id_host == host_id && id_session == session_id,
            SpiffePrincipal::Human { .. } => true,
            SpiffePrincipal::Guest { .. } => false,
        }
    }

    /// Derive a DNS-safe common name suitable for OpenBao PKI signing roles.
    #[must_use]
    pub fn common_name(&self) -> String {
        match &self.principal {
            SpiffePrincipal::Session {
                host_id,
                session_id,
            } => format!(
                "{}.{}.{}",
                sanitize_label(session_id.as_str()),
                sanitize_label(host_id.as_str()),
                self.trust_domain
            ),
            SpiffePrincipal::Human { user } => {
                format!("{}.human.{}", sanitize_label(user), self.trust_domain)
            }
            SpiffePrincipal::Guest { guest_id } => {
                format!("{}.guest.{}", sanitize_label(guest_id), self.trust_domain)
            }
        }
    }

    /// Return the default SSH principal name for this identity.
    #[must_use]
    pub fn ssh_principal(&self) -> String {
        match &self.principal {
            SpiffePrincipal::Session { session_id, .. } => {
                format!("session-{}", sanitize_label(session_id.as_str()))
            }
            SpiffePrincipal::Human { user } => sanitize_label(user),
            SpiffePrincipal::Guest { guest_id } => format!("guest-{}", sanitize_label(guest_id)),
        }
    }
}

impl fmt::Display for SpiffeIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_uri())
    }
}

fn validate_trust_domain(domain: &str) -> Result<(), IdentityError> {
    if domain.is_empty()
        || domain.len() > 255
        || !domain
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(IdentityError::InvalidTrustDomain(domain.to_string()));
    }
    Ok(())
}

fn validate_segment(segment: &str) -> Result<(), IdentityError> {
    if segment.is_empty()
        || segment == "."
        || segment == ".."
        || !segment
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(IdentityError::InvalidSegment(segment.to_string()));
    }
    Ok(())
}

fn sanitize_label(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "workload".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Hardware or attestation backing for a short-lived certificate signing request or device identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardwareKeyKind {
    Fido2Piv,
    Tpm2,
    AndroidStrongbox,
    AndroidTee,
    SevSnpTdx,
    SpireAttested,
}

impl HardwareKeyKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fido2Piv => "fido2_piv",
            Self::Tpm2 => "tpm2",
            Self::AndroidStrongbox => "android_strongbox",
            Self::AndroidTee => "android_tee",
            Self::SevSnpTdx => "sev_snp_tdx",
            Self::SpireAttested => "spire_attested",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "fido2_piv" | "fido2" | "piv" => Some(Self::Fido2Piv),
            "tpm2" | "tpm" => Some(Self::Tpm2),
            "android_strongbox" | "strongbox" => Some(Self::AndroidStrongbox),
            "android_tee" | "tee" => Some(Self::AndroidTee),
            "sev_snp_tdx" => Some(Self::SevSnpTdx),
            "spire_attested" => Some(Self::SpireAttested),
            _ => None,
        }
    }
}

/// Asymmetric signature algorithm supported for hardware-backed device authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKeyAlgorithm {
    EcdsaP256Sha256,
    EcdsaP384Sha384,
}

impl DeviceKeyAlgorithm {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EcdsaP256Sha256 => "ecdsa_p256_sha256",
            Self::EcdsaP384Sha384 => "ecdsa_p384_sha384",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ecdsa_p256_sha256" | "p256" | "es256" => Some(Self::EcdsaP256Sha256),
            "ecdsa_p384_sha384" | "p384" | "es384" => Some(Self::EcdsaP384Sha384),
            _ => None,
        }
    }
}

/// Construct the canonical domain-separated payload signed by a hardware key during challenge-response.
#[must_use]
pub fn build_device_challenge_payload(
    challenge_id: &str,
    device_id: &str,
    nonce: &str,
    expires_at_ms: u64,
) -> String {
    format!("vakhta-device-auth-v1\n{challenge_id}\n{device_id}\n{nonce}\n{expires_at_ms}")
}

/// Metadata accompanying a hardware-backed CSR or SSH public-key signing request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareCsrMetadata {
    pub key_kind: HardwareKeyKind,
    pub spiffe_id: String,
    pub requested_ttl_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_evidence: Option<String>,
}

/// Short-lived certificate TTL policy that rejects all long-lived credential requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertTtlPolicy {
    pub default_x509_ttl_secs: u64,
    pub max_x509_ttl_secs: u64,
    pub default_ssh_ttl_secs: u64,
    pub max_ssh_ttl_secs: u64,
    /// Tolerance for CA `NotBefore` backdating (OpenBao PKI defaults to 30 seconds).
    pub clock_skew_tolerance_secs: u64,
}

impl Default for CertTtlPolicy {
    fn default() -> Self {
        Self {
            default_x509_ttl_secs: 15 * 60,
            max_x509_ttl_secs: 60 * 60,
            default_ssh_ttl_secs: 10 * 60,
            max_ssh_ttl_secs: 30 * 60,
            clock_skew_tolerance_secs: 60,
        }
    }
}

impl CertTtlPolicy {
    /// Validate an X.509 certificate TTL request against the short-lived policy ceiling.
    pub fn validate_x509_ttl(&self, requested_secs: Option<u64>) -> Result<u64, IdentityError> {
        let ttl = requested_secs.unwrap_or(self.default_x509_ttl_secs);
        if ttl == 0 {
            return Err(IdentityError::ZeroTtl);
        }
        if ttl > self.max_x509_ttl_secs {
            return Err(IdentityError::TtlExceedsPolicy {
                kind: "X.509",
                requested_secs: ttl,
                max_secs: self.max_x509_ttl_secs,
            });
        }
        Ok(ttl)
    }

    /// Validate an SSH certificate TTL request against the short-lived policy ceiling.
    pub fn validate_ssh_ttl(&self, requested_secs: Option<u64>) -> Result<u64, IdentityError> {
        let ttl = requested_secs.unwrap_or(self.default_ssh_ttl_secs);
        if ttl == 0 {
            return Err(IdentityError::ZeroTtl);
        }
        if ttl > self.max_ssh_ttl_secs {
            return Err(IdentityError::TtlExceedsPolicy {
                kind: "SSH",
                requested_secs: ttl,
                max_secs: self.max_ssh_ttl_secs,
            });
        }
        Ok(ttl)
    }

    /// Verify that a minted X.509 certificate's actual validity span stays within policy bounds.
    pub fn verify_minted_x509_lifetime(
        &self,
        not_before_unix: i64,
        not_after_unix: i64,
        requested_secs: u64,
    ) -> Result<u64, IdentityError> {
        if not_after_unix <= not_before_unix {
            return Err(IdentityError::InvalidValidityWindow);
        }
        let actual_secs = u64::try_from(not_after_unix - not_before_unix)
            .map_err(|_| IdentityError::InvalidValidityWindow)?;
        let ceiling = requested_secs
            .min(self.max_x509_ttl_secs)
            .saturating_add(self.clock_skew_tolerance_secs);
        if actual_secs > ceiling {
            return Err(IdentityError::MintedLifetimeExceedsPolicy {
                actual_secs,
                allowed_secs: ceiling,
            });
        }
        Ok(actual_secs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_session_human_and_guest_spiffe_identities() {
        let session = SpiffeIdentity::parse("spiffe://vakhta.internal/host/host-a/session/sess-42")
            .expect("valid session SPIFFE ID");
        assert_eq!(session.trust_domain, "vakhta.internal");
        assert_eq!(
            session.to_uri(),
            "spiffe://vakhta.internal/host/host-a/session/sess-42"
        );
        assert!(session.authorizes_session(&HostId::new("host-a"), &SessionId::new("sess-42")));
        assert!(!session.authorizes_session(&HostId::new("host-b"), &SessionId::new("sess-42")));

        let human = SpiffeIdentity::parse("spiffe://vakhta.internal/human/john")
            .expect("valid human SPIFFE ID");
        assert!(human.authorizes_session(&HostId::new("host-b"), &SessionId::new("sess-99")));

        let guest = SpiffeIdentity::parse("spiffe://vakhta.internal/guest/reviewer-1")
            .expect("valid guest SPIFFE ID");
        assert!(!guest.authorizes_session(&HostId::new("host-a"), &SessionId::new("sess-42")));
    }

    #[test]
    fn rejects_malformed_or_traversal_spiffe_ids() {
        for bad in [
            "https://vakhta.internal/human/john",
            "spiffe://UPPER.DOMAIN/human/john",
            "spiffe://vakhta.internal/host/a/session/b?query=1",
            "spiffe://vakhta.internal/host/../session/b",
            "spiffe://vakhta.internal/unknown/role",
            "spiffe://vakhta.internal/host/a/session/",
        ] {
            assert!(
                SpiffeIdentity::parse(bad).is_err(),
                "expected parse failure for {bad}"
            );
        }
    }

    #[test]
    fn enforces_short_lived_ttl_policy_bounds() {
        let policy = CertTtlPolicy::default();
        assert_eq!(
            policy.validate_x509_ttl(Some(300)).expect("300s valid"),
            300
        );
        assert_eq!(policy.validate_x509_ttl(None).expect("default valid"), 900);
        assert!(matches!(
            policy.validate_x509_ttl(Some(0)),
            Err(IdentityError::ZeroTtl)
        ));
        assert!(matches!(
            policy.validate_x509_ttl(Some(86_400)),
            Err(IdentityError::TtlExceedsPolicy { kind: "X.509", .. })
        ));
        assert!(matches!(
            policy.validate_ssh_ttl(Some(7_200)),
            Err(IdentityError::TtlExceedsPolicy { kind: "SSH", .. })
        ));

        // OpenBao backdates NotBefore by 30s; 330s actual span for a 300s request is valid.
        assert_eq!(
            policy
                .verify_minted_x509_lifetime(1_000, 1_330, 300)
                .expect("330s within 60s skew"),
            330
        );
        // A 10-hour minted cert is rejected even if a misconfigured CA issued it.
        assert!(matches!(
            policy.verify_minted_x509_lifetime(1_000, 37_000, 300),
            Err(IdentityError::MintedLifetimeExceedsPolicy { .. })
        ));
    }
}
