use std::collections::BTreeMap;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use rustls::SignatureScheme;
use rustls::crypto::aws_lc_rs;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use vakhta_core::identity::{DeviceKeyAlgorithm, HardwareKeyKind, build_device_challenge_payload};
use vakhta_storage::pg::HardwareDeviceRecord;
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::FromDer;
use x509_parser::x509::SubjectPublicKeyInfo;

/// Default single-use challenge TTL (60 seconds).
pub const DEVICE_CHALLENGE_TTL_MS: u64 = 60_000;

/// Default maximum short-lived certificate TTL minted via device challenge exchange (1 hour).
pub const DEFAULT_DEVICE_MAX_CERT_TTL_SECS: u64 = 3600;

/// Hard upper bound on short-lived certificate TTL minted via device challenge exchange (24 hours).
pub const HARD_MAX_DEVICE_CERT_TTL_SECS: u64 = 24 * 3600;

/// NIST P-256 (`prime256v1`) and P-384 (`secp384r1`) curve parameter OIDs.
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_P256_CURVE: &str = "1.2.840.10045.3.1.7";
const OID_P384_CURVE: &str = "1.3.132.0.34";

static CHALLENGE_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Error)]
pub enum DeviceAuthError {
    #[error("invalid device configuration: {0}")]
    InvalidInput(String),
    #[error("hardware device '{0}' not found")]
    NotFound(String),
    #[error("hardware device '{0}' is disabled or revoked")]
    Revoked(String),
    #[error("challenge '{0}' not found, already used, or expired")]
    InvalidChallenge(String),
    #[error("hardware signature verification failed: {0}")]
    SignatureFailed(String),
}

/// Public challenge issued by `vakhtad` for a hardware key to sign.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceChallengeView {
    pub challenge_id: String,
    pub device_id: String,
    pub algorithm: String,
    pub nonce: String,
    pub signing_payload: String,
    pub expires_at_ms: u64,
    #[serde(default)]
    pub device_label: String,
    #[serde(default)]
    pub default_permissions: Vec<String>,
}

#[derive(Debug, Clone)]
struct PendingChallenge {
    device_id: String,
    signing_payload: String,
    expires_at_ms: u64,
}

/// Parse a PEM-encoded X.509 SubjectPublicKeyInfo (`-----BEGIN PUBLIC KEY-----`), validate its
/// EC curve against `expected_alg` (or infer the algorithm when `expected_alg` is `None`), and
/// return `(raw_uncompressed_ec_point, inferred_algorithm, "sha256:<hex>")`.
pub fn parse_ec_spki_pem(
    public_key_pem: &str,
    expected_alg: Option<DeviceKeyAlgorithm>,
) -> Result<(Vec<u8>, DeviceKeyAlgorithm, String), DeviceAuthError> {
    let (_, pem_block) = parse_x509_pem(public_key_pem.as_bytes()).map_err(|err| {
        DeviceAuthError::InvalidInput(format!("invalid public_key_pem PEM block: {err}"))
    })?;
    let der = pem_block.contents.as_slice();
    let (_, spki) = SubjectPublicKeyInfo::from_der(der).map_err(|err| {
        DeviceAuthError::InvalidInput(format!("invalid SubjectPublicKeyInfo DER: {err}"))
    })?;

    let alg_oid = spki.algorithm.algorithm.to_id_string();
    if alg_oid != OID_EC_PUBLIC_KEY {
        return Err(DeviceAuthError::InvalidInput(format!(
            "unsupported public key OID '{alg_oid}' (expected EC public key {OID_EC_PUBLIC_KEY})"
        )));
    }
    let curve_oid = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok())
        .map(|oid| oid.to_id_string())
        .ok_or_else(|| {
            DeviceAuthError::InvalidInput("missing EC curve OID in public key parameters".into())
        })?;

    let inferred = match curve_oid.as_str() {
        OID_P256_CURVE => DeviceKeyAlgorithm::EcdsaP256Sha256,
        OID_P384_CURVE => DeviceKeyAlgorithm::EcdsaP384Sha384,
        other => {
            return Err(DeviceAuthError::InvalidInput(format!(
                "unsupported EC curve OID '{other}' (expected P-256 or P-384)"
            )));
        }
    };
    if let Some(expected) = expected_alg {
        if expected != inferred {
            return Err(DeviceAuthError::InvalidInput(format!(
                "public key curve '{}' does not match declared algorithm '{}'",
                inferred.as_str(),
                expected.as_str()
            )));
        }
    }

    let raw_point = spki.subject_public_key.data.as_ref().to_vec();
    let expected_point_len = match inferred {
        DeviceKeyAlgorithm::EcdsaP256Sha256 => 65,
        DeviceKeyAlgorithm::EcdsaP384Sha384 => 97,
    };
    if raw_point.len() != expected_point_len || raw_point.first() != Some(&0x04) {
        return Err(DeviceAuthError::InvalidInput(format!(
            "expected uncompressed EC point of {expected_point_len} bytes, got {}",
            raw_point.len()
        )));
    }

    let digest = Sha256::digest(der);
    let mut fp = String::with_capacity(7 + 64);
    fp.push_str("sha256:");
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut fp, "{b:02x}");
    }

    Ok((raw_point, inferred, fp))
}

/// Verify an ASN.1 DER-encoded ECDSA signature against a stored PEM SubjectPublicKeyInfo using
/// `aws-lc-rs` via `rustls`'s verified `CryptoProvider`.
pub fn verify_ecdsa_spki_signature(
    public_key_pem: &str,
    alg: DeviceKeyAlgorithm,
    message: &[u8],
    signature_der: &[u8],
) -> Result<(), DeviceAuthError> {
    let (raw_point, _, _) = parse_ec_spki_pem(public_key_pem, Some(alg))?;
    let scheme = match alg {
        DeviceKeyAlgorithm::EcdsaP256Sha256 => SignatureScheme::ECDSA_NISTP256_SHA256,
        DeviceKeyAlgorithm::EcdsaP384Sha384 => SignatureScheme::ECDSA_NISTP384_SHA384,
    };
    let provider = aws_lc_rs::default_provider();
    let verifier = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(s, _)| *s == scheme)
        .and_then(|(_, algs)| algs.first().copied())
        .ok_or_else(|| {
            DeviceAuthError::SignatureFailed(format!(
                "no aws-lc-rs verifier registered for {}",
                alg.as_str()
            ))
        })?;

    verifier
        .verify_signature(&raw_point, message, signature_der)
        .map_err(|_| DeviceAuthError::SignatureFailed("invalid ECDSA signature".to_string()))
}

fn random_base64url(len: usize) -> Result<String, DeviceAuthError> {
    let mut buf = vec![0u8; len];
    aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut buf)
        .map_err(|_| DeviceAuthError::InvalidInput("secure RNG unavailable".to_string()))?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf))
}

/// Input parameters for enrolling a hardware-backed device identity.
#[derive(Debug, Clone)]
pub struct EnrollDeviceInput {
    pub device_id: Option<String>,
    pub owner_spiffe_id: String,
    pub label: String,
    pub key_kind: HardwareKeyKind,
    pub algorithm: Option<DeviceKeyAlgorithm>,
    pub public_key_pem: String,
    pub attestation: Value,
    pub default_permissions: Vec<String>,
    pub max_cert_ttl_secs: Option<u64>,
}

/// In-memory registry of enrolled hardware device public keys and active single-use challenges.
#[derive(Default)]
pub struct DeviceAuthRegistry {
    devices: RwLock<BTreeMap<String, HardwareDeviceRecord>>,
    challenges: RwLock<BTreeMap<String, PendingChallenge>>,
}

impl DeviceAuthRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace in-memory enrolled devices from persistent storage on startup.
    pub fn load_records(&self, records: Vec<HardwareDeviceRecord>) {
        let mut guard = self.devices.write().expect("device_auth lock poisoned");
        guard.clear();
        for rec in records {
            guard.insert(rec.device_id.clone(), rec);
        }
    }

    /// Validate and enroll (or update) a hardware-backed device public key.
    pub fn enroll(
        &self,
        input: EnrollDeviceInput,
        now_ms: u64,
    ) -> Result<HardwareDeviceRecord, DeviceAuthError> {
        let label = input.label.trim().to_string();
        if label.is_empty() || label.len() > 120 {
            return Err(DeviceAuthError::InvalidInput(
                "device label must be 1..=120 characters".to_string(),
            ));
        }
        let (_, alg, fingerprint) = parse_ec_spki_pem(&input.public_key_pem, input.algorithm)?;
        let verified_attestation = crate::attestation::verify_and_annotate_attestation(
            input.key_kind,
            &input.public_key_pem,
            input.attestation,
        )?;

        let mut guard = self.devices.write().expect("device_auth lock poisoned");
        let existing_by_fp = guard
            .values()
            .find(|d| d.public_key_fingerprint == fingerprint)
            .cloned();
        if let Some(ref existing) = existing_by_fp {
            if existing.owner_spiffe_id != input.owner_spiffe_id {
                return Err(DeviceAuthError::InvalidInput(
                    "public key is already enrolled by another principal".to_string(),
                ));
            }
        }

        let device_id = match input
            .device_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(explicit) => {
                if !explicit
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                    || explicit.len() > 80
                {
                    return Err(DeviceAuthError::InvalidInput(
                        "device_id must be 1..=80 chars in [A-Za-z0-9._-]".to_string(),
                    ));
                }
                if let Some(existing) = guard.get(explicit) {
                    if existing.owner_spiffe_id != input.owner_spiffe_id {
                        return Err(DeviceAuthError::InvalidInput(format!(
                            "device_id '{explicit}' is owned by another principal"
                        )));
                    }
                }
                explicit.to_string()
            }
            None => existing_by_fp
                .as_ref()
                .map(|d| d.device_id.clone())
                .unwrap_or_else(|| {
                    let short_fp = fingerprint
                        .strip_prefix("sha256:")
                        .unwrap_or(&fingerprint)
                        .chars()
                        .take(12)
                        .collect::<String>();
                    format!("dev-{}-{short_fp}", input.key_kind.as_str())
                }),
        };

        let max_cert_ttl_secs = input
            .max_cert_ttl_secs
            .unwrap_or(DEFAULT_DEVICE_MAX_CERT_TTL_SECS)
            .clamp(60, HARD_MAX_DEVICE_CERT_TTL_SECS);
        let created_at_ms = guard
            .get(&device_id)
            .map(|d| d.created_at_ms)
            .unwrap_or(now_ms);
        let last_used_at_ms = guard.get(&device_id).and_then(|d| d.last_used_at_ms);

        let rec = HardwareDeviceRecord {
            device_id: device_id.clone(),
            owner_spiffe_id: input.owner_spiffe_id,
            label,
            key_kind: input.key_kind.as_str().to_string(),
            algorithm: alg.as_str().to_string(),
            public_key_pem: input.public_key_pem.trim().to_string(),
            public_key_fingerprint: fingerprint,
            attestation: verified_attestation,
            default_permissions: input.default_permissions,
            max_cert_ttl_secs,
            enabled: true,
            created_at_ms,
            last_used_at_ms,
            revoked_at_ms: None,
        };
        guard.insert(device_id, rec.clone());
        Ok(rec)
    }

    /// List all devices belonging to `owner_spiffe_id`.
    #[must_use]
    pub fn list_for_owner(&self, owner_spiffe_id: &str) -> Vec<HardwareDeviceRecord> {
        let guard = self.devices.read().expect("device_auth lock poisoned");
        guard
            .values()
            .filter(|d| d.owner_spiffe_id == owner_spiffe_id)
            .cloned()
            .collect()
    }

    /// Update an enrolled device's allowed `default_permissions` ceiling.
    /// When `merge` is `true`, newly supplied permissions are unioned with the existing ceiling;
    /// when `merge` is `false`, `permissions` replaces the ceiling (`[]` defers to owner Cedar policy).
    pub fn update_permissions_for_owner(
        &self,
        owner_spiffe_id: &str,
        device_id: &str,
        permissions: Vec<String>,
        merge: bool,
    ) -> Result<HardwareDeviceRecord, DeviceAuthError> {
        let mut guard = self.devices.write().expect("device_auth lock poisoned");
        let existing = guard
            .get_mut(device_id)
            .ok_or_else(|| DeviceAuthError::NotFound(device_id.to_string()))?;
        if existing.owner_spiffe_id != owner_spiffe_id {
            return Err(DeviceAuthError::NotFound(device_id.to_string()));
        }
        let cleaned: Vec<String> = permissions
            .into_iter()
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect();
        if merge && !existing.default_permissions.is_empty() && !cleaned.is_empty() {
            let mut merged: std::collections::BTreeSet<String> =
                existing.default_permissions.iter().cloned().collect();
            merged.extend(cleaned);
            existing.default_permissions = merged.into_iter().collect();
        } else {
            let unique: std::collections::BTreeSet<String> = cleaned.into_iter().collect();
            existing.default_permissions = unique.into_iter().collect();
        }
        Ok(existing.clone())
    }

    /// Revoke and remove a device owned by `owner_spiffe_id`.
    pub fn revoke_for_owner(
        &self,
        owner_spiffe_id: &str,
        device_id: &str,
    ) -> Result<HardwareDeviceRecord, DeviceAuthError> {
        let mut guard = self.devices.write().expect("device_auth lock poisoned");
        let existing = guard
            .get(device_id)
            .ok_or_else(|| DeviceAuthError::NotFound(device_id.to_string()))?;
        if existing.owner_spiffe_id != owner_spiffe_id {
            return Err(DeviceAuthError::NotFound(device_id.to_string()));
        }
        Ok(guard.remove(device_id).expect("checked above"))
    }

    /// Issue a fresh single-use cryptographic challenge for an enrolled device (matched by
    /// `device_id` or `public_key_fingerprint`).
    pub fn create_challenge(
        &self,
        device_id: Option<&str>,
        fingerprint: Option<&str>,
        now_ms: u64,
    ) -> Result<DeviceChallengeView, DeviceAuthError> {
        let device = {
            let guard = self.devices.read().expect("device_auth lock poisoned");
            if let Some(id) = device_id.map(str::trim).filter(|s| !s.is_empty()) {
                guard
                    .get(id)
                    .cloned()
                    .ok_or_else(|| DeviceAuthError::NotFound(id.to_string()))?
            } else if let Some(fp) = fingerprint.map(str::trim).filter(|s| !s.is_empty()) {
                guard
                    .values()
                    .find(|d| d.public_key_fingerprint == fp)
                    .cloned()
                    .ok_or_else(|| DeviceAuthError::NotFound(fp.to_string()))?
            } else {
                return Err(DeviceAuthError::InvalidInput(
                    "device_id or public_key_fingerprint is required".to_string(),
                ));
            }
        };

        if !device.enabled || device.revoked_at_ms.is_some() {
            return Err(DeviceAuthError::Revoked(device.device_id));
        }

        let seq = CHALLENGE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let challenge_id = format!("chl-{now_ms:x}-{seq:x}");
        let nonce = random_base64url(32)?;
        let expires_at_ms = now_ms.saturating_add(DEVICE_CHALLENGE_TTL_MS);
        let signing_payload =
            build_device_challenge_payload(&challenge_id, &device.device_id, &nonce, expires_at_ms);

        {
            let mut ch = self.challenges.write().expect("challenges lock poisoned");
            ch.retain(|_, c| c.expires_at_ms > now_ms);
            ch.insert(
                challenge_id.clone(),
                PendingChallenge {
                    device_id: device.device_id.clone(),
                    signing_payload: signing_payload.clone(),
                    expires_at_ms,
                },
            );
        }

        Ok(DeviceChallengeView {
            challenge_id,
            device_id: device.device_id,
            algorithm: device.algorithm,
            nonce,
            signing_payload,
            expires_at_ms,
            device_label: device.label,
            default_permissions: device.default_permissions,
        })
    }

    /// Atomically consume `challenge_id`, verify the hardware ECDSA signature against the enrolled
    /// device's public key, update `last_used_at_ms`, and return the verified device record.
    pub fn verify_and_consume_challenge(
        &self,
        challenge_id: &str,
        device_id: &str,
        signature_b64: &str,
        now_ms: u64,
    ) -> Result<HardwareDeviceRecord, DeviceAuthError> {
        let pending = {
            let mut ch = self.challenges.write().expect("challenges lock poisoned");
            ch.retain(|_, c| c.expires_at_ms > now_ms);
            ch.remove(challenge_id.trim())
                .ok_or_else(|| DeviceAuthError::InvalidChallenge(challenge_id.to_string()))?
        };
        if pending.expires_at_ms <= now_ms || pending.device_id != device_id.trim() {
            return Err(DeviceAuthError::InvalidChallenge(challenge_id.to_string()));
        }

        let sig_der = base64::engine::general_purpose::STANDARD
            .decode(signature_b64.trim())
            .or_else(|_| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(signature_b64.trim())
            })
            .map_err(|err| {
                DeviceAuthError::SignatureFailed(format!("invalid base64 signature: {err}"))
            })?;

        let device = {
            let guard = self.devices.read().expect("device_auth lock poisoned");
            guard
                .get(&pending.device_id)
                .cloned()
                .ok_or_else(|| DeviceAuthError::NotFound(pending.device_id.clone()))?
        };
        if !device.enabled || device.revoked_at_ms.is_some() {
            return Err(DeviceAuthError::Revoked(device.device_id));
        }
        let alg = DeviceKeyAlgorithm::parse(&device.algorithm).ok_or_else(|| {
            DeviceAuthError::InvalidInput(format!("unsupported algorithm '{}'", device.algorithm))
        })?;

        verify_ecdsa_spki_signature(
            &device.public_key_pem,
            alg,
            pending.signing_payload.as_bytes(),
            &sig_der,
        )?;

        let mut guard = self.devices.write().expect("device_auth lock poisoned");
        let rec = guard
            .get_mut(&device.device_id)
            .ok_or_else(|| DeviceAuthError::NotFound(device.device_id.clone()))?;
        rec.last_used_at_ms = Some(now_ms);
        Ok(rec.clone())
    }
}

#[cfg(test)]
mod tests {
    use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384};
    use rustls::crypto::aws_lc_rs::sign::any_ecdsa_type;
    use rustls::pki_types::PrivateKeyDer;

    use super::*;

    fn sign_with_rcgen_key(key: &KeyPair, scheme: SignatureScheme, msg: &[u8]) -> String {
        let der = PrivateKeyDer::try_from(key.serialize_der()).expect("key der");
        let signing_key = any_ecdsa_type(&der).expect("aws-lc signing key");
        let signer = signing_key
            .choose_scheme(&[scheme])
            .expect("choose ecdsa scheme");
        let sig = signer.sign(msg).expect("sign");
        base64::engine::general_purpose::STANDARD.encode(sig)
    }

    #[test]
    fn enroll_challenge_verify_replay_and_revoke_for_p256_and_p384() {
        let reg = DeviceAuthRegistry::new();

        for (alg, rcgen_alg, scheme, kind) in [
            (
                DeviceKeyAlgorithm::EcdsaP256Sha256,
                &PKCS_ECDSA_P256_SHA256,
                SignatureScheme::ECDSA_NISTP256_SHA256,
                HardwareKeyKind::Tpm2,
            ),
            (
                DeviceKeyAlgorithm::EcdsaP384Sha384,
                &PKCS_ECDSA_P384_SHA384,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                HardwareKeyKind::AndroidStrongbox,
            ),
        ] {
            let kp = KeyPair::generate_for(rcgen_alg).expect("gen key");
            let pub_pem = kp.public_key_pem();

            let enrolled = reg
                .enroll(
                    EnrollDeviceInput {
                        device_id: None,
                        owner_spiffe_id: "spiffe://vakhta.internal/human/john".to_string(),
                        label: format!("test-{}", alg.as_str()),
                        key_kind: kind,
                        algorithm: Some(alg),
                        public_key_pem: pub_pem,
                        attestation: Value::Null,
                        default_permissions: vec!["session:list".to_string()],
                        max_cert_ttl_secs: Some(900),
                    },
                    10_000,
                )
                .expect("enroll");
            assert!(enrolled.public_key_fingerprint.starts_with("sha256:"));

            let ch = reg
                .create_challenge(Some(&enrolled.device_id), None, 11_000)
                .expect("challenge");
            let sig_b64 = sign_with_rcgen_key(&kp, scheme, ch.signing_payload.as_bytes());

            let verified = reg
                .verify_and_consume_challenge(
                    &ch.challenge_id,
                    &enrolled.device_id,
                    &sig_b64,
                    12_000,
                )
                .expect("verify");
            assert_eq!(verified.last_used_at_ms, Some(12_000));

            // Replay of the same challenge must fail.
            assert!(matches!(
                reg.verify_and_consume_challenge(
                    &ch.challenge_id,
                    &enrolled.device_id,
                    &sig_b64,
                    12_500,
                ),
                Err(DeviceAuthError::InvalidChallenge(_))
            ));

            // Tampered signature must fail.
            let ch2 = reg
                .create_challenge(None, Some(&enrolled.public_key_fingerprint), 13_000)
                .expect("challenge by fingerprint");
            let bad_sig = sign_with_rcgen_key(&kp, scheme, b"wrong-payload");
            assert!(matches!(
                reg.verify_and_consume_challenge(
                    &ch2.challenge_id,
                    &enrolled.device_id,
                    &bad_sig,
                    13_500,
                ),
                Err(DeviceAuthError::SignatureFailed(_))
            ));

            // Revocation blocks future challenges.
            reg.revoke_for_owner("spiffe://vakhta.internal/human/john", &enrolled.device_id)
                .expect("revoke");
            assert!(matches!(
                reg.create_challenge(Some(&enrolled.device_id), None, 14_000),
                Err(DeviceAuthError::NotFound(_))
            ));
        }
    }
}
