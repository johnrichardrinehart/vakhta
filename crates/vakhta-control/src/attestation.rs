use base64::Engine as _;
use rustls::SignatureScheme;
use rustls::crypto::aws_lc_rs;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use vakhta_core::identity::{DeviceKeyAlgorithm, HardwareKeyKind};
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::device_auth::{DeviceAuthError, parse_ec_spki_pem, verify_ecdsa_spki_signature};

/// TPM 2.0 magic header constant (`TPM_GENERATED_VALUE`).
const TPM_GENERATED_VALUE: u32 = 0xFF54_4347;
/// `TPM_ST_ATTEST_CERTIFY`.
const TPM_ST_ATTEST_CERTIFY: u16 = 0x8017;
/// `TPM_ALG_ECC` and `TPM_ALG_SHA256` and `TPM_ECC_NIST_P256`.
const TPM_ALG_SHA256: u16 = 0x000B;
const TPM_ALG_ECC: u16 = 0x0023;
const TPM_ECC_NIST_P256: u16 = 0x0003;

/// `TPMA_OBJECT` bit flags required to prove a non-exportable TPM-generated signing key.
const TPMA_OBJECT_FIXED_TPM: u32 = 1 << 1;
const TPMA_OBJECT_FIXED_PARENT: u32 = 1 << 4;
const TPMA_OBJECT_SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
const TPMA_OBJECT_USER_WITH_AUTH: u32 = 1 << 6;
const TPMA_OBJECT_SIGN: u32 = 1 << 18;

/// Android Key Attestation X.509 extension OID (`1.3.6.1.4.1.11129.2.1.17`).
const OID_ANDROID_KEY_ATTESTATION: &str = "1.3.6.1.4.1.11129.2.1.17";

/// Known Google Hardware Key Attestation Root CA SPKI SHA-256 hex fingerprints.
const GOOGLE_ATTESTATION_ROOT_SPKI_SHA256: &[&str] = &[
    // Google Android RKP Key Attestation CA1 (ECDSA P-384, 2025-2035)
    "3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec",
    // Google Hardware Attestation Root CA (RSA-4096, serial f92009e853b6b045)
    "834e84c5218a1d78a09d0b1a9f06285a03c85c5e5490b33883e3b46971b95758",
    // Google Hardware Attestation Root CA (ECDSA P-384, serial c8a2e9bccf597c2fb6dc4bbad3871ff)
    "a09612f539d4512e8e9f8fb3f273c2a4217eb0a50e0e00462e8e92662f0eb888",
];

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn read_u16_be(buf: &[u8], pos: &mut usize) -> Result<u16, DeviceAuthError> {
    if *pos + 2 > buf.len() {
        return Err(DeviceAuthError::InvalidInput(
            "truncated TPM structure reading u16".into(),
        ));
    }
    let val = u16::from_be_bytes([buf[*pos], buf[*pos + 1]]);
    *pos += 2;
    Ok(val)
}

fn read_u32_be(buf: &[u8], pos: &mut usize) -> Result<u32, DeviceAuthError> {
    if *pos + 4 > buf.len() {
        return Err(DeviceAuthError::InvalidInput(
            "truncated TPM structure reading u32".into(),
        ));
    }
    let val = u32::from_be_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]);
    *pos += 4;
    Ok(val)
}

fn read_tpm2b<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], DeviceAuthError> {
    let len = usize::from(read_u16_be(buf, pos)?);
    if *pos + len > buf.len() {
        return Err(DeviceAuthError::InvalidInput(
            "truncated TPM2B buffer".into(),
        ));
    }
    let slice = &buf[*pos..*pos + len];
    *pos += len;
    Ok(slice)
}

fn skip_bytes(buf: &[u8], pos: &mut usize, n: usize) -> Result<(), DeviceAuthError> {
    if *pos + n > buf.len() {
        return Err(DeviceAuthError::InvalidInput(
            "truncated TPM structure".into(),
        ));
    }
    *pos += n;
    Ok(())
}

struct ParsedTpmPublic {
    tpmt_public: Vec<u8>,
    object_attributes: u32,
    auth_policy: Vec<u8>,
    uncompressed_ec_point: Vec<u8>,
}

fn parse_tpm2b_public_ecc_p256(raw: &[u8]) -> Result<ParsedTpmPublic, DeviceAuthError> {
    let mut pos = 0usize;
    let tpmt_public =
        if raw.len() >= 2 && usize::from(u16::from_be_bytes([raw[0], raw[1]])) + 2 == raw.len() {
            read_tpm2b(raw, &mut pos)?
        } else {
            raw
        };

    let mut p = 0usize;
    let key_type = read_u16_be(tpmt_public, &mut p)?;
    if key_type != TPM_ALG_ECC {
        return Err(DeviceAuthError::InvalidInput(format!(
            "unsupported TPM key type 0x{key_type:04x} (expected ECC 0x0023)"
        )));
    }
    let name_alg = read_u16_be(tpmt_public, &mut p)?;
    if name_alg != TPM_ALG_SHA256 {
        return Err(DeviceAuthError::InvalidInput(format!(
            "unsupported TPM nameAlg 0x{name_alg:04x} (expected SHA-256 0x000b)"
        )));
    }
    let object_attributes = read_u32_be(tpmt_public, &mut p)?;
    let auth_policy = read_tpm2b(tpmt_public, &mut p)?.to_vec();

    // TPMS_ECC_PARMS:
    //   TPMT_SYM_DEF_OBJECT symmetric (u16 alg; if != TPM_ALG_NULL 0x0010, extra fields)
    //   TPMT_ECC_SCHEME scheme (u16 alg; if != 0x0010, u16 hashAlg)
    //   TPMI_ECC_CURVE curveID (u16)
    //   TPMT_KDF_SCHEME kdf (u16 alg; if != 0x0010, u16 hashAlg)
    let sym_alg = read_u16_be(tpmt_public, &mut p)?;
    if sym_alg != 0x0010 {
        // Non-null symmetric definition: keyBits(u16) + mode(u16)
        skip_bytes(tpmt_public, &mut p, 4)?;
    }
    let scheme_alg = read_u16_be(tpmt_public, &mut p)?;
    if scheme_alg != 0x0010 {
        let _scheme_hash = read_u16_be(tpmt_public, &mut p)?;
    }
    let curve_id = read_u16_be(tpmt_public, &mut p)?;
    if curve_id != TPM_ECC_NIST_P256 {
        return Err(DeviceAuthError::InvalidInput(format!(
            "unsupported TPM ECC curve 0x{curve_id:04x} (expected NIST P-256 0x0003)"
        )));
    }
    let kdf_alg = read_u16_be(tpmt_public, &mut p)?;
    if kdf_alg != 0x0010 {
        let _kdf_hash = read_u16_be(tpmt_public, &mut p)?;
    }

    // TPMS_ECC_POINT unique: TPM2B_ECC_PARAMETER x, TPM2B_ECC_PARAMETER y
    let x = read_tpm2b(tpmt_public, &mut p)?;
    let y = read_tpm2b(tpmt_public, &mut p)?;
    if x.len() > 32 || y.len() > 32 {
        return Err(DeviceAuthError::InvalidInput(
            "invalid P-256 coordinate length in TPM2B_PUBLIC".into(),
        ));
    }
    let mut point = vec![0u8; 65];
    point[0] = 0x04;
    point[1 + (32 - x.len())..33].copy_from_slice(x);
    point[33 + (32 - y.len())..65].copy_from_slice(y);

    Ok(ParsedTpmPublic {
        tpmt_public: tpmt_public.to_vec(),
        object_attributes,
        auth_policy,
        uncompressed_ec_point: point,
    })
}

fn parse_tpms_attest_certify_name(attest: &[u8]) -> Result<Vec<u8>, DeviceAuthError> {
    let mut pos = 0usize;
    let magic = read_u32_be(attest, &mut pos)?;
    if magic != TPM_GENERATED_VALUE {
        return Err(DeviceAuthError::SignatureFailed(format!(
            "invalid TPMS_ATTEST magic 0x{magic:08x} (expected 0xff544347)"
        )));
    }
    let attest_type = read_u16_be(attest, &mut pos)?;
    if attest_type != TPM_ST_ATTEST_CERTIFY {
        return Err(DeviceAuthError::SignatureFailed(format!(
            "unexpected TPMS_ATTEST type 0x{attest_type:04x} (expected TPM_ST_ATTEST_CERTIFY 0x8017)"
        )));
    }
    let _qualified_signer = read_tpm2b(attest, &mut pos)?;
    let _extra_data = read_tpm2b(attest, &mut pos)?;
    // TPMS_CLOCK_INFO (17 bytes) + firmwareVersion (8 bytes)
    skip_bytes(attest, &mut pos, 17 + 8)?;
    // TPMS_CERTIFY_INFO: name (TPM2B_NAME) + qualifiedName (TPM2B_NAME)
    let certified_name = read_tpm2b(attest, &mut pos)?.to_vec();
    let _qualified_name = read_tpm2b(attest, &mut pos)?;
    Ok(certified_name)
}

/// Cryptographically verify TPM 2.0 `tpm2_certify` attestation when provided.
pub fn verify_tpm2_attestation(
    public_key_pem: &str,
    attestation: &Value,
) -> Result<Option<Value>, DeviceAuthError> {
    let Some(obj) = attestation.as_object() else {
        return Ok(None);
    };
    let (Some(ak_pub_pem), Some(key_pub_b64), Some(tpms_attest_b64), Some(attest_sig_b64)) = (
        obj.get("ak_pub_pem").and_then(Value::as_str),
        obj.get("key_pub_b64").and_then(Value::as_str),
        obj.get("tpms_attest_b64").and_then(Value::as_str),
        obj.get("attest_sig_b64").and_then(Value::as_str),
    ) else {
        return Ok(None);
    };

    let b64 = base64::engine::general_purpose::STANDARD;
    let key_pub_bytes = b64.decode(key_pub_b64.trim()).map_err(|err| {
        DeviceAuthError::InvalidInput(format!("invalid key_pub_b64 in TPM attestation: {err}"))
    })?;
    let tpms_attest = b64.decode(tpms_attest_b64.trim()).map_err(|err| {
        DeviceAuthError::InvalidInput(format!("invalid tpms_attest_b64 in TPM attestation: {err}"))
    })?;
    let attest_sig = b64.decode(attest_sig_b64.trim()).map_err(|err| {
        DeviceAuthError::InvalidInput(format!("invalid attest_sig_b64 in TPM attestation: {err}"))
    })?;

    // 1. Verify AK ECDSA signature over TPMS_ATTEST.
    let (_, ak_alg, ak_fp) = parse_ec_spki_pem(ak_pub_pem, None)?;
    verify_ecdsa_spki_signature(ak_pub_pem, ak_alg, &tpms_attest, &attest_sig)?;

    // 2. Parse TPMS_ATTEST and TPM2B_PUBLIC, verify certified Name == 0x000b || SHA256(TPMT_PUBLIC).
    let certified_name = parse_tpms_attest_certify_name(&tpms_attest)?;
    let parsed_pub = parse_tpm2b_public_ecc_p256(&key_pub_bytes)?;
    let mut expected_name = Vec::with_capacity(34);
    expected_name.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    expected_name.extend_from_slice(&Sha256::digest(&parsed_pub.tpmt_public));
    if certified_name != expected_name {
        return Err(DeviceAuthError::SignatureFailed(
            "TPM certified object Name does not match TPMT_PUBLIC digest".into(),
        ));
    }

    // 3. Enforce hardware non-exportable attributes in certified TPMT_PUBLIC.
    let attrs = parsed_pub.object_attributes;
    let required = TPMA_OBJECT_FIXED_TPM
        | TPMA_OBJECT_FIXED_PARENT
        | TPMA_OBJECT_SENSITIVE_DATA_ORIGIN
        | TPMA_OBJECT_SIGN;
    if (attrs & required) != required {
        return Err(DeviceAuthError::InvalidInput(format!(
            "TPM key attributes 0x{attrs:08x} missing required fixedtpm|fixedparent|sensitivedataorigin|sign flags"
        )));
    }

    // 4. Verify the certified TPMT_PUBLIC coordinates exactly match the enrolled public_key_pem.
    let (enrolled_point, _, _) =
        parse_ec_spki_pem(public_key_pem, Some(DeviceKeyAlgorithm::EcdsaP256Sha256))?;
    if enrolled_point != parsed_pub.uncompressed_ec_point {
        return Err(DeviceAuthError::SignatureFailed(
            "TPM certified public key point does not match enrolled public_key_pem".into(),
        ));
    }

    let user_with_auth = (attrs & TPMA_OBJECT_USER_WITH_AUTH) != 0;
    let pcr_policy_bound = parsed_pub.auth_policy.len() == 32 && !user_with_auth;

    // 5. Optional EK certificate inspection.
    let ek_cert_issuer = obj
        .get("ek_cert_pem")
        .and_then(Value::as_str)
        .and_then(|pem| parse_x509_pem(pem.as_bytes()).ok())
        .and_then(|(_, block)| {
            X509Certificate::from_der(&block.contents)
                .ok()
                .map(|(_, cert)| cert.issuer().to_string())
        });

    Ok(Some(json!({
        "verified": true,
        "method": "tpm2_certify",
        "ak_fingerprint": ak_fp,
        "object_attributes_hex": format!("0x{attrs:08x}"),
        "fixed_tpm": true,
        "fixed_parent": true,
        "sensitive_data_origin": true,
        "user_with_auth": user_with_auth,
        "pcr_policy_bound": pcr_policy_bound,
        "auth_policy_sha256": if parsed_pub.auth_policy.is_empty() {
            Value::Null
        } else {
            Value::String(hex_lower(&parsed_pub.auth_policy))
        },
        "pcr_list": obj.get("pcr_list").cloned().unwrap_or(Value::Null),
        "ek_cert_issuer": ek_cert_issuer,
    })))
}

fn verify_x509_link(
    child: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
) -> Result<(), DeviceAuthError> {
    let sig_oid = child.signature_algorithm.algorithm.to_id_string();
    let scheme = match sig_oid.as_str() {
        "1.2.840.10045.4.3.2" => SignatureScheme::ECDSA_NISTP256_SHA256,
        "1.2.840.10045.4.3.3" => SignatureScheme::ECDSA_NISTP384_SHA384,
        "1.2.840.113549.1.1.11" => SignatureScheme::RSA_PKCS1_SHA256,
        "1.2.840.113549.1.1.12" => SignatureScheme::RSA_PKCS1_SHA384,
        "1.2.840.113549.1.1.13" => SignatureScheme::RSA_PKCS1_SHA512,
        other => {
            return Err(DeviceAuthError::SignatureFailed(format!(
                "unsupported X.509 signature algorithm OID '{other}' in attestation chain"
            )));
        }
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
                "no aws-lc-rs verifier for signature scheme {scheme:?}"
            ))
        })?;
    let pub_key_bytes = issuer.public_key().subject_public_key.data.as_ref();
    let tbs = child.tbs_certificate.as_ref();
    let sig = child.signature_value.data.as_ref();
    verifier
        .verify_signature(pub_key_bytes, tbs, sig)
        .map_err(|_| {
            DeviceAuthError::SignatureFailed(format!(
                "X.509 signature verification failed for '{}' issued by '{}'",
                child.subject(),
                issuer.subject()
            ))
        })
}

/// Minimal ASN.1 DER TLV reader used to inspect the Android Key Attestation extension.
struct DerTlv<'a> {
    tag_class: u8,
    constructed: bool,
    tag_number: u32,
    value: &'a [u8],
}

fn read_der_tlv<'a>(buf: &'a [u8], pos: &mut usize) -> Result<DerTlv<'a>, DeviceAuthError> {
    if *pos >= buf.len() {
        return Err(DeviceAuthError::InvalidInput(
            "unexpected EOF reading ASN.1 DER TLV".into(),
        ));
    }
    let first = buf[*pos];
    *pos += 1;
    let tag_class = first >> 6;
    let constructed = (first & 0x20) != 0;
    let mut tag_number = u32::from(first & 0x1F);
    if tag_number == 0x1F {
        tag_number = 0;
        loop {
            if *pos >= buf.len() {
                return Err(DeviceAuthError::InvalidInput(
                    "truncated high-tag-number in ASN.1 DER".into(),
                ));
            }
            let b = buf[*pos];
            *pos += 1;
            tag_number = (tag_number << 7) | u32::from(b & 0x7F);
            if (b & 0x80) == 0 {
                break;
            }
        }
    }

    if *pos >= buf.len() {
        return Err(DeviceAuthError::InvalidInput(
            "truncated ASN.1 DER length".into(),
        ));
    }
    let len_byte = buf[*pos];
    *pos += 1;
    let len = if (len_byte & 0x80) == 0 {
        usize::from(len_byte)
    } else {
        let count = usize::from(len_byte & 0x7F);
        if count == 0 || count > 4 || *pos + count > buf.len() {
            return Err(DeviceAuthError::InvalidInput(
                "invalid ASN.1 DER length octets".into(),
            ));
        }
        let mut l = 0usize;
        for _ in 0..count {
            l = (l << 8) | usize::from(buf[*pos]);
            *pos += 1;
        }
        l
    };
    if *pos + len > buf.len() {
        return Err(DeviceAuthError::InvalidInput(
            "ASN.1 DER value exceeds buffer length".into(),
        ));
    }
    let value = &buf[*pos..*pos + len];
    *pos += len;
    Ok(DerTlv {
        tag_class,
        constructed,
        tag_number,
        value,
    })
}

fn der_uint(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 8 {
        return None;
    }
    let mut v = 0u64;
    for &b in bytes {
        v = (v << 8) | u64::from(b);
    }
    Some(v)
}

#[derive(Debug, Default)]
struct AndroidAttestationSummary {
    attestation_security_level: u64,
    keymaster_security_level: u64,
    challenge: String,
    no_auth_required: bool,
    user_auth_type: Option<u64>,
    auth_timeout_secs: Option<u64>,
    device_locked: Option<bool>,
    verified_boot_state: Option<u64>,
}

fn parse_android_key_description(
    ext_der: &[u8],
) -> Result<AndroidAttestationSummary, DeviceAuthError> {
    let mut top_pos = 0usize;
    let seq = read_der_tlv(ext_der, &mut top_pos)?;
    if seq.tag_class != 0 || !seq.constructed || seq.tag_number != 16 {
        return Err(DeviceAuthError::InvalidInput(
            "Android Key Attestation extension is not a DER SEQUENCE".into(),
        ));
    }
    let mut pos = 0usize;
    let _att_ver = read_der_tlv(seq.value, &mut pos)?;
    let att_sec = read_der_tlv(seq.value, &mut pos)?;
    let _km_ver = read_der_tlv(seq.value, &mut pos)?;
    let km_sec = read_der_tlv(seq.value, &mut pos)?;
    let challenge = read_der_tlv(seq.value, &mut pos)?;
    let _unique_id = read_der_tlv(seq.value, &mut pos)?;
    let _sw_enforced = read_der_tlv(seq.value, &mut pos)?;
    let tee_enforced = read_der_tlv(seq.value, &mut pos)?;

    let mut out = AndroidAttestationSummary {
        attestation_security_level: der_uint(att_sec.value).unwrap_or(0),
        keymaster_security_level: der_uint(km_sec.value).unwrap_or(0),
        challenge: String::from_utf8_lossy(challenge.value).into_owned(),
        ..Default::default()
    };

    // Walk context-specific EXPLICIT tags inside teeEnforced AuthorizationList SEQUENCE.
    let mut tpos = 0usize;
    while tpos < tee_enforced.value.len() {
        let field = read_der_tlv(tee_enforced.value, &mut tpos)?;
        if field.tag_class != 2 {
            continue;
        }
        match field.tag_number {
            503 => out.no_auth_required = true,
            504 => {
                let mut inner = 0usize;
                if let Ok(iv) = read_der_tlv(field.value, &mut inner) {
                    out.user_auth_type = der_uint(iv.value);
                }
            }
            505 => {
                let mut inner = 0usize;
                if let Ok(iv) = read_der_tlv(field.value, &mut inner) {
                    out.auth_timeout_secs = der_uint(iv.value);
                }
            }
            704 => {
                // RootOfTrust ::= SEQUENCE { verifiedBootKey OCTET STRING, deviceLocked BOOLEAN, verifiedBootState ENUMERATED, ... }
                let mut rpos = 0usize;
                if let Ok(rseq) = read_der_tlv(field.value, &mut rpos) {
                    let mut fp = 0usize;
                    let _vbk = read_der_tlv(rseq.value, &mut fp);
                    if let Ok(locked) = read_der_tlv(rseq.value, &mut fp) {
                        out.device_locked = locked.value.first().map(|b| *b != 0);
                    }
                    if let Ok(state) = read_der_tlv(rseq.value, &mut fp) {
                        out.verified_boot_state = der_uint(state.value);
                    }
                }
            }
            _ => {}
        }
    }

    Ok(out)
}

fn security_level_name(level: u64) -> &'static str {
    match level {
        0 => "software",
        1 => "tee",
        2 => "strongbox",
        _ => "unknown",
    }
}

fn verified_boot_state_name(state: u64) -> &'static str {
    match state {
        0 => "verified",
        1 => "self_signed",
        2 => "unverified",
        3 => "failed",
        _ => "unknown",
    }
}

/// Cryptographically verify an Android Key Attestation X.509 certificate chain and extension.
pub fn verify_android_key_attestation(
    public_key_pem: &str,
    key_kind: HardwareKeyKind,
    attestation: &Value,
) -> Result<Option<Value>, DeviceAuthError> {
    let Some(chain_arr) = attestation
        .get("attestation_chain_pem")
        .and_then(Value::as_array)
    else {
        return Ok(None);
    };
    if chain_arr.is_empty() {
        return Ok(None);
    }

    let mut cert_ders: Vec<Vec<u8>> = Vec::with_capacity(chain_arr.len());
    for entry in chain_arr {
        let pem = entry.as_str().ok_or_else(|| {
            DeviceAuthError::InvalidInput(
                "attestation_chain_pem entries must be PEM strings".into(),
            )
        })?;
        let (_, block) = parse_x509_pem(pem.as_bytes()).map_err(|err| {
            DeviceAuthError::InvalidInput(format!("invalid PEM in attestation_chain_pem: {err}"))
        })?;
        cert_ders.push(block.contents);
    }
    if cert_ders.len() < 2 {
        return Err(DeviceAuthError::InvalidInput(
            "Android attestation chain must contain at least leaf and issuer certificates".into(),
        ));
    }

    let mut certs: Vec<X509Certificate<'_>> = Vec::with_capacity(cert_ders.len());
    for der in &cert_ders {
        let (_, cert) = X509Certificate::from_der(der).map_err(|err| {
            DeviceAuthError::InvalidInput(format!("invalid X.509 DER in attestation chain: {err}"))
        })?;
        certs.push(cert);
    }

    // 1. Leaf certificate public key MUST match the enrolled public_key_pem SPKI DER.
    let (_, enrolled_pem) = parse_x509_pem(public_key_pem.as_bytes())
        .map_err(|err| DeviceAuthError::InvalidInput(format!("invalid public_key_pem: {err}")))?;
    let leaf_spki_der = certs[0].public_key().raw;
    if leaf_spki_der != enrolled_pem.contents.as_slice() {
        return Err(DeviceAuthError::SignatureFailed(
            "Android attestation leaf public key does not match enrolled public_key_pem".into(),
        ));
    }

    // 2. Cryptographically verify every signature link in the X.509 chain.
    for i in 0..certs.len() - 1 {
        verify_x509_link(&certs[i], &certs[i + 1])?;
    }
    let root = certs.last().expect("len >= 2");
    if root.subject() == root.issuer() {
        verify_x509_link(root, root)?;
    }

    let root_spki_sha256 = hex_lower(&Sha256::digest(root.public_key().raw));
    let google_root_verified =
        GOOGLE_ATTESTATION_ROOT_SPKI_SHA256.contains(&root_spki_sha256.as_str());

    // 3. Parse and enforce Android Key Attestation extension on the leaf certificate.
    let att_ext = certs[0]
        .extensions()
        .iter()
        .find(|ext| ext.oid.to_id_string() == OID_ANDROID_KEY_ATTESTATION)
        .ok_or_else(|| {
            DeviceAuthError::InvalidInput(
                "Android attestation leaf certificate missing Key Attestation extension 1.3.6.1.4.1.11129.2.1.17".into(),
            )
        })?;
    let summary = parse_android_key_description(att_ext.value)?;

    if summary.attestation_security_level == 0 || summary.keymaster_security_level == 0 {
        return Err(DeviceAuthError::InvalidInput(
            "Android key attestation reports software-only backing (hardware StrongBox or TEE required)".into(),
        ));
    }
    if key_kind == HardwareKeyKind::AndroidStrongbox && summary.attestation_security_level < 2 {
        return Err(DeviceAuthError::InvalidInput(format!(
            "device claimed android_strongbox, but attestation reports {}",
            security_level_name(summary.attestation_security_level)
        )));
    }

    let user_auth_enforced = !summary.no_auth_required
        && (summary.user_auth_type.is_some() || summary.auth_timeout_secs.is_some());

    Ok(Some(json!({
        "verified": true,
        "method": "android_key_attestation",
        "chain_length": certs.len(),
        "chain_signatures_verified": true,
        "google_root_verified": google_root_verified,
        "root_subject": root.subject().to_string(),
        "root_spki_sha256": root_spki_sha256,
        "attestation_security_level": security_level_name(summary.attestation_security_level),
        "keymaster_security_level": security_level_name(summary.keymaster_security_level),
        "challenge": summary.challenge,
        "user_auth_enforced": user_auth_enforced,
        "user_auth_type": summary.user_auth_type,
        "auth_timeout_secs": summary.auth_timeout_secs,
        "device_locked": summary.device_locked,
        "verified_boot_state": summary.verified_boot_state.map(verified_boot_state_name),
    })))
}

/// Dispatch hardware attestation verification for an enrolling device and annotate the stored
/// attestation JSON with a `"verification"` block when cryptographic evidence is provided.
pub fn verify_and_annotate_attestation(
    key_kind: HardwareKeyKind,
    public_key_pem: &str,
    mut attestation: Value,
) -> Result<Value, DeviceAuthError> {
    let verification = match key_kind {
        HardwareKeyKind::Tpm2 => verify_tpm2_attestation(public_key_pem, &attestation)?,
        HardwareKeyKind::AndroidStrongbox | HardwareKeyKind::AndroidTee => {
            verify_android_key_attestation(public_key_pem, key_kind, &attestation)?
        }
        _ => None,
    };
    if let Some(v) = verification {
        if let Some(obj) = attestation.as_object_mut() {
            obj.insert("verification".to_string(), v);
        }
    }
    Ok(attestation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
    use rustls::pki_types::PrivateKeyDer;

    fn build_synthetic_tpm2b_public_p256(
        attrs: u32,
        auth_policy: &[u8],
        raw_uncompressed_point: &[u8],
    ) -> Vec<u8> {
        let mut tpmt = Vec::new();
        tpmt.extend_from_slice(&TPM_ALG_ECC.to_be_bytes());
        tpmt.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        tpmt.extend_from_slice(&attrs.to_be_bytes());
        tpmt.extend_from_slice(&(auth_policy.len() as u16).to_be_bytes());
        tpmt.extend_from_slice(auth_policy);
        tpmt.extend_from_slice(&0x0010u16.to_be_bytes()); // sym = NULL
        tpmt.extend_from_slice(&0x0018u16.to_be_bytes()); // scheme = ECDSA
        tpmt.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        tpmt.extend_from_slice(&TPM_ECC_NIST_P256.to_be_bytes());
        tpmt.extend_from_slice(&0x0010u16.to_be_bytes()); // kdf = NULL
        tpmt.extend_from_slice(&32u16.to_be_bytes());
        tpmt.extend_from_slice(&raw_uncompressed_point[1..33]);
        tpmt.extend_from_slice(&32u16.to_be_bytes());
        tpmt.extend_from_slice(&raw_uncompressed_point[33..65]);

        let mut tpm2b = Vec::with_capacity(2 + tpmt.len());
        tpm2b.extend_from_slice(&(tpmt.len() as u16).to_be_bytes());
        tpm2b.extend_from_slice(&tpmt);
        tpm2b
    }

    fn build_synthetic_tpms_attest_certify(tpmt_public: &[u8]) -> Vec<u8> {
        let mut name = Vec::with_capacity(34);
        name.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        name.extend_from_slice(&Sha256::digest(tpmt_public));

        let mut att = Vec::new();
        att.extend_from_slice(&TPM_GENERATED_VALUE.to_be_bytes());
        att.extend_from_slice(&TPM_ST_ATTEST_CERTIFY.to_be_bytes());
        att.extend_from_slice(&2u16.to_be_bytes());
        att.extend_from_slice(&[0x00, 0x0B]); // qualifiedSigner
        att.extend_from_slice(&0u16.to_be_bytes()); // extraData
        att.extend_from_slice(&[0u8; 17 + 8]); // clockInfo + firmwareVersion
        att.extend_from_slice(&(name.len() as u16).to_be_bytes());
        att.extend_from_slice(&name);
        att.extend_from_slice(&(name.len() as u16).to_be_bytes());
        att.extend_from_slice(&name);
        att
    }

    #[test]
    fn verifies_tpm2_certify_pcr_policy_and_rejects_exportable_or_tampered_key() {
        let device_kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("device kp");
        let ak_kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("ak kp");
        let (point, _, _) = parse_ec_spki_pem(
            &device_kp.public_key_pem(),
            Some(DeviceKeyAlgorithm::EcdsaP256Sha256),
        )
        .expect("point");

        let policy = [0xABu8; 32];
        let good_attrs = TPMA_OBJECT_FIXED_TPM
            | TPMA_OBJECT_FIXED_PARENT
            | TPMA_OBJECT_SENSITIVE_DATA_ORIGIN
            | TPMA_OBJECT_SIGN;
        let key_pub = build_synthetic_tpm2b_public_p256(good_attrs, &policy, &point);
        let tpms_attest = build_synthetic_tpms_attest_certify(&key_pub[2..]);

        let sign_ak = |msg: &[u8]| -> Vec<u8> {
            let priv_der = PrivateKeyDer::try_from(ak_kp.serialize_der()).expect("priv");
            let sk = aws_lc_rs::sign::any_supported_type(&priv_der).expect("sk");
            sk.choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
                .expect("scheme")
                .sign(msg)
                .expect("sign")
        };
        let b64 = base64::engine::general_purpose::STANDARD;
        let good_sig = sign_ak(&tpms_attest);
        let att = json!({
            "ak_pub_pem": ak_kp.public_key_pem(),
            "key_pub_b64": b64.encode(&key_pub),
            "tpms_attest_b64": b64.encode(&tpms_attest),
            "attest_sig_b64": b64.encode(&good_sig),
            "pcr_list": "sha256:7",
        });

        let verified = verify_tpm2_attestation(&device_kp.public_key_pem(), &att)
            .expect("verify")
            .expect("some");
        assert_eq!(verified["verified"], true);
        assert_eq!(verified["fixed_tpm"], true);
        assert_eq!(verified["pcr_policy_bound"], true);

        // Key missing FIXED_TPM (exportable/software key) must be rejected!
        let bad_key_pub = build_synthetic_tpm2b_public_p256(TPMA_OBJECT_SIGN, &policy, &point);
        let bad_attest = build_synthetic_tpms_attest_certify(&bad_key_pub[2..]);
        let bad_sig = sign_ak(&bad_attest);
        let bad_att = json!({
            "ak_pub_pem": ak_kp.public_key_pem(),
            "key_pub_b64": b64.encode(&bad_key_pub),
            "tpms_attest_b64": b64.encode(&bad_attest),
            "attest_sig_b64": b64.encode(&bad_sig),
        });
        assert!(verify_tpm2_attestation(&device_kp.public_key_pem(), &bad_att).is_err());

        // Substituting a different enrolled public_key_pem must be rejected!
        let other_kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("other kp");
        assert!(verify_tpm2_attestation(&other_kp.public_key_pem(), &att).is_err());
    }
}
