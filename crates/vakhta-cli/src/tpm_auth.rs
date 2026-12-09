use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ECDSA_P384_SHA384};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use vakhta_client::{CliError, ClientConnectionConfig, VakhtaClient};

/// Default lifetime (15 minutes) for short-lived OpenBao mTLS certificates minted via TPM 2.0.
pub const DEFAULT_TPM_CERT_TTL_SECS: u64 = 900;

/// Default RAM-cache duration (5 minutes) for the ephemeral TPM-minted client certificate.
pub const DEFAULT_TPM_CACHE_TTL_SECS: u64 = 300;

/// Parsed `~/.config/vakhta/config.toml` settings relevant to CLI connection and TPM 2.0 auth.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VakhtaCliConfig {
    pub server: Option<String>,
    pub tls_ca: Option<PathBuf>,
    pub relay_url: Option<String>,
    pub relay_invite_secret_file: Option<PathBuf>,
    pub tpm2: Option<Tpm2AuthConfig>,
}

/// `[auth.tpm2]` section of `~/.config/vakhta/config.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tpm2AuthConfig {
    pub device_id: String,
    pub label: Option<String>,
    pub key_pub: PathBuf,
    pub key_priv: PathBuf,
    pub public_key_pem: Option<PathBuf>,
    pub algorithm: String,
    pub cert_ttl_secs: u64,
    pub cache_ttl_secs: u64,
    pub tcti: Option<String>,
}

/// Generated TPM 2.0 sealed key artifacts.
#[derive(Debug, Clone)]
pub struct GeneratedTpmKey {
    pub key_pub: PathBuf,
    pub key_priv: PathBuf,
    pub public_key_pem_path: PathBuf,
    pub public_key_pem: String,
}

/// Active short-lived mTLS client certificate material stored in RAM (`$XDG_RUNTIME_DIR`).
#[derive(Debug, Clone)]
pub struct TpmSessionCert {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub spiffe_id: String,
    pub device_id: String,
    pub not_after_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedTpmMeta {
    server: String,
    device_id: String,
    spiffe_id: String,
    not_after_unix: u64,
    cache_until_unix: u64,
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Resolve the user's `vakhta` config file path (`$VAKHTA_CONFIG`, `$XDG_CONFIG_HOME/vakhta/config.toml`,
/// or `$HOME/.config/vakhta/config.toml`).
#[must_use]
pub fn default_config_path() -> PathBuf {
    if let Ok(explicit) = std::env::var("VAKHTA_CONFIG") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("vakhta").join("config.toml");
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home)
        .join(".config")
        .join("vakhta")
        .join("config.toml")
}

/// Directory for RAM-backed ephemeral session certificates (`$XDG_RUNTIME_DIR/vakhta`).
#[must_use]
pub fn runtime_cache_dir() -> PathBuf {
    if let Ok(rt) = std::env::var("XDG_RUNTIME_DIR") {
        let trimmed = rt.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("vakhta");
        }
    }
    // SAFETY: `getuid` has no preconditions or side effects.
    let uid = unsafe { libc::getuid() };
    std::env::temp_dir().join(format!("vakhta-runtime-{uid}"))
}

fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(raw)
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_double {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if ch == '#' && !in_single && !in_double {
            return &line[..idx];
        }
    }
    line
}

fn parse_toml_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(next) = chars.next() {
                    match next {
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        '\\' => out.push('\\'),
                        '"' => out.push('"'),
                        other => {
                            out.push('\\');
                            out.push(other);
                        }
                    }
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        return trimmed[1..trimmed.len() - 1].to_string();
    }
    trimmed.to_string()
}

fn escape_toml_string(val: &str) -> String {
    let mut out = String::with_capacity(val.len() + 2);
    out.push('"');
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Parse `~/.config/vakhta/config.toml` content into [`VakhtaCliConfig`].
#[must_use]
pub fn parse_cli_config_toml(contents: &str) -> VakhtaCliConfig {
    let mut section = String::new();
    let mut top: BTreeMap<String, String> = BTreeMap::new();
    let mut tpm: BTreeMap<String, String> = BTreeMap::new();

    for raw_line in contents.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_string();
        let val = parse_toml_scalar(v);
        if section.is_empty() {
            top.insert(key, val);
        } else if section == "auth.tpm2" {
            tpm.insert(key, val);
        }
    }

    let tpm2 = match (
        tpm.get("device_id").filter(|s| !s.is_empty()),
        tpm.get("key_pub").filter(|s| !s.is_empty()),
        tpm.get("key_priv").filter(|s| !s.is_empty()),
    ) {
        (Some(device_id), Some(key_pub), Some(key_priv)) => Some(Tpm2AuthConfig {
            device_id: device_id.clone(),
            label: tpm.get("label").filter(|s| !s.is_empty()).cloned(),
            key_pub: expand_tilde(key_pub),
            key_priv: expand_tilde(key_priv),
            public_key_pem: tpm
                .get("public_key_pem")
                .filter(|s| !s.is_empty())
                .map(|s| expand_tilde(s)),
            algorithm: tpm
                .get("algorithm")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| "ecdsa_p256_sha256".to_string()),
            cert_ttl_secs: tpm
                .get("cert_ttl_secs")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(DEFAULT_TPM_CERT_TTL_SECS),
            cache_ttl_secs: tpm
                .get("cache_ttl_secs")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(DEFAULT_TPM_CACHE_TTL_SECS),
            tcti: tpm.get("tcti").filter(|s| !s.is_empty()).cloned(),
        }),
        _ => None,
    };

    VakhtaCliConfig {
        server: top.get("server").filter(|s| !s.is_empty()).cloned(),
        tls_ca: top
            .get("tls_ca")
            .filter(|s| !s.is_empty())
            .map(|s| expand_tilde(s)),
        relay_url: top.get("relay_url").filter(|s| !s.is_empty()).cloned(),
        relay_invite_secret_file: top
            .get("relay_invite_secret_file")
            .filter(|s| !s.is_empty())
            .map(|s| expand_tilde(s)),
        tpm2,
    }
}

/// Load `~/.config/vakhta/config.toml` if it exists; returns defaults when absent.
#[must_use]
pub fn load_cli_config() -> (PathBuf, VakhtaCliConfig) {
    let path = default_config_path();
    let cfg = fs::read_to_string(&path)
        .map(|s| parse_cli_config_toml(&s))
        .unwrap_or_default();
    (path, cfg)
}

/// Persist connection settings and `[auth.tpm2]` into `config_path`, preserving unrelated sections
/// (such as `[attach]`).
pub fn write_cli_config_with_tpm2(
    config_path: &Path,
    server: &str,
    tls_ca: Option<&Path>,
    tpm: &Tpm2AuthConfig,
) -> Result<(), CliError> {
    let existing = fs::read_to_string(config_path).unwrap_or_default();
    let mut preserved_sections = Vec::new();
    let mut current_section = String::new();
    let mut keep_current = false;

    for raw_line in existing.lines() {
        let trimmed = strip_toml_comment(raw_line).trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            current_section = trimmed[1..trimmed.len() - 1].trim().to_string();
            keep_current = current_section != "auth.tpm2";
            if keep_current {
                preserved_sections.push(raw_line.to_string());
            }
            continue;
        }
        if current_section.is_empty() {
            if let Some((k, _)) = trimmed.split_once('=') {
                let key = k.trim();
                if key == "server" || key == "tls_ca" {
                    continue;
                }
            }
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                preserved_sections.push(raw_line.to_string());
            }
        } else if keep_current {
            preserved_sections.push(raw_line.to_string());
        }
    }

    let mut out = String::new();
    out.push_str("# Managed by `vakhta auth init-tpm`. Edit freely.\n");
    out.push_str(&format!("server = {}\n", escape_toml_string(server)));
    if let Some(ca) = tls_ca {
        out.push_str(&format!(
            "tls_ca = {}\n",
            escape_toml_string(&ca.display().to_string())
        ));
    }

    // Preserve any other top-level keys before sections.
    let mut deferred_sections = Vec::new();
    let mut in_section = false;
    for line in preserved_sections {
        let t = strip_toml_comment(&line).trim();
        if t.starts_with('[') && t.ends_with(']') {
            in_section = true;
        }
        if in_section {
            deferred_sections.push(line);
        } else {
            out.push_str(&line);
            out.push('\n');
        }
    }

    out.push('\n');
    out.push_str("[auth.tpm2]\n");
    out.push_str(&format!(
        "device_id = {}\n",
        escape_toml_string(&tpm.device_id)
    ));
    if let Some(ref label) = tpm.label {
        out.push_str(&format!("label = {}\n", escape_toml_string(label)));
    }
    out.push_str(&format!(
        "key_pub = {}\n",
        escape_toml_string(&tpm.key_pub.display().to_string())
    ));
    out.push_str(&format!(
        "key_priv = {}\n",
        escape_toml_string(&tpm.key_priv.display().to_string())
    ));
    if let Some(ref pub_pem) = tpm.public_key_pem {
        out.push_str(&format!(
            "public_key_pem = {}\n",
            escape_toml_string(&pub_pem.display().to_string())
        ));
    }
    out.push_str(&format!(
        "algorithm = {}\n",
        escape_toml_string(&tpm.algorithm)
    ));
    out.push_str(&format!("cert_ttl_secs = {}\n", tpm.cert_ttl_secs));
    out.push_str(&format!("cache_ttl_secs = {}\n", tpm.cache_ttl_secs));
    if let Some(ref tcti) = tpm.tcti {
        out.push_str(&format!("tcti = {}\n", escape_toml_string(tcti)));
    }

    if !deferred_sections.is_empty() {
        out.push('\n');
        for line in deferred_sections {
            out.push_str(&line);
            out.push('\n');
        }
    }

    if let Some(parent) = config_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(config_path, out)?;
    let _ = fs::set_permissions(config_path, fs::Permissions::from_mode(0o600));
    Ok(())
}

/// Resolve the TCTI string for `tpm2-tools` (`tcti` config -> `$TPM2TOOLS_TCTI` -> `device:/dev/tpmrm0`).
#[must_use]
pub fn resolve_tcti(configured: Option<&str>) -> String {
    if let Some(t) = configured.map(str::trim).filter(|s| !s.is_empty()) {
        return t.to_string();
    }
    if let Ok(env_tcti) = std::env::var("TPM2TOOLS_TCTI") {
        let trimmed = env_tcti.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if Path::new("/dev/tpmrm0").exists() {
        "device:/dev/tpmrm0".to_string()
    } else {
        "device:/dev/tpm0".to_string()
    }
}

/// Check local TPM 2.0 device accessibility and return a clear actionable error if inaccessible.
pub fn check_tpm2_device_access(tcti: &str) -> Result<(), CliError> {
    if let Some(dev_path) = tcti.strip_prefix("device:") {
        let path = Path::new(dev_path);
        if !path.exists() {
            return Err(CliError::InvalidArg(format!(
                "TPM 2.0 device '{dev_path}' does not exist on this host"
            )));
        }
        if let Err(err) = fs::OpenOptions::new().read(true).write(true).open(path) {
            return Err(CliError::InvalidArg(format!(
                "cannot open TPM 2.0 device '{dev_path}' ({err}). Ensure NixOS has `security.tpm2.enable = true` and your user is in the `tss` group (or set TPM2TOOLS_TCTI)"
            )));
        }
    }
    Ok(())
}

fn run_tpm2_cmd(bin: &str, args: &[&str], tcti: &str) -> Result<Vec<u8>, CliError> {
    let output = Command::new(bin)
        .args(args)
        .env("TPM2TOOLS_TCTI", tcti)
        .output()
        .map_err(|err| {
            CliError::InvalidArg(format!(
                "failed to execute `{bin}` ({err}); ensure `tpm2-tools` is installed or use the Nix-wrapped `vakhta` binary"
            ))
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else {
            stdout.trim().to_string()
        };
        return Err(CliError::InvalidArg(format!(
            "`{bin}` failed (exit {:?}): {detail}",
            output.status.code()
        )));
    }
    Ok(output.stdout)
}

fn best_effort_flush_transient(tcti: &str) {
    let _ = Command::new("tpm2_flushcontext")
        .arg("-t")
        .env("TPM2TOOLS_TCTI", tcti)
        .output();
}

/// Generate a non-exportable TPM 2.0 ECDSA P-256 signing key wrapped under the owner storage
/// primary seed and write `device.pub`, `device.priv`, and `device.pub.pem` into `key_dir`.
pub fn generate_tpm2_signing_key(
    key_dir: &Path,
    configured_tcti: Option<&str>,
) -> Result<GeneratedTpmKey, CliError> {
    let tcti = resolve_tcti(configured_tcti);
    check_tpm2_device_access(&tcti)?;
    fs::create_dir_all(key_dir)?;
    let _ = fs::set_permissions(key_dir, fs::Permissions::from_mode(0o700));

    let tmp = tempfile::Builder::new()
        .prefix("vakhta-tpm-init-")
        .tempdir()
        .map_err(CliError::Io)?;
    let primary_ctx = tmp.path().join("primary.ctx");
    let key_ctx = tmp.path().join("key.ctx");
    let key_pub = key_dir.join("device.pub");
    let key_priv = key_dir.join("device.priv");
    let pub_pem_path = key_dir.join("device.pub.pem");

    let primary_str = primary_ctx.to_string_lossy().to_string();
    let key_ctx_str = key_ctx.to_string_lossy().to_string();
    let key_pub_str = key_pub.to_string_lossy().to_string();
    let key_priv_str = key_priv.to_string_lossy().to_string();
    let pub_pem_str = pub_pem_path.to_string_lossy().to_string();

    let res = (|| -> Result<GeneratedTpmKey, CliError> {
        run_tpm2_cmd(
            "tpm2_createprimary",
            &[
                "-Q",
                "-C",
                "o",
                "-g",
                "sha256",
                "-G",
                "ecc256",
                "-c",
                &primary_str,
            ],
            &tcti,
        )?;
        run_tpm2_cmd(
            "tpm2_create",
            &[
                "-Q",
                "-C",
                &primary_str,
                "-g",
                "sha256",
                "-G",
                "ecc256:ecdsa",
                "-u",
                &key_pub_str,
                "-r",
                &key_priv_str,
            ],
            &tcti,
        )?;
        let _ = fs::set_permissions(&key_priv, fs::Permissions::from_mode(0o600));
        run_tpm2_cmd(
            "tpm2_load",
            &[
                "-Q",
                "-C",
                &primary_str,
                "-u",
                &key_pub_str,
                "-r",
                &key_priv_str,
                "-c",
                &key_ctx_str,
            ],
            &tcti,
        )?;
        run_tpm2_cmd(
            "tpm2_readpublic",
            &["-Q", "-c", &key_ctx_str, "-f", "pem", "-o", &pub_pem_str],
            &tcti,
        )?;
        let public_key_pem = fs::read_to_string(&pub_pem_path)?;
        Ok(GeneratedTpmKey {
            key_pub,
            key_priv,
            public_key_pem_path: pub_pem_path,
            public_key_pem,
        })
    })();

    best_effort_flush_transient(&tcti);
    res
}

/// Encode raw big-endian ECDSA `(r || s)` coordinates into ASN.1 DER `ECDSA-Sig-Value`.
pub fn raw_ecdsa_rs_to_der(raw: &[u8]) -> Result<Vec<u8>, CliError> {
    if raw.len() != 64 && raw.len() != 96 {
        return Err(CliError::InvalidArg(format!(
            "unexpected raw ECDSA signature length {} (expected 64 or 96)",
            raw.len()
        )));
    }
    let half = raw.len() / 2;
    let encode_int = |slice: &[u8]| -> Vec<u8> {
        let mut trimmed = slice;
        while trimmed.len() > 1 && trimmed[0] == 0 {
            trimmed = &trimmed[1..];
        }
        let needs_pad = trimmed[0] & 0x80 != 0;
        let len = trimmed.len() + usize::from(needs_pad);
        let mut out = Vec::with_capacity(2 + len);
        out.push(0x02);
        out.push(len as u8);
        if needs_pad {
            out.push(0x00);
        }
        out.extend_from_slice(trimmed);
        out
    };
    let r_der = encode_int(&raw[..half]);
    let s_der = encode_int(&raw[half..]);
    let seq_len = r_der.len() + s_der.len();
    let mut seq = Vec::with_capacity(2 + seq_len);
    seq.push(0x30);
    if seq_len >= 128 {
        seq.push(0x81);
    }
    seq.push(seq_len as u8);
    seq.extend_from_slice(&r_der);
    seq.extend_from_slice(&s_der);
    Ok(seq)
}

/// Sign `payload` inside the physical TPM 2.0 using the sealed key blobs and return ASN.1 DER ECDSA.
pub fn tpm2_sign_challenge(
    key_pub: &Path,
    key_priv: &Path,
    payload: &[u8],
    configured_tcti: Option<&str>,
) -> Result<Vec<u8>, CliError> {
    let tcti = resolve_tcti(configured_tcti);
    check_tpm2_device_access(&tcti)?;
    if !key_pub.is_file() || !key_priv.is_file() {
        return Err(CliError::InvalidArg(format!(
            "TPM 2.0 key files missing ('{}' / '{}'); re-run `vakhta auth init-tpm`",
            key_pub.display(),
            key_priv.display()
        )));
    }

    let tmp = tempfile::Builder::new()
        .prefix("vakhta-tpm-sign-")
        .tempdir()
        .map_err(CliError::Io)?;
    let primary_ctx = tmp.path().join("primary.ctx");
    let key_ctx = tmp.path().join("key.ctx");
    let msg_path = tmp.path().join("challenge.msg");
    let sig_path = tmp.path().join("signature.bin");
    fs::write(&msg_path, payload)?;

    let primary_str = primary_ctx.to_string_lossy().to_string();
    let key_ctx_str = key_ctx.to_string_lossy().to_string();
    let key_pub_str = key_pub.to_string_lossy().to_string();
    let key_priv_str = key_priv.to_string_lossy().to_string();
    let msg_str = msg_path.to_string_lossy().to_string();
    let sig_str = sig_path.to_string_lossy().to_string();

    let res = (|| -> Result<Vec<u8>, CliError> {
        run_tpm2_cmd(
            "tpm2_createprimary",
            &[
                "-Q",
                "-C",
                "o",
                "-g",
                "sha256",
                "-G",
                "ecc256",
                "-c",
                &primary_str,
            ],
            &tcti,
        )?;
        run_tpm2_cmd(
            "tpm2_load",
            &[
                "-Q",
                "-C",
                &primary_str,
                "-u",
                &key_pub_str,
                "-r",
                &key_priv_str,
                "-c",
                &key_ctx_str,
            ],
            &tcti,
        )?;
        run_tpm2_cmd(
            "tpm2_sign",
            &[
                "-Q",
                "-c",
                &key_ctx_str,
                "-g",
                "sha256",
                "-f",
                "plain",
                "-o",
                &sig_str,
                &msg_str,
            ],
            &tcti,
        )?;
        let raw_sig = fs::read(&sig_path)?;
        if raw_sig.first() == Some(&0x30) {
            Ok(raw_sig)
        } else {
            raw_ecdsa_rs_to_der(&raw_sig)
        }
    })();

    best_effort_flush_transient(&tcti);
    res
}

fn write_mode_600(path: &Path, content: &str) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, content)?;
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Inspect any currently cached RAM mTLS certificate without triggering a TPM signature.
#[must_use]
pub fn read_cached_tpm_status(server: &str, device_id: &str) -> Option<(TpmSessionCert, u64)> {
    let dir = runtime_cache_dir();
    let meta_path = dir.join("tpm-meta.json");
    let cert_path = dir.join("tpm-cert.pem");
    let key_path = dir.join("tpm-key.pem");
    let raw = fs::read_to_string(&meta_path).ok()?;
    let meta: CachedTpmMeta = serde_json::from_str(&raw).ok()?;
    if meta.server != server || meta.device_id != device_id {
        return None;
    }
    if !cert_path.is_file() || !key_path.is_file() {
        return None;
    }
    let now = now_unix_secs();
    let valid_until = meta.not_after_unix.min(meta.cache_until_unix);
    let remaining = valid_until.saturating_sub(now);
    Some((
        TpmSessionCert {
            cert_path,
            key_path,
            spiffe_id: meta.spiffe_id,
            device_id: meta.device_id,
            not_after_unix: meta.not_after_unix,
        },
        remaining,
    ))
}

/// Obtain a short-lived P-384 mTLS client certificate for `server` by proving hardware possession
/// via TPM 2.0 challenge-response (or reusing a fresh RAM-cached certificate within `cache_ttl_secs`).
pub async fn authenticate_with_tpm2(
    server: &str,
    tls_ca: Option<&Path>,
    tpm: &Tpm2AuthConfig,
    force_fresh: bool,
) -> Result<TpmSessionCert, CliError> {
    let now = now_unix_secs();
    if !force_fresh && tpm.cache_ttl_secs > 0 {
        if let Some((cached, remaining)) = read_cached_tpm_status(server, &tpm.device_id) {
            if remaining > 30 {
                return Ok(cached);
            }
        }
    }

    // Connect over TLS (verifying the server CA) without a client certificate to perform
    // the hardware-signed challenge-response exchange.
    let unauth_client = VakhtaClient::connect(&ClientConnectionConfig {
        server: server.to_string(),
        tls_ca: tls_ca.map(Path::to_path_buf),
        tls_cert: None,
        tls_key: None,
    })?;

    let challenge_resp = unauth_client
        .http()
        .post(unauth_client.url("/v1/auth/device/challenge"))
        .json(&json!({ "device_id": tpm.device_id }))
        .send()
        .await
        .map_err(|err| CliError::Http(format!("device challenge request failed: {err}")))?;
    let challenge_status = challenge_resp.status();
    let challenge_body = challenge_resp
        .text()
        .await
        .map_err(|err| CliError::Http(err.to_string()))?;
    if !challenge_status.is_success() {
        return Err(CliError::Http(format!(
            "TPM challenge failed (HTTP {}): {challenge_body}",
            challenge_status.as_u16()
        )));
    }
    let challenge: Value = serde_json::from_str(&challenge_body)?;
    let challenge_id = challenge["challenge_id"]
        .as_str()
        .ok_or_else(|| CliError::Http("challenge response missing challenge_id".into()))?;
    let signing_payload = challenge["signing_payload"]
        .as_str()
        .ok_or_else(|| CliError::Http("challenge response missing signing_payload".into()))?;

    // Sign the single-use server challenge inside the physical TPM 2.0.
    let sig_der = tpm2_sign_challenge(
        &tpm.key_pub,
        &tpm.key_priv,
        signing_payload.as_bytes(),
        tpm.tcti.as_deref(),
    )?;
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(&sig_der);

    // Generate a fresh ephemeral P-384 keypair and PKCS#10 CSR in memory so `vakhtad`'s
    // strict P-384 mTLS policy is satisfied while the root of trust stays in the TPM 2.0.
    let eph_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)
        .map_err(|err| CliError::InvalidArg(format!("generate ephemeral P-384 key: {err}")))?;
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, tpm.device_id.clone());
    let csr = params
        .serialize_request(&eph_key)
        .map_err(|err| CliError::InvalidArg(format!("serialize P-384 CSR: {err}")))?;
    let csr_pem = csr
        .pem()
        .map_err(|err| CliError::InvalidArg(format!("encode CSR PEM: {err}")))?;
    let key_pem = eph_key.serialize_pem();

    let exchange_resp = unauth_client
        .http()
        .post(unauth_client.url("/v1/auth/device/exchange"))
        .json(&json!({
            "challenge_id": challenge_id,
            "device_id": tpm.device_id,
            "signature_b64": sig_b64,
            "grant_mode": "mtls_cert",
            "csr_pem": csr_pem,
            "requested_ttl_secs": tpm.cert_ttl_secs,
        }))
        .send()
        .await
        .map_err(|err| CliError::Http(format!("device exchange request failed: {err}")))?;
    let ex_status = exchange_resp.status();
    let ex_body = exchange_resp
        .text()
        .await
        .map_err(|err| CliError::Http(err.to_string()))?;
    if !ex_status.is_success() {
        return Err(CliError::Http(format!(
            "TPM challenge exchange failed (HTTP {}): {ex_body}",
            ex_status.as_u16()
        )));
    }
    let exchanged: Value = serde_json::from_str(&ex_body)?;
    let cert_pem = exchanged["certificate_pem"]
        .as_str()
        .ok_or_else(|| CliError::Http("exchange response missing certificate_pem".into()))?;
    let issuing_ca = exchanged["issuing_ca_pem"].as_str().unwrap_or("");
    let full_chain = if issuing_ca.trim().is_empty() {
        cert_pem.to_string()
    } else {
        format!("{}\n{}\n", cert_pem.trim(), issuing_ca.trim())
    };
    let spiffe_id = exchanged["spiffe_id"]
        .as_str()
        .unwrap_or("unknown")
        .to_string();
    let ttl_secs = exchanged["ttl_secs"].as_u64().unwrap_or(tpm.cert_ttl_secs);
    let not_after_unix = exchanged["not_after_unix"]
        .as_u64()
        .unwrap_or_else(|| now.saturating_add(ttl_secs));

    let cache_dir = runtime_cache_dir();
    let cert_path = cache_dir.join("tpm-cert.pem");
    let key_path = cache_dir.join("tpm-key.pem");
    let meta_path = cache_dir.join("tpm-meta.json");

    write_mode_600(&cert_path, &full_chain)?;
    write_mode_600(&key_path, &key_pem)?;
    let meta = CachedTpmMeta {
        server: server.to_string(),
        device_id: tpm.device_id.clone(),
        spiffe_id: spiffe_id.clone(),
        not_after_unix,
        cache_until_unix: now.saturating_add(tpm.cache_ttl_secs),
    };
    write_mode_600(&meta_path, &serde_json::to_string_pretty(&meta)?)?;

    Ok(TpmSessionCert {
        cert_path,
        key_path,
        spiffe_id,
        device_id: tpm.device_id.clone(),
        not_after_unix,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_roundtrips_config_toml_preserving_other_sections() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join("config.toml");
        fs::write(
            &cfg_path,
            "# user comment\n[attach]\ndefault_tools = \"remote\"\n",
        )
        .expect("write initial");

        let tpm = Tpm2AuthConfig {
            device_id: "dev-tpm2-abcdef123456".to_string(),
            label: Some("framie".to_string()),
            key_pub: PathBuf::from("/home/john/.config/vakhta/tpm2/device.pub"),
            key_priv: PathBuf::from("/home/john/.config/vakhta/tpm2/device.priv"),
            public_key_pem: Some(PathBuf::from(
                "/home/john/.config/vakhta/tpm2/device.pub.pem",
            )),
            algorithm: "ecdsa_p256_sha256".to_string(),
            cert_ttl_secs: 900,
            cache_ttl_secs: 300,
            tcti: None,
        };
        write_cli_config_with_tpm2(
            &cfg_path,
            "https://127.0.0.1:8443",
            Some(Path::new("/home/john/.config/vakhta/ca.pem")),
            &tpm,
        )
        .expect("write config");

        let text = fs::read_to_string(&cfg_path).expect("read back");
        assert!(
            text.contains("[attach]"),
            "preserved attach section: {text}"
        );
        assert!(
            text.contains("default_tools = \"remote\""),
            "preserved attach key: {text}"
        );

        let parsed = parse_cli_config_toml(&text);
        assert_eq!(parsed.server.as_deref(), Some("https://127.0.0.1:8443"));
        assert_eq!(
            parsed.tls_ca.as_deref(),
            Some(Path::new("/home/john/.config/vakhta/ca.pem"))
        );
        assert_eq!(parsed.tpm2, Some(tpm));
    }

    #[test]
    fn converts_raw_64_byte_ecdsa_rs_to_valid_asn1_der() {
        let mut raw = [0u8; 64];
        raw[0] = 0x80; // needs leading 0x00 positive-sign pad
        raw[31] = 0x01;
        raw[32] = 0x00; // leading zero trimmed
        raw[33] = 0x7f;
        let der = raw_ecdsa_rs_to_der(&raw).expect("der");
        assert_eq!(der[0], 0x30);
        assert_eq!(der[2], 0x02);
        assert_eq!(der[3], 33); // 32 + 1 sign pad
        assert_eq!(der[4], 0x00);
        assert_eq!(der[5], 0x80);
    }
}
