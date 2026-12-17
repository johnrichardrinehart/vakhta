use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ECDSA_P384_SHA384, SanType};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use vakhta_client::{
    CliError, ClientConnectionConfig, VakhtaClient, send_json_request_with_headers,
};

/// Default lifetime (15 minutes) for short-lived OpenBao mTLS certificates minted via TPM 2.0.
pub const DEFAULT_TPM_CERT_TTL_SECS: u64 = 900;

/// Default RAM-cache duration (5 minutes) for the ephemeral TPM-minted client certificate.
pub const DEFAULT_TPM_CACHE_TTL_SECS: u64 = 300;

/// Default system-wide XDG config directory for machine-scoped `vakhta` configuration.
pub const SYSTEM_CONFIG_DIR: &str = "/etc/xdg/vakhta";

/// Parsed `config.toml` settings relevant to CLI connection and TPM 2.0 auth.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VakhtaCliConfig {
    pub server: Option<String>,
    pub tls_ca: Option<PathBuf>,
    pub tpm2: Option<Tpm2AuthConfig>,
}

/// `[auth.tpm2]` section of `config.toml`.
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
    /// Optional TPM 2.0 PCR selection bound via `PolicyPCR` (for example `"sha256:7"`).
    pub pcr_list: Option<String>,
}

/// TPM 2.0 `tpm2_certify` attestation bundle produced during key generation.
#[derive(Debug, Clone)]
pub struct Tpm2AttestationBundle {
    pub ak_pub_pem: String,
    pub key_pub_b64: String,
    pub tpms_attest_b64: String,
    pub attest_sig_b64: String,
    pub ek_cert_pem: Option<String>,
    pub pcr_list: Option<String>,
}

impl Tpm2AttestationBundle {
    #[must_use]
    pub fn to_json(&self, tcti: &str) -> Value {
        json!({
            "source": "tpm2_createprimary_owner_ecc256",
            "tcti": tcti,
            "ak_pub_pem": self.ak_pub_pem,
            "key_pub_b64": self.key_pub_b64,
            "tpms_attest_b64": self.tpms_attest_b64,
            "attest_sig_b64": self.attest_sig_b64,
            "ek_cert_pem": self.ek_cert_pem,
            "pcr_list": self.pcr_list,
        })
    }
}

/// Generated TPM 2.0 sealed key artifacts.
#[derive(Debug, Clone)]
pub struct GeneratedTpmKey {
    pub key_pub: PathBuf,
    pub key_priv: PathBuf,
    pub public_key_pem_path: PathBuf,
    pub public_key_pem: String,
    pub attestation: Option<Tpm2AttestationBundle>,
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

/// Return the per-user config file path (`$XDG_CONFIG_HOME/vakhta/config.toml` or
/// `$HOME/.config/vakhta/config.toml`).
#[must_use]
pub fn user_config_path() -> PathBuf {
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

/// Return the system-wide XDG config file path (`/etc/xdg/vakhta/config.toml`).
#[must_use]
pub fn system_config_path() -> PathBuf {
    PathBuf::from(SYSTEM_CONFIG_DIR).join("config.toml")
}

/// Build the ordered config search candidate list:
/// `$VAKHTA_CONFIG` -> `$XDG_CONFIG_DIRS/vakhta/config.toml` -> `$XDG_CONFIG_HOME/vakhta/config.toml`.
#[must_use]
pub fn config_search_candidates(
    vakhta_config_env: Option<&str>,
    xdg_config_dirs_env: Option<&str>,
    xdg_config_home_env: Option<&str>,
    home_env: Option<&str>,
) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(explicit) = vakhta_config_env.map(str::trim).filter(|s| !s.is_empty()) {
        candidates.push(PathBuf::from(explicit));
        return candidates;
    }

    let dirs_str = xdg_config_dirs_env
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("/etc/xdg");
    for dir in dirs_str.split(':').map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(dir).join("vakhta").join("config.toml");
        if !candidates.contains(&p) {
            candidates.push(p);
        }
    }
    let etc_fallback = PathBuf::from("/etc/vakhta/config.toml");
    if !candidates.contains(&etc_fallback) {
        candidates.push(etc_fallback);
    }

    let user_path = match xdg_config_home_env.map(str::trim).filter(|s| !s.is_empty()) {
        Some(xdg) => PathBuf::from(xdg).join("vakhta").join("config.toml"),
        None => PathBuf::from(home_env.unwrap_or("."))
            .join(".config")
            .join("vakhta")
            .join("config.toml"),
    };
    if !candidates.contains(&user_path) {
        candidates.push(user_path);
    }
    candidates
}

/// Resolve the active `vakhta` config file path using the ordered search precedence:
/// `$VAKHTA_CONFIG` -> `$XDG_CONFIG_DIRS/vakhta/config.toml` -> `$XDG_CONFIG_HOME/vakhta/config.toml`.
/// Falls back to the per-user path if none of the candidates currently exist on disk.
#[must_use]
pub fn default_config_path() -> PathBuf {
    let explicit = std::env::var("VAKHTA_CONFIG").ok();
    let xdg_dirs = std::env::var("XDG_CONFIG_DIRS").ok();
    let xdg_home = std::env::var("XDG_CONFIG_HOME").ok();
    let home = std::env::var("HOME").ok();
    let candidates = config_search_candidates(
        explicit.as_deref(),
        xdg_dirs.as_deref(),
        xdg_home.as_deref(),
        home.as_deref(),
    );
    if explicit.as_deref().is_some_and(|s| !s.trim().is_empty()) {
        return candidates
            .into_iter()
            .next()
            .unwrap_or_else(user_config_path);
    }
    for path in &candidates {
        if path.is_file() {
            return path.clone();
        }
    }
    user_config_path()
}

fn resolve_runtime_cache_dir(uid: u32, xdg_runtime_dir: Option<&str>, temp_dir: &Path) -> PathBuf {
    if let Some(trimmed) = xdg_runtime_dir.map(str::trim).filter(|s| !s.is_empty()) {
        // Avoid writing into another user's XDG_RUNTIME_DIR under `sudo -E`.
        if let Ok(meta) = fs::metadata(trimmed) {
            use std::os::unix::fs::MetadataExt as _;
            if meta.uid() == uid {
                return PathBuf::from(trimmed).join("vakhta");
            }
        }
    }
    temp_dir.join(format!("vakhta-runtime-{uid}"))
}

/// Directory for RAM-backed ephemeral session certificates (`$XDG_RUNTIME_DIR/vakhta`).
#[must_use]
pub fn runtime_cache_dir() -> PathBuf {
    // SAFETY: `getuid` has no preconditions or side effects.
    let uid = unsafe { libc::getuid() };
    let xdg_rt = std::env::var("XDG_RUNTIME_DIR").ok();
    resolve_runtime_cache_dir(uid, xdg_rt.as_deref(), &std::env::temp_dir())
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

/// Parse `config.toml` content into [`VakhtaCliConfig`].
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
            pcr_list: tpm.get("pcr_list").filter(|s| !s.is_empty()).cloned(),
        }),
        _ => None,
    };

    VakhtaCliConfig {
        server: top.get("server").filter(|s| !s.is_empty()).cloned(),
        tls_ca: top
            .get("tls_ca")
            .filter(|s| !s.is_empty())
            .map(|s| expand_tilde(s)),
        tpm2,
    }
}

/// Load the first existing `config.toml` according to XDG search precedence.
#[must_use]
pub fn load_cli_config() -> (PathBuf, VakhtaCliConfig) {
    let path = default_config_path();
    let cfg = fs::read_to_string(&path)
        .map(|s| parse_cli_config_toml(&s))
        .unwrap_or_default();
    (path, cfg)
}

/// Persist connection settings and `[auth.tpm2]` into `config_path`, preserving unrelated sections
/// (such as `[attach]`). When `world_readable` is true (system-wide install), files use mode
/// `0644` so any local user with `/dev/tpmrm0` access can authenticate; otherwise `0600`.
pub fn write_cli_config_with_tpm2(
    config_path: &Path,
    server: &str,
    tls_ca: Option<&Path>,
    tpm: &Tpm2AuthConfig,
    world_readable: bool,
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
    if let Some(ref pcr_list) = tpm.pcr_list {
        out.push_str(&format!("pcr_list = {}\n", escape_toml_string(pcr_list)));
    }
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
        if world_readable {
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o755));
        }
    }
    fs::write(config_path, out)?;
    let mode = if world_readable { 0o644 } else { 0o600 };
    let _ = fs::set_permissions(config_path, fs::Permissions::from_mode(mode));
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

fn best_effort_flush_tpm(tcti: &str) {
    let _ = Command::new("tpm2_flushcontext")
        .arg("-t")
        .env("TPM2TOOLS_TCTI", tcti)
        .output();
    let _ = Command::new("tpm2_flushcontext")
        .arg("-s")
        .env("TPM2TOOLS_TCTI", tcti)
        .output();
}

fn der_cert_to_pem(der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            pem.push_str(line);
            pem.push('\n');
        }
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

fn read_factory_ek_cert_pem(tmp_dir: &Path, tcti: &str) -> Option<String> {
    // TCG PC Client standard ECC P-256 EK cert (0x1C0000A) and RSA-2048 EK cert (0x1C00002).
    for nv_idx in ["0x1C0000A", "0x1C00002"] {
        let out_path = tmp_dir.join(format!("ek_{nv_idx}.der"));
        let out_str = out_path.to_string_lossy().to_string();
        if run_tpm2_cmd(
            "tpm2_nvread",
            &["-Q", "-C", "o", nv_idx, "-o", &out_str],
            tcti,
        )
        .is_ok()
            || run_tpm2_cmd("tpm2_nvread", &["-Q", nv_idx, "-o", &out_str], tcti).is_ok()
        {
            if let Ok(der) = fs::read(&out_path) {
                if der.first() == Some(&0x30) && der.len() > 100 {
                    return Some(der_cert_to_pem(&der));
                }
            }
        }
    }
    None
}

/// Produce a fresh TPM 2.0 `tpm2_certify` attestation bundle for an existing or newly generated
/// TPM-wrapped signing key, certifying its `TPMT_PUBLIC` under a hardware Attestation Key (AK).
pub fn certify_tpm2_key(
    key_pub: &Path,
    key_priv: &Path,
    configured_tcti: Option<&str>,
    pcr_list: Option<&str>,
) -> Result<Tpm2AttestationBundle, CliError> {
    let tcti = resolve_tcti(configured_tcti);
    check_tpm2_device_access(&tcti)?;
    let tmp = tempfile::Builder::new()
        .prefix("vakhta-tpm-certify-")
        .tempdir()
        .map_err(CliError::Io)?;
    let primary_ctx = tmp.path().join("primary.ctx");
    let key_ctx = tmp.path().join("key.ctx");
    let ek_ctx = tmp.path().join("ek.ctx");
    let ek_pub = tmp.path().join("ek.pub");
    let ak_ctx = tmp.path().join("ak.ctx");
    let ak_pub = tmp.path().join("ak.pub");
    let ak_name = tmp.path().join("ak.name");
    let ak_pem = tmp.path().join("ak.pub.pem");
    let attest_bin = tmp.path().join("attest.bin");
    let attest_sig = tmp.path().join("attest.sig");

    let primary_str = primary_ctx.to_string_lossy().to_string();
    let key_ctx_str = key_ctx.to_string_lossy().to_string();
    let key_pub_str = key_pub.to_string_lossy().to_string();
    let key_priv_str = key_priv.to_string_lossy().to_string();
    let ek_ctx_str = ek_ctx.to_string_lossy().to_string();
    let ek_pub_str = ek_pub.to_string_lossy().to_string();
    let ak_ctx_str = ak_ctx.to_string_lossy().to_string();
    let ak_pub_str = ak_pub.to_string_lossy().to_string();
    let ak_name_str = ak_name.to_string_lossy().to_string();
    let ak_pem_str = ak_pem.to_string_lossy().to_string();
    let attest_bin_str = attest_bin.to_string_lossy().to_string();
    let attest_sig_str = attest_sig.to_string_lossy().to_string();

    let res = (|| -> Result<Tpm2AttestationBundle, CliError> {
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
            "tpm2_createek",
            &["-Q", "-c", &ek_ctx_str, "-G", "ecc", "-u", &ek_pub_str],
            &tcti,
        )?;
        run_tpm2_cmd(
            "tpm2_createak",
            &[
                "-Q",
                "-C",
                &ek_ctx_str,
                "-c",
                &ak_ctx_str,
                "-G",
                "ecc",
                "-g",
                "sha256",
                "-s",
                "ecdsa",
                "-u",
                &ak_pub_str,
                "-n",
                &ak_name_str,
            ],
            &tcti,
        )?;
        run_tpm2_cmd(
            "tpm2_readpublic",
            &["-Q", "-c", &ak_ctx_str, "-f", "pem", "-o", &ak_pem_str],
            &tcti,
        )?;
        run_tpm2_cmd(
            "tpm2_certify",
            &[
                "-Q",
                "-c",
                &key_ctx_str,
                "-C",
                &ak_ctx_str,
                "-g",
                "sha256",
                "-f",
                "plain",
                "-o",
                &attest_bin_str,
                "-s",
                &attest_sig_str,
            ],
            &tcti,
        )?;

        let b64 = base64::engine::general_purpose::STANDARD;
        let ak_pub_pem = fs::read_to_string(&ak_pem)?;
        let key_pub_bytes = fs::read(key_pub)?;
        let attest_bytes = fs::read(&attest_bin)?;
        let sig_bytes = fs::read(&attest_sig)?;
        let sig_der = if sig_bytes.first() == Some(&0x30) {
            sig_bytes
        } else {
            raw_ecdsa_rs_to_der(&sig_bytes)?
        };
        let ek_cert_pem = read_factory_ek_cert_pem(tmp.path(), &tcti);

        Ok(Tpm2AttestationBundle {
            ak_pub_pem,
            key_pub_b64: b64.encode(key_pub_bytes),
            tpms_attest_b64: b64.encode(attest_bytes),
            attest_sig_b64: b64.encode(sig_der),
            ek_cert_pem,
            pcr_list: pcr_list.map(ToString::to_string),
        })
    })();

    best_effort_flush_tpm(&tcti);
    res
}

/// Generate a non-exportable TPM 2.0 ECDSA P-256 signing key wrapped under the owner storage
/// primary seed and write `device.pub`, `device.priv`, and `device.pub.pem` into `key_dir`.
///
/// When `pcr_list` is `Some` (for example `"sha256:7"`), binds the key to a hardware `PolicyPCR`
/// digest and omits `userwithauth` so the TPM refuses to sign unless those PCRs match.
pub fn generate_tpm2_signing_key(
    key_dir: &Path,
    configured_tcti: Option<&str>,
    pcr_list: Option<&str>,
    world_readable: bool,
) -> Result<GeneratedTpmKey, CliError> {
    let tcti = resolve_tcti(configured_tcti);
    check_tpm2_device_access(&tcti)?;
    fs::create_dir_all(key_dir)?;
    let dir_mode = if world_readable { 0o755 } else { 0o700 };
    let _ = fs::set_permissions(key_dir, fs::Permissions::from_mode(dir_mode));

    let tmp = tempfile::Builder::new()
        .prefix("vakhta-tpm-init-")
        .tempdir()
        .map_err(CliError::Io)?;
    let primary_ctx = tmp.path().join("primary.ctx");
    let key_ctx = tmp.path().join("key.ctx");
    let trial_ctx = tmp.path().join("trial.ctx");
    let policy_digest = tmp.path().join("pcr.policy");
    let key_pub = key_dir.join("device.pub");
    let key_priv = key_dir.join("device.priv");
    let pub_pem_path = key_dir.join("device.pub.pem");

    let primary_str = primary_ctx.to_string_lossy().to_string();
    let key_ctx_str = key_ctx.to_string_lossy().to_string();
    let trial_str = trial_ctx.to_string_lossy().to_string();
    let policy_str = policy_digest.to_string_lossy().to_string();
    let key_pub_str = key_pub.to_string_lossy().to_string();
    let key_priv_str = key_priv.to_string_lossy().to_string();
    let pub_pem_str = pub_pem_path.to_string_lossy().to_string();

    let clean_pcr = pcr_list.map(str::trim).filter(|s| !s.is_empty());

    let create_res = (|| -> Result<String, CliError> {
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
        if let Some(pcrs) = clean_pcr {
            run_tpm2_cmd(
                "tpm2_startauthsession",
                &["-Q", "-g", "sha256", "-S", &trial_str],
                &tcti,
            )?;
            run_tpm2_cmd(
                "tpm2_policypcr",
                &["-Q", "-S", &trial_str, "-l", pcrs, "-L", &policy_str],
                &tcti,
            )?;
            let _ = run_tpm2_cmd("tpm2_flushcontext", &[&trial_str], &tcti);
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
                    "-a",
                    "fixedtpm|fixedparent|sensitivedataorigin|sign",
                    "-L",
                    &policy_str,
                    "-u",
                    &key_pub_str,
                    "-r",
                    &key_priv_str,
                ],
                &tcti,
            )?;
        } else {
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
                    "-a",
                    "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign",
                    "-u",
                    &key_pub_str,
                    "-r",
                    &key_priv_str,
                ],
                &tcti,
            )?;
        }
        let file_mode = if world_readable { 0o644 } else { 0o600 };
        let _ = fs::set_permissions(&key_priv, fs::Permissions::from_mode(file_mode));
        let _ = fs::set_permissions(&key_pub, fs::Permissions::from_mode(0o644));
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
        let _ = fs::set_permissions(&pub_pem_path, fs::Permissions::from_mode(0o644));
        Ok(fs::read_to_string(&pub_pem_path)?)
    })();

    best_effort_flush_tpm(&tcti);
    let public_key_pem = create_res?;
    let attestation = certify_tpm2_key(&key_pub, &key_priv, configured_tcti, clean_pcr).ok();

    Ok(GeneratedTpmKey {
        key_pub,
        key_priv,
        public_key_pem_path: pub_pem_path,
        public_key_pem,
        attestation,
    })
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
/// When `pcr_list` is `Some`, opens a real TPM 2.0 `PolicyPCR` session before invoking `tpm2_sign`.
pub fn tpm2_sign_challenge(
    key_pub: &Path,
    key_priv: &Path,
    payload: &[u8],
    configured_tcti: Option<&str>,
    pcr_list: Option<&str>,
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
    let policy_ctx = tmp.path().join("pol.ctx");
    let msg_path = tmp.path().join("challenge.msg");
    let sig_path = tmp.path().join("signature.bin");
    fs::write(&msg_path, payload)?;

    let primary_str = primary_ctx.to_string_lossy().to_string();
    let key_ctx_str = key_ctx.to_string_lossy().to_string();
    let policy_str = policy_ctx.to_string_lossy().to_string();
    let key_pub_str = key_pub.to_string_lossy().to_string();
    let key_priv_str = key_priv.to_string_lossy().to_string();
    let msg_str = msg_path.to_string_lossy().to_string();
    let sig_str = sig_path.to_string_lossy().to_string();

    let clean_pcr = pcr_list.map(str::trim).filter(|s| !s.is_empty());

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
        if let Some(pcrs) = clean_pcr {
            run_tpm2_cmd(
                "tpm2_startauthsession",
                &["-Q", "-g", "sha256", "--policy-session", "-S", &policy_str],
                &tcti,
            )?;
            run_tpm2_cmd(
                "tpm2_policypcr",
                &["-Q", "-S", &policy_str, "-l", pcrs],
                &tcti,
            )?;
            let session_arg = format!("session:{policy_str}");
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
                    "-p",
                    &session_arg,
                    "-o",
                    &sig_str,
                    &msg_str,
                ],
                &tcti,
            )?;
            let _ = run_tpm2_cmd("tpm2_flushcontext", &[&policy_str], &tcti);
        } else {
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
        }
        let raw_sig = fs::read(&sig_path)?;
        if raw_sig.first() == Some(&0x30) {
            Ok(raw_sig)
        } else {
            raw_ecdsa_rs_to_der(&raw_sig)
        }
    })();

    best_effort_flush_tpm(&tcti);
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

/// Generate an ephemeral ECDSA P-384 key pair and PEM-encoded PKCS#10 CSR,
/// optionally embedding a SPIFFE URI Subject Alternative Name.
pub fn generate_p384_csr_and_key(
    common_name: &str,
    spiffe_uri: Option<&str>,
) -> Result<(String, String), CliError> {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)
        .map_err(|err| CliError::InvalidArg(format!("generate ephemeral P-384 key: {err}")))?;
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name.to_string());
    if let Some(uri_str) = spiffe_uri {
        let uri = uri_str
            .try_into()
            .map_err(|err| CliError::InvalidArg(format!("invalid SPIFFE SAN: {err}")))?;
        params.subject_alt_names = vec![SanType::URI(uri)];
    }
    let csr_pem = params
        .serialize_request(&key_pair)
        .map_err(|err| CliError::InvalidArg(format!("serialize P-384 CSR: {err}")))?
        .pem()
        .map_err(|err| CliError::InvalidArg(format!("encode CSR PEM: {err}")))?;
    Ok((csr_pem, key_pair.serialize_pem()))
}

fn read_cached_tpm_status_in(
    dir: &Path,
    server: &str,
    device_id: &str,
) -> Option<(TpmSessionCert, u64)> {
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

/// Inspect any currently cached RAM mTLS certificate without triggering a TPM signature.
#[must_use]
pub fn read_cached_tpm_status(server: &str, device_id: &str) -> Option<(TpmSessionCert, u64)> {
    read_cached_tpm_status_in(&runtime_cache_dir(), server, device_id)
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

    let unauth_client = VakhtaClient::connect(&ClientConnectionConfig {
        server: server.to_string(),
        tls_ca: tls_ca.map(Path::to_path_buf),
        tls_cert: None,
        tls_key: None,
    })?;

    let challenge = send_json_request_with_headers(
        &unauth_client,
        reqwest::Method::POST,
        "/v1/auth/device/challenge",
        Some(json!({ "device_id": tpm.device_id })),
        &[],
    )
    .await
    .map_err(|err| match err {
        CliError::Http(msg) => CliError::Http(format!("device challenge request failed: {msg}")),
        CliError::Server { status, body } => {
            CliError::Http(format!("TPM challenge failed (HTTP {status}): {body}"))
        }
        other => other,
    })?;
    let challenge_id = challenge["challenge_id"]
        .as_str()
        .ok_or_else(|| CliError::Http("challenge response missing challenge_id".into()))?;
    let signing_payload = challenge["signing_payload"]
        .as_str()
        .ok_or_else(|| CliError::Http("challenge response missing signing_payload".into()))?;

    let sig_der = tpm2_sign_challenge(
        &tpm.key_pub,
        &tpm.key_priv,
        signing_payload.as_bytes(),
        tpm.tcti.as_deref(),
        tpm.pcr_list.as_deref(),
    )?;
    let sig_b64 = base64::engine::general_purpose::STANDARD.encode(&sig_der);

    let (csr_pem, key_pem) = generate_p384_csr_and_key(&tpm.device_id, None)?;

    let exchanged = send_json_request_with_headers(
        &unauth_client,
        reqwest::Method::POST,
        "/v1/auth/device/exchange",
        Some(json!({
            "challenge_id": challenge_id,
            "device_id": tpm.device_id,
            "signature_b64": sig_b64,
            "grant_mode": "mtls_cert",
            "csr_pem": csr_pem,
            "requested_ttl_secs": tpm.cert_ttl_secs,
        })),
        &[],
    )
    .await
    .map_err(|err| match err {
        CliError::Http(msg) => CliError::Http(format!("device exchange request failed: {msg}")),
        CliError::Server { status, body } => CliError::Http(format!(
            "TPM challenge exchange failed (HTTP {status}): {body}"
        )),
        other => other,
    })?;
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
    fn resolves_config_search_order_vakhta_config_then_xdg_dirs_then_xdg_home() {
        let explicit = config_search_candidates(
            Some("/custom/vakhta.toml"),
            Some("/etc/xdg:/opt/xdg"),
            Some("/home/john/.cfg"),
            Some("/home/john"),
        );
        assert_eq!(explicit, vec![PathBuf::from("/custom/vakhta.toml")]);

        let ordered = config_search_candidates(
            None,
            Some("/etc/xdg:/opt/xdg"),
            Some("/home/john/.cfg"),
            Some("/home/john"),
        );
        assert_eq!(
            ordered,
            vec![
                PathBuf::from("/etc/xdg/vakhta/config.toml"),
                PathBuf::from("/opt/xdg/vakhta/config.toml"),
                PathBuf::from("/etc/vakhta/config.toml"),
                PathBuf::from("/home/john/.cfg/vakhta/config.toml"),
            ]
        );
    }

    #[test]
    fn parses_and_roundtrips_config_toml_with_pcr_list_preserving_other_sections() {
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
            key_pub: PathBuf::from("/etc/xdg/vakhta/tpm2/device.pub"),
            key_priv: PathBuf::from("/etc/xdg/vakhta/tpm2/device.priv"),
            public_key_pem: Some(PathBuf::from("/etc/xdg/vakhta/tpm2/device.pub.pem")),
            algorithm: "ecdsa_p256_sha256".to_string(),
            cert_ttl_secs: 900,
            cache_ttl_secs: 300,
            tcti: None,
            pcr_list: Some("sha256:7".to_string()),
        };
        write_cli_config_with_tpm2(
            &cfg_path,
            "https://127.0.0.1:8443",
            Some(Path::new("/etc/xdg/vakhta/ca.pem")),
            &tpm,
            true,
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
        assert!(text.contains("pcr_list = \"sha256:7\""));

        let parsed = parse_cli_config_toml(&text);
        assert_eq!(parsed.server.as_deref(), Some("https://127.0.0.1:8443"));
        assert_eq!(
            parsed.tls_ca.as_deref(),
            Some(Path::new("/etc/xdg/vakhta/ca.pem"))
        );
        assert_eq!(parsed.tpm2, Some(tpm));
    }

    #[test]
    fn converts_raw_64_byte_ecdsa_rs_to_valid_asn1_der() {
        let mut raw = [0u8; 64];
        raw[0] = 0x80;
        raw[31] = 0x01;
        raw[32] = 0x00;
        raw[33] = 0x7f;
        let der = raw_ecdsa_rs_to_der(&raw).expect("der");
        assert_eq!(der[0], 0x30);
        assert_eq!(der[2], 0x02);
        assert_eq!(der[3], 33);
        assert_eq!(der[4], 0x00);
        assert_eq!(der[5], 0x80);
    }

    #[test]
    fn raw_ecdsa_rs_to_der_handles_p384_zeros_and_invalid_lengths() {
        // 96-byte P-384 with high bit set on r and leading zero on s.
        let mut p384 = [0u8; 96];
        p384[0] = 0xff;
        p384[47] = 0x11;
        p384[48] = 0x00;
        p384[49] = 0x05;
        let der = raw_ecdsa_rs_to_der(&p384).expect("p384 der");
        assert_eq!(der[0], 0x30);
        // r is 49 bytes (0x00 + 48 bytes) => 51 bytes TLV; s is 47 bytes => 49 bytes TLV; seq_len = 100.
        assert_eq!(der[1], 100);
        assert_eq!(der[2], 0x02);
        assert_eq!(der[3], 49);
        assert_eq!(der[4], 0x00);
        assert_eq!(der[5], 0xff);
        assert_eq!(der[2 + 51], 0x02);
        assert_eq!(der[2 + 51 + 1], 47);
        assert_eq!(der[2 + 51 + 2], 0x05);

        // All-zero coordinates encode as two single-byte zero INTEGERs.
        let zeros = [0u8; 64];
        let zero_der = raw_ecdsa_rs_to_der(&zeros).expect("zeros der");
        assert_eq!(
            zero_der,
            vec![0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00]
        );

        for bad_len in [0usize, 63, 65] {
            let bad = vec![0x42u8; bad_len];
            assert!(
                matches!(raw_ecdsa_rs_to_der(&bad), Err(CliError::InvalidArg(_))),
                "expected InvalidArg for length {bad_len}"
            );
        }
    }

    #[test]
    fn runtime_cache_dir_checks_uid_ownership_and_falls_back_on_mismatch() {
        let owned_dir = tempfile::tempdir().expect("tempdir");
        let fallback_tmp = tempfile::tempdir().expect("fallback");
        let my_uid = unsafe { libc::getuid() };
        let owned_str = owned_dir.path().to_str().expect("utf8 path");

        assert_eq!(
            resolve_runtime_cache_dir(my_uid, Some(owned_str), fallback_tmp.path()),
            owned_dir.path().join("vakhta")
        );

        let other_uid = my_uid.wrapping_add(1);
        assert_eq!(
            resolve_runtime_cache_dir(other_uid, Some(owned_str), fallback_tmp.path()),
            fallback_tmp
                .path()
                .join(format!("vakhta-runtime-{other_uid}"))
        );

        assert_eq!(
            resolve_runtime_cache_dir(my_uid, None, fallback_tmp.path()),
            fallback_tmp.path().join(format!("vakhta-runtime-{my_uid}"))
        );
    }

    #[test]
    fn read_cached_tpm_status_validates_server_device_and_pem_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let meta = CachedTpmMeta {
            server: "https://10.78.0.1:8443".to_string(),
            device_id: "dev-tpm2-123".to_string(),
            spiffe_id: "spiffe://vakhta.internal/human/alice".to_string(),
            not_after_unix: now_unix_secs() + 600,
            cache_until_unix: now_unix_secs() + 300,
        };
        fs::write(
            dir.path().join("tpm-meta.json"),
            serde_json::to_string(&meta).unwrap(),
        )
        .unwrap();

        // Missing PEM files -> None.
        assert!(read_cached_tpm_status_in(dir.path(), &meta.server, &meta.device_id).is_none());

        fs::write(dir.path().join("tpm-cert.pem"), "CERT").unwrap();
        assert!(read_cached_tpm_status_in(dir.path(), &meta.server, &meta.device_id).is_none());

        fs::write(dir.path().join("tpm-key.pem"), "KEY").unwrap();

        // Exact match -> Some.
        let (cert, remaining) =
            read_cached_tpm_status_in(dir.path(), &meta.server, &meta.device_id).expect("cached");
        assert_eq!(cert.device_id, meta.device_id);
        assert_eq!(cert.spiffe_id, meta.spiffe_id);
        assert!(remaining > 0);

        // Server mismatch -> None.
        assert!(
            read_cached_tpm_status_in(dir.path(), "https://other:8443", &meta.device_id).is_none()
        );
        // Device mismatch -> None.
        assert!(read_cached_tpm_status_in(dir.path(), &meta.server, "dev-tpm2-other").is_none());
    }
}
