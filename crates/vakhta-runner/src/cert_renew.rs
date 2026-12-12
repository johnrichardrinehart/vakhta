use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use reqwest::Method;
use serde_json::json;
use vakhta_client::{CliError, VakhtaClient, send_json_request_with_headers};
use x509_parser::pem::parse_x509_pem;

/// Parsed validity window (`not_before`, `not_after`) in Unix seconds for an X.509 leaf certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertValidity {
    pub not_before_secs: i64,
    pub not_after_secs: i64,
}

/// Result of a successful runner mTLS certificate renewal from `vakhtad`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewedCertResult {
    pub host_id: String,
    pub spiffe_id: String,
    pub ttl_secs: u64,
    pub not_after_secs: i64,
}

/// Parse the leaf X.509 certificate's validity window from a PEM bundle.
pub fn parse_pem_cert_validity(pem_bytes: &[u8]) -> Result<CertValidity, String> {
    let (_, pem) =
        parse_x509_pem(pem_bytes).map_err(|err| format!("parse PEM certificate: {err}"))?;
    let cert = pem
        .parse_x509()
        .map_err(|err| format!("parse X.509 DER certificate: {err}"))?;
    let validity = cert.validity();
    Ok(CertValidity {
        not_before_secs: validity.not_before.timestamp(),
        not_after_secs: validity.not_after.timestamp(),
    })
}

/// Read and parse the validity window of the X.509 certificate stored at `cert_path`.
pub fn read_cert_validity(cert_path: &Path) -> Result<CertValidity, String> {
    let bytes =
        fs::read(cert_path).map_err(|err| format!("read {}: {err}", cert_path.display()))?;
    parse_pem_cert_validity(&bytes)
}

/// Return true when the certificate should be renewed at `now_unix_secs`.
///
/// When `renew_before_secs` is `None`, renewal triggers once less than one third of the
/// certificate's total lifetime remains (with a minimum 5-minute safety margin).
#[must_use]
pub fn should_renew_cert(
    validity: CertValidity,
    now_unix_secs: i64,
    renew_before_secs: Option<u64>,
) -> bool {
    if now_unix_secs >= validity.not_after_secs {
        return true;
    }
    let lifetime = (validity.not_after_secs - validity.not_before_secs).max(0);
    let threshold = match renew_before_secs {
        Some(explicit) if explicit > 0 => i64::try_from(explicit).unwrap_or(i64::MAX),
        _ => (lifetime / 3).max(300),
    };
    let remaining = validity.not_after_secs - now_unix_secs;
    remaining <= threshold
}

/// Current wall-clock time in Unix seconds.
#[must_use]
pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn mount_is_read_only(mount_point: &Path) -> bool {
    let Ok(mounts) = fs::read_to_string("/proc/mounts") else {
        return false;
    };
    let target = mount_point.to_string_lossy();
    for line in mounts.lines() {
        let mut fields = line.split_whitespace();
        let _dev = fields.next();
        let Some(mp) = fields.next() else { continue };
        let _fs = fields.next();
        let Some(opts) = fields.next() else { continue };
        if mp == target && opts.split(',').any(|opt| opt == "ro") {
            return true;
        }
    }
    false
}

struct RemountRoGuard<'a> {
    mount_point: &'a Path,
    active: bool,
}

impl<'a> RemountRoGuard<'a> {
    fn enter(mount_point: &'a Path) -> Result<Self, String> {
        if !mount_is_read_only(mount_point) {
            return Ok(Self {
                mount_point,
                active: false,
            });
        }
        let status = Command::new("mount")
            .args(["-o", "remount,rw"])
            .arg(mount_point)
            .status()
            .map_err(|err| format!("remount {} rw: {err}", mount_point.display()))?;
        if !status.success() {
            return Err(format!(
                "mount -o remount,rw {} exited with status {}",
                mount_point.display(),
                status
            ));
        }
        Ok(Self {
            mount_point,
            active: true,
        })
    }
}

impl Drop for RemountRoGuard<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let _ = Command::new("sync").status();
        let _ = Command::new("mount")
            .args(["-o", "remount,ro"])
            .arg(self.mount_point)
            .status();
    }
}

fn write_file_atomic_mode(path: &Path, contents: &[u8], mode: u32) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("path {} has no parent directory", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|err| format!("create parent dir {}: {err}", parent.display()))?;
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("invalid file name for {}", path.display()))?;
    let tmp_path = parent.join(format!(".{file_name}.renew.tmp"));
    let _ = fs::remove_file(&tmp_path);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp_path)
        .map_err(|err| format!("open temp file {}: {err}", tmp_path.display()))?;
    file.write_all(contents)
        .map_err(|err| format!("write temp file {}: {err}", tmp_path.display()))?;
    file.sync_all()
        .map_err(|err| format!("fsync temp file {}: {err}", tmp_path.display()))?;
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode))
        .map_err(|err| format!("chmod temp file {}: {err}", tmp_path.display()))?;
    drop(file);
    fs::rename(&tmp_path, path).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        format!("rename {} -> {}: {err}", tmp_path.display(), path.display())
    })
}

/// Validate and atomically persist a renewed `(cert_pem, key_pem)` pair to disk,
/// temporarily remounting `remount_dir` read-write if it is currently mounted read-only.
pub fn persist_cert_pair_atomic(
    cert_path: &Path,
    key_path: &Path,
    cert_pem: &str,
    key_pem: &str,
    remount_dir: Option<&Path>,
) -> Result<CertValidity, String> {
    let validity = parse_pem_cert_validity(cert_pem.as_bytes())?;
    if !key_pem.contains("PRIVATE KEY-----") {
        return Err("renewed key payload does not contain a PEM private key".to_string());
    }
    let _guard = match remount_dir {
        Some(dir) => Some(RemountRoGuard::enter(dir)?),
        None => None,
    };
    write_file_atomic_mode(key_path, key_pem.as_bytes(), 0o400)?;
    write_file_atomic_mode(cert_path, cert_pem.as_bytes(), 0o400)?;
    Ok(validity)
}

/// Call `POST /v1/runners/renew-cert` on `vakhtad` and atomically persist the new cert/key pair.
pub async fn renew_runner_cert_once(
    client: &VakhtaClient,
    auth_headers: &[(&'static str, String)],
    host_id: &str,
    cert_path: &Path,
    key_path: &Path,
    remount_dir: Option<&Path>,
) -> Result<RenewedCertResult, CliError> {
    let resp = send_json_request_with_headers(
        client,
        Method::POST,
        "/v1/runners/renew-cert",
        Some(json!({ "host_id": host_id })),
        auth_headers,
    )
    .await?;

    let cert_pem = resp["cert_pem"]
        .as_str()
        .ok_or_else(|| CliError::InvalidArg("renew-cert response missing cert_pem".to_string()))?;
    let key_pem = resp["key_pem"]
        .as_str()
        .ok_or_else(|| CliError::InvalidArg("renew-cert response missing key_pem".to_string()))?;
    let resp_host = resp["host_id"].as_str().unwrap_or(host_id).to_string();
    let spiffe_id = resp["spiffe_id"].as_str().unwrap_or_default().to_string();
    let ttl_secs = resp["ttl_secs"].as_u64().unwrap_or(0);

    let validity = persist_cert_pair_atomic(cert_path, key_path, cert_pem, key_pem, remount_dir)
        .map_err(CliError::InvalidArg)?;

    Ok(RenewedCertResult {
        host_id: resp_host,
        spiffe_id,
        ttl_secs,
        not_after_secs: validity.not_after_secs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_renew_triggers_at_one_third_remaining_lifetime() {
        let validity = CertValidity {
            not_before_secs: 1_000,
            not_after_secs: 1_000 + 30 * 86_400,
        };
        // Day 10 (20 days left > 10 days threshold) -> false
        assert!(!should_renew_cert(validity, 1_000 + 10 * 86_400, None));
        // Day 20 (10 days left == 1/3 threshold) -> true
        assert!(should_renew_cert(validity, 1_000 + 20 * 86_400, None));
        // Expired -> true
        assert!(should_renew_cert(
            validity,
            validity.not_after_secs + 1,
            None
        ));
        // Explicit renew_before_secs overrides default
        assert!(should_renew_cert(
            validity,
            1_000 + 10 * 86_400,
            Some(25 * 86_400)
        ));
    }

    #[test]
    fn parse_and_persist_atomic_validates_x509_pem() {
        let cert = rcgen::generate_simple_self_signed(vec!["uz801-0.vakhta.internal".to_string()])
            .expect("generate self-signed cert");
        let cert_pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();

        let dir = tempfile::tempdir().expect("tempdir");
        let cert_path = dir.path().join("runner.pem");
        let key_path = dir.path().join("runner.key");

        let validity = persist_cert_pair_atomic(&cert_path, &key_path, &cert_pem, &key_pem, None)
            .expect("persist cert pair");
        assert!(validity.not_after_secs > validity.not_before_secs);

        let reread = read_cert_validity(&cert_path).expect("read cert validity");
        assert_eq!(reread, validity);

        let bad = persist_cert_pair_atomic(&cert_path, &key_path, "not a pem", &key_pem, None);
        assert!(bad.is_err());
    }
}
