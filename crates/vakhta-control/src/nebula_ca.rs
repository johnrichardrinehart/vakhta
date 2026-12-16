use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use vakhta_core::cloud::EphemeralNebulaOverlay;

/// Errors produced when generating per-session ephemeral Nebula CAs and host certificates.
#[derive(Debug, Error)]
pub enum NebulaCaError {
    #[error("nebula-cert execution failed: {0}")]
    Command(String),
    #[error("I/O error during ephemeral Nebula certificate generation: {0}")]
    Io(#[from] std::io::Error),
}

/// Complete ephemeral Nebula bundle for a tabnet browser or Android peer joining the dedicated
/// `vakhta` Nebula VPN (`nebula.vakhta`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabNebulaPeerBundle {
    pub overlay_ip: String,
    pub cidr: String,
    pub network_cidr: String,
    pub group: String,
    pub lighthouse_overlay_ip: String,
    pub lighthouse_endpoint: String,
    pub control_plane_url: String,
    pub ca_crt_pem: String,
    pub host_crt_pem: String,
    pub host_key_pem: String,
    pub config_yaml: String,
    pub expires_at_ms: u64,
}

/// Configuration for the dedicated `vakhta` Nebula VPN CA owned by `vakhtad`.
#[derive(Debug, Clone)]
pub struct VakhtaNebulaNetworkConfig {
    pub ca_crt_path: PathBuf,
    pub ca_key_path: PathBuf,
    pub network_cidr: String,
    pub lighthouse_overlay_ip: String,
    pub lighthouse_endpoint: String,
    pub control_plane_url: String,
    pub nebula_cert_bin: PathBuf,
}

/// Dedicated `vakhta` Nebula VPN CA signer provisioning ephemeral client certificates for tabnet
/// browser (`unkernel`) and Android peers with strict Nebula firewall rules.
#[derive(Debug, Clone)]
pub struct VakhtaNebulaNetworkCa {
    config: VakhtaNebulaNetworkConfig,
    ip_seq: Arc<AtomicU32>,
    allow_synthetic_fallback: bool,
}

impl VakhtaNebulaNetworkCa {
    /// Construct a signer backed by the on-disk `vakhta` Nebula CA certificate and private key.
    #[must_use]
    pub fn new(config: VakhtaNebulaNetworkConfig) -> Self {
        Self {
            config,
            ip_seq: Arc::new(AtomicU32::new(0)),
            allow_synthetic_fallback: false,
        }
    }

    /// Construct a signer that falls back to deterministic synthetic certs when `nebula-cert` or
    /// CA files are absent (for offline tests).
    #[must_use]
    pub fn with_test_fallback(config: VakhtaNebulaNetworkConfig) -> Self {
        Self {
            config,
            ip_seq: Arc::new(AtomicU32::new(0)),
            allow_synthetic_fallback: true,
        }
    }

    /// Return the configured control-plane HTTPS URL reachable over `nebula.vakhta`.
    #[must_use]
    pub fn control_plane_url(&self) -> &str {
        &self.config.control_plane_url
    }

    /// Return the configured public UDP endpoint for the `vakhta` Nebula lighthouse.
    #[must_use]
    pub fn lighthouse_endpoint(&self) -> &str {
        &self.config.lighthouse_endpoint
    }

    /// Allocate an ephemeral client IP in `10.78.128.1`..`10.78.254.250` (matching the configured
    /// `/16` prefix's first two octets) and sign a short-lived Nebula host certificate.
    pub fn mint_client_peer(
        &self,
        peer_name: &str,
        group: &str,
        ttl_secs: u64,
        now_ms: u64,
    ) -> Result<TabNebulaPeerBundle, NebulaCaError> {
        let bounded_ttl = ttl_secs.clamp(60, 24 * 3600);
        let duration_arg = format!("{bounded_ttl}s");
        let seq = self.ip_seq.fetch_add(1, Ordering::Relaxed);
        let prefix = self.network_prefix_16();
        let third = 128 + ((seq / 250) % 126);
        let fourth = 1 + (seq % 250);
        let overlay_ip = format!("{prefix}.{third}.{fourth}");
        let cidr = format!("{overlay_ip}/16");
        let safe_name = sanitize_slug(peer_name);
        let safe_group = if group.trim().is_empty() {
            "tabnet-client"
        } else {
            group.trim()
        };

        let (ca_crt_pem, host_crt_pem, host_key_pem) =
            match self.sign_with_ca(&safe_name, &cidr, safe_group, &duration_arg) {
                Ok(certs) => certs,
                Err(_err) if self.allow_synthetic_fallback => {
                    synthetic_client_certs(&safe_name, &cidr, safe_group)
                }
                Err(err) => return Err(err),
            };

        let config_yaml = render_client_nebula_config(
            &ca_crt_pem,
            &host_crt_pem,
            &host_key_pem,
            &self.config.lighthouse_overlay_ip,
            &self.config.lighthouse_endpoint,
        );

        Ok(TabNebulaPeerBundle {
            overlay_ip,
            cidr,
            network_cidr: self.config.network_cidr.clone(),
            group: safe_group.to_string(),
            lighthouse_overlay_ip: self.config.lighthouse_overlay_ip.clone(),
            lighthouse_endpoint: self.config.lighthouse_endpoint.clone(),
            control_plane_url: self.config.control_plane_url.clone(),
            ca_crt_pem,
            host_crt_pem,
            host_key_pem,
            config_yaml,
            expires_at_ms: now_ms.saturating_add(bounded_ttl.saturating_mul(1000)),
        })
    }

    fn network_prefix_16(&self) -> String {
        let base = self
            .config
            .network_cidr
            .split('/')
            .next()
            .unwrap_or("10.78.0.0");
        let mut parts = base.split('.');
        let a = parts.next().unwrap_or("10");
        let b = parts.next().unwrap_or("78");
        format!("{a}.{b}")
    }

    fn sign_with_ca(
        &self,
        peer_name: &str,
        cidr: &str,
        group: &str,
        duration: &str,
    ) -> Result<(String, String, String), NebulaCaError> {
        let tmp_dir = TempDirGuard::create(peer_name)?;
        let dir = tmp_dir.path();
        let host_crt = dir.join("host.crt");
        let host_key = dir.join("host.key");

        let ca_crt_str = self.config.ca_crt_path.to_str().ok_or_else(|| {
            NebulaCaError::Command("invalid non-UTF-8 vakhta Nebula CA cert path".into())
        })?;
        let ca_key_str = self.config.ca_key_path.to_str().ok_or_else(|| {
            NebulaCaError::Command("invalid non-UTF-8 vakhta Nebula CA key path".into())
        })?;

        run_nebula_cert(
            &self.config.nebula_cert_bin,
            &[
                "sign",
                "-ca-crt",
                ca_crt_str,
                "-ca-key",
                ca_key_str,
                "-name",
                peer_name,
                "-ip",
                cidr,
                "-groups",
                group,
                "-duration",
                duration,
                "-out-crt",
                host_crt.to_str().unwrap_or("host.crt"),
                "-out-key",
                host_key.to_str().unwrap_or("host.key"),
            ],
        )?;

        let ca_pem = std::fs::read_to_string(&self.config.ca_crt_path)?;
        let crt_pem = std::fs::read_to_string(&host_crt)?;
        let key_pem = std::fs::read_to_string(&host_key)?;
        Ok((ca_pem, crt_pem, key_pem))
    }
}

fn synthetic_client_certs(name: &str, cidr: &str, group: &str) -> (String, String, String) {
    let ca_crt = "-----BEGIN NEBULA CERTIFICATE V2-----\nSYNTHETIC-VAKHTA-CA\n-----END NEBULA CERTIFICATE V2-----\n".to_string();
    let host_crt = format!(
        "-----BEGIN NEBULA CERTIFICATE V2-----\nSYNTHETIC-CLIENT:{name}:{cidr}:{group}\n-----END NEBULA CERTIFICATE V2-----\n"
    );
    let host_key = format!(
        "-----BEGIN NEBULA X25519 PRIVATE KEY-----\nSYNTHETIC-CLIENT-KEY:{name}\n-----END NEBULA X25519 PRIVATE KEY-----\n"
    );
    (ca_crt, host_crt, host_key)
}

fn indent_pem_block(pem: &str) -> String {
    let mut out = String::new();
    for line in pem.trim().lines() {
        out.push_str("    ");
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Render a strict inline-PEM Nebula configuration for an ephemeral browser (`unkernel`) or
/// Android peer. Nebula firewall rules restrict outbound traffic solely to `control-plane`
/// TCP `8443` and ICMP.
#[must_use]
pub fn render_client_nebula_config(
    ca_crt_pem: &str,
    host_crt_pem: &str,
    host_key_pem: &str,
    lighthouse_overlay_ip: &str,
    lighthouse_endpoint: &str,
) -> String {
    let ca_indented = indent_pem_block(ca_crt_pem);
    let crt_indented = indent_pem_block(host_crt_pem);
    let key_indented = indent_pem_block(host_key_pem);
    format!(
        "pki:\n  ca: |\n{ca_indented}  cert: |\n{crt_indented}  key: |\n{key_indented}\nstatic_host_map:\n  \"{lighthouse_overlay_ip}\": [\"{lighthouse_endpoint}\"]\n\nlighthouse:\n  am_lighthouse: false\n  interval: 60\n  hosts:\n    - \"{lighthouse_overlay_ip}\"\n\nlisten:\n  host: 0.0.0.0\n  port: 0\n\ntun:\n  disabled: false\n  dev: nebula.vakhta\n  mtu: 1300\n\nfirewall:\n  outbound:\n    - port: 8443\n      proto: tcp\n      groups:\n        - control-plane\n    - proto: icmp\n      groups:\n        - control-plane\n  inbound:\n    - proto: icmp\n      groups:\n        - control-plane\n"
    )
}

/// Complete ephemeral Nebula bundle for one peer (spawning host in `netns_S` or spawned cloud VM).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralNebulaPeerBundle {
    pub overlay_ip: String,
    pub group: String,
    pub ca_crt_pem: String,
    pub host_crt_pem: String,
    pub host_key_pem: String,
    pub config_yaml: String,
}

/// Result of minting a session-private ephemeral Nebula overlay for `(spawner, worker)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralNebulaMesh {
    pub overlay: EphemeralNebulaOverlay,
    pub spawner: EphemeralNebulaPeerBundle,
    pub worker: EphemeralNebulaPeerBundle,
}

/// Session-private ephemeral Nebula CA minting isolated overlays (zero cross-session CA reuse).
#[derive(Debug, Clone)]
pub struct EphemeralNebulaCa {
    nebula_cert_bin: PathBuf,
    allow_synthetic_fallback: bool,
}

impl Default for EphemeralNebulaCa {
    fn default() -> Self {
        let bin = std::env::var_os("VAKHTA_NEBULA_CERT_BIN")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("nebula-cert"));
        Self {
            nebula_cert_bin: bin,
            allow_synthetic_fallback: false,
        }
    }
}

impl EphemeralNebulaCa {
    /// Construct an `EphemeralNebulaCa` backed by an explicit `nebula-cert` binary path.
    #[must_use]
    pub fn with_binary(path: impl Into<PathBuf>) -> Self {
        Self {
            nebula_cert_bin: path.into(),
            allow_synthetic_fallback: false,
        }
    }

    /// Construct an `EphemeralNebulaCa` that falls back to deterministic synthetic PEMs when
    /// `nebula-cert` is absent on `PATH` (for offline unit and integration tests).
    #[must_use]
    pub fn with_test_fallback() -> Self {
        Self {
            allow_synthetic_fallback: true,
            ..Self::default()
        }
    }

    /// Mint a fresh session-private Nebula CA and signed certificates for the spawning host and
    /// spawned worker VM. The CA private key exists only in a temporary directory and is deleted
    /// immediately before returning.
    pub fn mint_session_mesh(
        &self,
        session_id: &str,
        instance_id: &str,
        worker_public_ip: Option<&str>,
        ttl_secs: u64,
        now_ms: u64,
    ) -> Result<EphemeralNebulaMesh, NebulaCaError> {
        let overlay_id = format!("neb-{instance_id}");
        let mut hasher = Sha256::new();
        hasher.update(session_id.as_bytes());
        hasher.update(b"|");
        hasher.update(instance_id.as_bytes());
        hasher.update(b"|");
        hasher.update(now_ms.to_be_bytes());
        let seed = hasher.finalize();

        // Allocate an isolated 10.199.<1..250>.0/24 subnet for this overlay.
        let octet = (seed[0] % 250) + 1;
        let cidr = format!("10.199.{octet}.0/24");
        let spawner_ip = format!("10.199.{octet}.1");
        let instance_ip = format!("10.199.{octet}.2");
        let slug = sanitize_slug(session_id);
        let spawner_group = format!("session:{slug}:spawner");
        let worker_group = format!("session:{slug}:worker");
        let bounded_ttl = ttl_secs.clamp(60, 4 * 3600);
        let duration_arg = format!("{bounded_ttl}s");

        let (ca_crt, spawner_crt, spawner_key, worker_crt, worker_key) = match self
            .mint_with_nebula_cert(
                &overlay_id,
                &spawner_ip,
                &instance_ip,
                &spawner_group,
                &worker_group,
                &duration_arg,
            ) {
            Ok(certs) => certs,
            Err(_err) if self.allow_synthetic_fallback => synthetic_mesh_certs(
                &overlay_id,
                &spawner_ip,
                &instance_ip,
                &spawner_group,
                &worker_group,
            ),
            Err(err) => return Err(err),
        };

        let ca_fingerprint = format!("sha256:{}", sha256_hex(ca_crt.as_bytes()));
        let lighthouse_endpoint = worker_public_ip
            .map(str::trim)
            .filter(|ip| !ip.is_empty())
            .map(|ip| format!("{ip}:4242"));

        let spawner_yaml = render_spawner_nebula_config(
            &overlay_id,
            &instance_ip,
            lighthouse_endpoint.as_deref(),
            &worker_group,
        );
        let worker_yaml = render_worker_nebula_config(&overlay_id, &spawner_group);

        let overlay = EphemeralNebulaOverlay {
            overlay_id,
            ca_fingerprint,
            cidr,
            spawner_ip: spawner_ip.clone(),
            instance_ip: instance_ip.clone(),
            lighthouse_endpoint,
            expires_at_ms: now_ms.saturating_add(bounded_ttl.saturating_mul(1000)),
            revoked: false,
        };

        Ok(EphemeralNebulaMesh {
            overlay,
            spawner: EphemeralNebulaPeerBundle {
                overlay_ip: spawner_ip,
                group: spawner_group,
                ca_crt_pem: ca_crt.clone(),
                host_crt_pem: spawner_crt,
                host_key_pem: spawner_key,
                config_yaml: spawner_yaml,
            },
            worker: EphemeralNebulaPeerBundle {
                overlay_ip: instance_ip,
                group: worker_group,
                ca_crt_pem: ca_crt,
                host_crt_pem: worker_crt,
                host_key_pem: worker_key,
                config_yaml: worker_yaml,
            },
        })
    }

    fn mint_with_nebula_cert(
        &self,
        overlay_id: &str,
        spawner_ip: &str,
        instance_ip: &str,
        spawner_group: &str,
        worker_group: &str,
        duration: &str,
    ) -> Result<(String, String, String, String, String), NebulaCaError> {
        let tmp_dir = TempDirGuard::create(overlay_id)?;
        let dir = tmp_dir.path();
        let ca_crt = dir.join("ca.crt");
        let ca_key = dir.join("ca.key");
        let sp_crt = dir.join("spawner.crt");
        let sp_key = dir.join("spawner.key");
        let wk_crt = dir.join("worker.crt");
        let wk_key = dir.join("worker.key");

        run_nebula_cert(
            &self.nebula_cert_bin,
            &[
                "ca",
                "-name",
                overlay_id,
                "-duration",
                duration,
                "-out-crt",
                ca_crt.to_str().unwrap_or("ca.crt"),
                "-out-key",
                ca_key.to_str().unwrap_or("ca.key"),
            ],
        )?;
        run_nebula_cert(
            &self.nebula_cert_bin,
            &[
                "sign",
                "-ca-crt",
                ca_crt.to_str().unwrap_or("ca.crt"),
                "-ca-key",
                ca_key.to_str().unwrap_or("ca.key"),
                "-name",
                "spawner",
                "-ip",
                &format!("{spawner_ip}/24"),
                "-groups",
                spawner_group,
                "-duration",
                duration,
                "-out-crt",
                sp_crt.to_str().unwrap_or("spawner.crt"),
                "-out-key",
                sp_key.to_str().unwrap_or("spawner.key"),
            ],
        )?;
        run_nebula_cert(
            &self.nebula_cert_bin,
            &[
                "sign",
                "-ca-crt",
                ca_crt.to_str().unwrap_or("ca.crt"),
                "-ca-key",
                ca_key.to_str().unwrap_or("ca.key"),
                "-name",
                "worker",
                "-ip",
                &format!("{instance_ip}/24"),
                "-groups",
                worker_group,
                "-duration",
                duration,
                "-out-crt",
                wk_crt.to_str().unwrap_or("worker.crt"),
                "-out-key",
                wk_key.to_str().unwrap_or("worker.key"),
            ],
        )?;

        let ca_pem = std::fs::read_to_string(&ca_crt)?;
        let sp_crt_pem = std::fs::read_to_string(&sp_crt)?;
        let sp_key_pem = std::fs::read_to_string(&sp_key)?;
        let wk_crt_pem = std::fs::read_to_string(&wk_crt)?;
        let wk_key_pem = std::fs::read_to_string(&wk_key)?;
        // `dir` drops here, wiping ca.key immediately.
        Ok((ca_pem, sp_crt_pem, sp_key_pem, wk_crt_pem, wk_key_pem))
    }
}

fn run_nebula_cert(bin: &PathBuf, args: &[&str]) -> Result<(), NebulaCaError> {
    let out = Command::new(bin)
        .args(args)
        .output()
        .map_err(|err| NebulaCaError::Command(format!("{}: {err}", bin.display())))?;
    if !out.status.success() {
        return Err(NebulaCaError::Command(format!(
            "exit {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self, std::io::Error> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "vakhta-neb-{}-{}-{nanos}",
            sanitize_slug(prefix),
            std::process::id()
        ));
        std::fs::create_dir_all(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700));
        }
        Ok(Self { path })
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn synthetic_mesh_certs(
    overlay_id: &str,
    spawner_ip: &str,
    instance_ip: &str,
    spawner_group: &str,
    worker_group: &str,
) -> (String, String, String, String, String) {
    let ca_crt = format!(
        "-----BEGIN NEBULA CERTIFICATE-----\nSYNTHETIC-CA:{overlay_id}\n-----END NEBULA CERTIFICATE-----\n"
    );
    let sp_crt = format!(
        "-----BEGIN NEBULA CERTIFICATE-----\nSYNTHETIC-SPAWNER:{overlay_id}:{spawner_ip}:{spawner_group}\n-----END NEBULA CERTIFICATE-----\n"
    );
    let sp_key = format!(
        "-----BEGIN NEBULA X25519 PRIVATE KEY-----\nSYNTHETIC-SPAWNER-KEY:{overlay_id}\n-----END NEBULA X25519 PRIVATE KEY-----\n"
    );
    let wk_crt = format!(
        "-----BEGIN NEBULA CERTIFICATE-----\nSYNTHETIC-WORKER:{overlay_id}:{instance_ip}:{worker_group}\n-----END NEBULA CERTIFICATE-----\n"
    );
    let wk_key = format!(
        "-----BEGIN NEBULA X25519 PRIVATE KEY-----\nSYNTHETIC-WORKER-KEY:{overlay_id}\n-----END NEBULA X25519 PRIVATE KEY-----\n"
    );
    (ca_crt, sp_crt, sp_key, wk_crt, wk_key)
}

/// Render the spawning-host `netns_S` Nebula config YAML targeting the spawned worker directly.
#[must_use]
pub fn render_spawner_nebula_config(
    overlay_id: &str,
    worker_overlay_ip: &str,
    worker_public_endpoint: Option<&str>,
    worker_group: &str,
) -> String {
    let dev_name = format!(
        "neb-{}",
        &sanitize_slug(overlay_id)[..sanitize_slug(overlay_id).len().min(10)]
    );
    let static_map = match worker_public_endpoint {
        Some(ep) => format!("  \"{worker_overlay_ip}\": [\"{ep}\"]\n"),
        None => "  {}\n".to_string(),
    };
    format!(
        "pki:\n  ca: ./ca.crt\n  cert: ./host.crt\n  key: ./host.key\n\nstatic_host_map:\n{static_map}\nlighthouse:\n  am_lighthouse: false\n  interval: 30\n  hosts:\n    - \"{worker_overlay_ip}\"\n\nlisten:\n  host: 0.0.0.0\n  port: 0\n\ntun:\n  disabled: false\n  dev: {dev_name}\n  mtu: 1300\n\nfirewall:\n  outbound:\n    - port: 22\n      proto: tcp\n      group: \"{worker_group}\"\n    - port: any\n      proto: icmp\n      group: \"{worker_group}\"\n  inbound: []\n"
    )
}

/// Render the spawned worker VM's Nebula config YAML (acts as its own session-private lighthouse
/// and accepts inbound SSH strictly from `spawner_group`).
#[must_use]
pub fn render_worker_nebula_config(overlay_id: &str, spawner_group: &str) -> String {
    let dev_name = format!(
        "neb-{}",
        &sanitize_slug(overlay_id)[..sanitize_slug(overlay_id).len().min(10)]
    );
    format!(
        "pki:\n  ca: /etc/vakhta-nebula/ca.crt\n  cert: /etc/vakhta-nebula/host.crt\n  key: /etc/vakhta-nebula/host.key\n\nstatic_host_map: {{}}\n\nlighthouse:\n  am_lighthouse: true\n\nlisten:\n  host: 0.0.0.0\n  port: 4242\n\ntun:\n  disabled: false\n  dev: {dev_name}\n  mtu: 1300\n\nfirewall:\n  outbound:\n    - port: any\n      proto: any\n      host: any\n  inbound:\n    - port: 22\n      proto: tcp\n      group: \"{spawner_group}\"\n    - port: any\n      proto: icmp\n      group: \"{spawner_group}\"\n"
    )
}

fn sanitize_slug(raw: &str) -> String {
    let out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "sess".to_string()
    } else {
        trimmed.to_string()
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_nebula_mesh_isolates_sessions_with_strict_ssh_firewall() {
        let ca = EphemeralNebulaCa::with_test_fallback();
        let m1 = ca
            .mint_session_mesh("sess-alpha", "cld-000001", Some("34.86.1.2"), 1800, 10_000)
            .expect("mesh 1");
        let m2 = ca
            .mint_session_mesh("sess-beta", "cld-000002", Some("34.86.1.3"), 1800, 10_000)
            .expect("mesh 2");

        // Distinct per-session CAs and strict session-scoped firewall groups.
        assert_ne!(m1.overlay.ca_fingerprint, m2.overlay.ca_fingerprint);
        assert_eq!(
            m1.overlay.lighthouse_endpoint.as_deref(),
            Some("34.86.1.2:4242")
        );
        assert!(m1.worker.config_yaml.contains("am_lighthouse: true"));
        assert!(
            m1.worker
                .config_yaml
                .contains("group: \"session:sess-alpha:spawner\"")
        );
        assert!(m1.spawner.config_yaml.contains("\"34.86.1.2:4242\""));
        assert!(m1.spawner.config_yaml.contains("inbound: []"));
    }

    #[test]
    fn vakhta_nebula_network_ca_mints_distinct_client_ips_and_strict_firewall() {
        let ca = VakhtaNebulaNetworkCa::with_test_fallback(VakhtaNebulaNetworkConfig {
            ca_crt_path: PathBuf::from("/nonexistent/ca.crt"),
            ca_key_path: PathBuf::from("/nonexistent/ca.key"),
            network_cidr: "10.78.0.0/16".to_string(),
            lighthouse_overlay_ip: "10.78.0.1".to_string(),
            lighthouse_endpoint: "159.89.35.215:4243".to_string(),
            control_plane_url: "https://10.78.0.1:8443".to_string(),
            nebula_cert_bin: PathBuf::from("nebula-cert"),
        });

        let p1 = ca
            .mint_client_peer("tab-000001", "tabnet-client", 900, 10_000)
            .expect("peer 1");
        let p2 = ca
            .mint_client_peer("tab-000002", "android-client", 900, 10_000)
            .expect("peer 2");

        assert_ne!(p1.overlay_ip, p2.overlay_ip);
        assert_eq!(p1.overlay_ip, "10.78.128.1");
        assert_eq!(p2.overlay_ip, "10.78.128.2");
        assert_eq!(p1.cidr, "10.78.128.1/16");
        assert_eq!(p1.group, "tabnet-client");
        assert_eq!(p2.group, "android-client");
        assert!(
            p1.config_yaml
                .contains("\"10.78.0.1\": [\"159.89.35.215:4243\"]")
        );
        assert!(p1.config_yaml.contains("dev: nebula.vakhta"));
        assert!(p1.config_yaml.contains("port: 8443"));
        assert!(p1.config_yaml.contains("- control-plane"));
    }
}
