use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use tokio::process::{Child, Command};

/// Default Mycelium Nebula CIDR blocked from untrusted session network namespaces unless a
/// Tier 0 Mycelium lease explicitly permits access.
pub const HOST_MYCELIUM_CIDR: &str = "10.77.0.0/24";

/// Post-quantum hybrid KEX list supported natively by `openssh --without-openssl`.
#[allow(dead_code)]
pub const PQ_SSH_KEX_ALGORITHMS: &str =
    "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256";

/// Deterministic Linux network namespace and `veth` isolation layout for one session on `uz801`
/// (or any Linux runner host).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionNetnsPlan {
    pub session_id: String,
    pub short_id: String,
    pub netns_name: String,
    pub host_veth: String,
    pub session_veth: String,
    pub host_ip: String,
    pub session_ip: String,
    pub allow_mycelium_cidr: bool,
}

impl SessionNetnsPlan {
    /// Compute a deterministic, collision-resistant `netns` and `/30` `veth` plan for `session_id`.
    ///
    /// Interface names stay strictly within Linux's 15-byte `IFNAMSIZ - 1` limit (`vh-xxxxxxxx` /
    /// `vs-xxxxxxxx` = 11 chars).
    #[must_use]
    pub fn for_session(session_id: &str, allow_mycelium_cidr: bool) -> Self {
        let hash = fnv1a_64(session_id.as_bytes());
        let short_id = format!("{:08x}", (hash & 0xffff_ffff) as u32);
        // Allocate a /30 inside 10.198.0.0/16 (16,384 non-overlapping /30 blocks, completely
        // disjoint from 10.77.0.0/24 mycelium and 10.199.0.0/16 ephemeral Nebula meshes).
        let block = ((hash >> 32) % 16_000) as u32;
        let third = ((block * 4) / 256) as u8;
        let base_fourth = ((block * 4) % 256) as u8;
        let host_ip = format!("10.198.{third}.{}", base_fourth + 1);
        let session_ip = format!("10.198.{third}.{}", base_fourth + 2);

        Self {
            session_id: session_id.to_string(),
            netns_name: format!("vakhta-s-{short_id}"),
            host_veth: format!("vh-{short_id}"),
            session_veth: format!("vs-{short_id}"),
            short_id,
            host_ip,
            session_ip,
            allow_mycelium_cidr,
        }
    }

    /// Emit idempotent Linux shell commands that create `netns_S`, attach its `veth` pair,
    /// block lateral traffic into the host's `nebula.mycelium` CIDR (unless allowed), and
    /// enable WAN egress NAT for the session's ephemeral Nebula / Tailscale underlay UDP.
    #[must_use]
    pub fn setup_commands(&self) -> Vec<String> {
        let mut cmds = vec![
            format!(
                "ip netns list | grep -qw {ns} || ip netns add {ns}",
                ns = self.netns_name
            ),
            format!("ip link del {} 2>/dev/null || true", self.host_veth),
            format!(
                "ip link add {} type veth peer name {}",
                self.host_veth, self.session_veth
            ),
            format!(
                "ip link set {} netns {}",
                self.session_veth, self.netns_name
            ),
            format!("ip addr add {}/30 dev {}", self.host_ip, self.host_veth),
            format!("ip link set {} up", self.host_veth),
            format!("ip netns exec {} ip link set lo up", self.netns_name),
            format!(
                "ip netns exec {} ip addr add {}/30 dev {}",
                self.netns_name, self.session_ip, self.session_veth
            ),
            format!(
                "ip netns exec {} ip link set {} up",
                self.netns_name, self.session_veth
            ),
            format!(
                "ip netns exec {} ip route replace default via {}",
                self.netns_name, self.host_ip
            ),
            "sysctl -qw net.ipv4.ip_forward=1".to_string(),
        ];

        if !self.allow_mycelium_cidr {
            cmds.push(format!(
                "iptables -C FORWARD -i {veth} -d {myc} -j DROP 2>/dev/null || iptables -I FORWARD 1 -i {veth} -d {myc} -j DROP",
                veth = self.host_veth,
                myc = HOST_MYCELIUM_CIDR
            ));
        }

        // Prevent sibling session namespaces from routing to each other across 10.198.0.0/16.
        cmds.push(format!(
            "iptables -C FORWARD -i {veth} -d 10.198.0.0/16 -j DROP 2>/dev/null || iptables -I FORWARD 1 -i {veth} -d 10.198.0.0/16 -j DROP",
            veth = self.host_veth
        ));
        cmds.push(format!(
            "iptables -t nat -C POSTROUTING -s {ip}/32 ! -d 10.198.0.0/16 -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -s {ip}/32 ! -d 10.198.0.0/16 -j MASQUERADE",
            ip = self.session_ip
        ));

        cmds
    }

    /// Emit idempotent cleanup commands removing firewall rules, `veth`, and `netns_S`.
    #[must_use]
    pub fn teardown_commands(&self) -> Vec<String> {
        vec![
            format!(
                "iptables -D FORWARD -i {} -d {} -j DROP 2>/dev/null || true",
                self.host_veth, HOST_MYCELIUM_CIDR
            ),
            format!(
                "iptables -D FORWARD -i {} -d 10.198.0.0/16 -j DROP 2>/dev/null || true",
                self.host_veth
            ),
            format!(
                "iptables -t nat -D POSTROUTING -s {}/32 ! -d 10.198.0.0/16 -j MASQUERADE 2>/dev/null || true",
                self.session_ip
            ),
            format!("ip link del {} 2>/dev/null || true", self.host_veth),
            format!("ip netns del {} 2>/dev/null || true", self.netns_name),
        ]
    }
}

/// Build OpenSSH CLI arguments enforcing post-quantum hybrid KEX (`mlkem768x25519-sha256`),
/// Ed25519 identity-only auth, and optional OpenBao SSH CA user certificate presentation.
///
/// Works directly with `openssh --without-openssl` on `uz801`.
#[allow(dead_code)]
#[must_use]
pub fn build_pq_ssh_args(
    identity_key_path: &Path,
    certificate_path: Option<&Path>,
    port: u16,
    principal: &str,
    endpoint: &str,
) -> Vec<String> {
    let mut args = vec![
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "IdentitiesOnly=yes".to_string(),
        "-o".to_string(),
        format!("KexAlgorithms={PQ_SSH_KEX_ALGORITHMS}"),
        "-o".to_string(),
        "Ciphers=chacha20-poly1305@openssh.com,aes256-ctr".to_string(),
        "-o".to_string(),
        "StrictHostKeyChecking=accept-new".to_string(),
        "-i".to_string(),
        identity_key_path.display().to_string(),
    ];
    if let Some(cert) = certificate_path {
        args.push("-o".to_string());
        args.push(format!("CertificateFile={}", cert.display()));
    }
    args.push("-p".to_string());
    args.push(port.to_string());
    args.push(format!("{principal}@{endpoint}"));
    args
}

/// Write a runner-owned ephemeral Nebula overlay bundle into `overlay_dir` with strict
/// `0700` directory and `0600` key permissions so an unprivileged session UID cannot read keys.
pub fn stage_nebula_overlay_files(
    overlay_dir: &Path,
    ca_crt_pem: &str,
    host_crt_pem: &str,
    host_key_pem: &str,
    config_yaml: &str,
) -> Result<PathBuf, std::io::Error> {
    fs::create_dir_all(overlay_dir)?;
    fs::set_permissions(overlay_dir, fs::Permissions::from_mode(0o700))?;

    let ca_path = overlay_dir.join("ca.crt");
    let crt_path = overlay_dir.join("host.crt");
    let key_path = overlay_dir.join("host.key");
    let cfg_path = overlay_dir.join("config.yml");

    write_restricted_file(&ca_path, ca_crt_pem, 0o600)?;
    write_restricted_file(&crt_path, host_crt_pem, 0o600)?;
    write_restricted_file(&key_path, host_key_pem, 0o600)?;
    write_restricted_file(&cfg_path, config_yaml, 0o600)?;
    Ok(cfg_path)
}

fn write_restricted_file(path: &Path, content: &str, mode: u32) -> Result<(), std::io::Error> {
    fs::write(path, content)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

/// Active runner-managed per-session network namespace and overlay sidecar handles.
#[allow(dead_code)]
pub struct ActiveSessionOverlay {
    pub plan: SessionNetnsPlan,
    pub overlay_dir: PathBuf,
    pub nebula_child: Option<Child>,
}

/// Tracks active per-session `netns` overlays on `vakhta-runner` and guarantees cleanup on
/// lease revoke or session exit.
#[allow(dead_code)]
#[derive(Default)]
pub struct SessionOverlayManager {
    root_dir: PathBuf,
    active: BTreeMap<String, ActiveSessionOverlay>,
}

#[allow(dead_code)]
impl SessionOverlayManager {
    #[must_use]
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
            active: BTreeMap::new(),
        }
    }

    /// Launch a runner-owned `nebula` process inside `netns_S` for a session's ephemeral overlay.
    pub async fn start_nebula_overlay(
        &mut self,
        session_id: &str,
        ca_crt_pem: &str,
        host_crt_pem: &str,
        host_key_pem: &str,
        config_yaml: &str,
        allow_mycelium_cidr: bool,
    ) -> Result<SessionNetnsPlan, String> {
        let plan = SessionNetnsPlan::for_session(session_id, allow_mycelium_cidr);
        for cmd in plan.setup_commands() {
            let status = Command::new("sh")
                .args(["-c", &cmd])
                .status()
                .await
                .map_err(|e| format!("netns setup failed ({cmd}): {e}"))?;
            if !status.success() {
                return Err(format!("netns setup command exited {status}: {cmd}"));
            }
        }

        let overlay_dir = self.root_dir.join(&plan.short_id);
        let cfg_path = stage_nebula_overlay_files(
            &overlay_dir,
            ca_crt_pem,
            host_crt_pem,
            host_key_pem,
            config_yaml,
        )
        .map_err(|e| format!("stage overlay files: {e}"))?;

        let child = Command::new("ip")
            .args([
                "netns",
                "exec",
                &plan.netns_name,
                "nebula",
                "-config",
                cfg_path.to_str().unwrap_or("config.yml"),
            ])
            .current_dir(&overlay_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("spawn per-session nebula in {}: {e}", plan.netns_name))?;

        self.active.insert(
            session_id.to_string(),
            ActiveSessionOverlay {
                plan: plan.clone(),
                overlay_dir,
                nebula_child: Some(child),
            },
        );
        Ok(plan)
    }

    /// Tear down the session's overlay sidecar, delete `netns_S`, and wipe all staged keys.
    pub async fn teardown_session(&mut self, session_id: &str) {
        if let Some(mut entry) = self.active.remove(session_id) {
            if let Some(mut child) = entry.nebula_child.take() {
                let _ = child.kill().await;
            }
            for cmd in entry.plan.teardown_commands() {
                let _ = Command::new("sh").args(["-c", &cmd]).status().await;
            }
            let _ = fs::remove_dir_all(&entry.overlay_dir);
        }
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_netns_plans_isolate_siblings_and_block_mycelium_by_default() {
        let p1 = SessionNetnsPlan::for_session("fjord-fleet-geyser-21", false);
        let p2 = SessionNetnsPlan::for_session("amber-brisk-canyon-42", false);

        assert_ne!(p1.netns_name, p2.netns_name);
        assert_ne!(p1.host_ip, p2.host_ip);
        assert!(p1.host_veth.len() <= 15);
        assert!(p1.session_veth.len() <= 15);

        let setup = p1.setup_commands().join("\n");
        assert!(setup.contains("10.77.0.0/24 -j DROP"));
        assert!(setup.contains("10.198.0.0/16 -j DROP"));
        assert!(setup.contains("MASQUERADE"));

        let allow_myc = SessionNetnsPlan::for_session("fjord-fleet-geyser-21", true);
        assert!(
            !allow_myc
                .setup_commands()
                .join("\n")
                .contains("10.77.0.0/24 -j DROP")
        );
    }

    #[test]
    fn pq_ssh_args_enforce_mlkem_hybrid_kex_and_openbao_cert() {
        let args = build_pq_ssh_args(
            Path::new("/run/vakhta/sessions/s1/id_ed25519"),
            Some(Path::new("/run/vakhta/sessions/s1/id_ed25519-cert.pub")),
            22,
            "neocache-audit",
            "10.100.0.1",
        );
        let joined = args.join(" ");
        assert!(joined.contains("KexAlgorithms=mlkem768x25519-sha256"));
        assert!(joined.contains("IdentitiesOnly=yes"));
        assert!(joined.contains("CertificateFile=/run/vakhta/sessions/s1/id_ed25519-cert.pub"));
        assert!(joined.ends_with("-p 22 neocache-audit@10.100.0.1"));
    }

    #[test]
    fn stage_nebula_overlay_enforces_strict_0700_and_0600_modes() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vakhta-netns-test-{nanos}"));
        let cfg = stage_nebula_overlay_files(&dir, "CA", "CRT", "KEY", "pki: {}").unwrap();
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(dir.join("host.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&cfg).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
