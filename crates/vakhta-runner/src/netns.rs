use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::process::{Child, Command};

/// Post-quantum hybrid KEX list supported natively by `openssh --without-openssl`.
#[allow(dead_code)]
pub const PQ_SSH_KEX_ALGORITHMS: &str =
    "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256";

/// Deterministic Linux network namespace and TUN-move isolation layout for one session on
/// constrained MixOS hosts (`uz801-0` / `uz801-1`) as well as standard NixOS runners.
///
/// Security model (verified against UZ801 Linux 7.3.5 + BusyBox `ip` + `unshare`/`nsenter`,
/// requiring no `veth`, no `iptables`, and no `ip_forward`):
/// 1. `vakhta-runner` spawns a pinned namespace holder (`unshare --net sleep infinity`) whose
///    `/proc/<holder_pid>/ns/net` contains ONLY `lo` — zero access to `wlan0`, `nebula.mycelium`
///    (`10.77.0.0/24`), or any sibling session's overlays.
/// 2. `vakhta-runner` launches the per-session `nebula` process in the host netns under a
///    runner-owned UID with `0600` keys so its UDP underlay reaches WAN (`wlan0`) directly.
/// 3. As soon as `nebula` creates its TUN device `neb-<8hex>`, `vakhta-runner` moves ONLY that
///    TUN device into the session namespace via `ip link set <tun> netns <holder_pid>` and
///    configures `<spawner_ip>/24` inside `netns_S` via `nsenter`.
/// 4. Session commands run inside `nsenter --net=/proc/<holder_pid>/ns/net`, seeing ONLY `lo`
///    and their own ephemeral Nebula TUN (`10.199.<octet>.1/24`) — sibling sessions on the same
///    `uz801` host cannot see, sniff, or route to this session's spawned cloud VMs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionNetnsPlan {
    pub session_id: String,
    pub short_id: String,
    pub tun_dev: String,
    pub overlay_ip_cidr: String,
    pub mtu: u16,
}

impl SessionNetnsPlan {
    /// Compute a deterministic TUN-move isolation plan for `session_id`.
    ///
    /// Interface names stay strictly within Linux's 15-byte `IFNAMSIZ - 1` limit
    /// (`neb-xxxxxxxx` = 12 chars).
    #[must_use]
    pub fn for_session(session_id: &str, overlay_ip_cidr: impl Into<String>) -> Self {
        let hash = fnv1a_64(session_id.as_bytes());
        let short_id = format!("{:08x}", (hash & 0xffff_ffff) as u32);
        Self {
            session_id: session_id.to_string(),
            tun_dev: format!("neb-{short_id}"),
            short_id,
            overlay_ip_cidr: overlay_ip_cidr.into(),
            mtu: 1300,
        }
    }

    /// Emit the exact BusyBox/iproute2-compatible commands to move `tun_dev` into `holder_pid`'s
    /// isolated network namespace and bring up `lo` + `tun_dev`.
    #[must_use]
    pub fn attach_tun_commands(&self, holder_pid: u32) -> Vec<String> {
        let ns_path = format!("/proc/{holder_pid}/ns/net");
        vec![
            format!("ip link set {} netns {holder_pid}", self.tun_dev),
            format!("nsenter --net={ns_path} ip link set lo up"),
            format!(
                "nsenter --net={ns_path} ip addr replace {} dev {}",
                self.overlay_ip_cidr, self.tun_dev
            ),
            format!(
                "nsenter --net={ns_path} ip link set {} mtu {} up",
                self.tun_dev, self.mtu
            ),
        ]
    }

    /// Return the `nsenter` prefix arguments to execute a session command inside `netns_S`.
    #[allow(dead_code)]
    #[must_use]
    pub fn nsenter_prefix(holder_pid: u32) -> Vec<String> {
        vec![format!("--net=/proc/{holder_pid}/ns/net"), "--".to_string()]
    }
}

/// Build OpenSSH CLI arguments enforcing post-quantum hybrid KEX (`mlkem768x25519-sha256`),
/// Ed25519 identity-only auth, and optional OpenBao SSH CA user certificate presentation.
///
/// Works directly with `openssh-pq-client` (`OpenSSH --without-openssl`) on `uz801`.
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

/// Active runner-managed per-session network namespace holder and ephemeral Nebula sidecar.
#[allow(dead_code)]
pub struct ActiveSessionOverlay {
    pub plan: SessionNetnsPlan,
    pub overlay_dir: PathBuf,
    pub holder_pid: u32,
    pub ns_holder: Child,
    pub nebula_child: Child,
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

    /// Spawn a dedicated `netns_S` holder (`unshare --net`), start `nebula` in the host netns
    /// with runner-owned `0600` keys, wait for `tun_dev` creation, and move ONLY `tun_dev` into
    /// `netns_S` via `ip link set <tun> netns <holder_pid>`.
    pub async fn start_nebula_overlay(
        &mut self,
        session_id: &str,
        overlay_ip_cidr: &str,
        ca_crt_pem: &str,
        host_crt_pem: &str,
        host_key_pem: &str,
        config_yaml: &str,
    ) -> Result<(SessionNetnsPlan, u32), String> {
        let plan = SessionNetnsPlan::for_session(session_id, overlay_ip_cidr);
        let overlay_dir = self.root_dir.join(&plan.short_id);
        let cfg_path = stage_nebula_overlay_files(
            &overlay_dir,
            ca_crt_pem,
            host_crt_pem,
            host_key_pem,
            config_yaml,
        )
        .map_err(|e| format!("stage overlay files: {e}"))?;

        // 1. Create an empty isolated network namespace pinned by a tiny sleeping holder process.
        let ns_holder = Command::new("unshare")
            .args(["--net", "sh", "-c", "exec sleep 86400"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("spawn unshare --net holder: {e}"))?;
        let holder_pid = ns_holder
            .id()
            .ok_or_else(|| "unshare --net holder exited immediately".to_string())?;

        // 2. Start runner-owned nebula in host netns so UDP underlay uses wlan0 directly.
        let nebula_child = Command::new("nebula")
            .args(["-config", cfg_path.to_str().unwrap_or("config.yml")])
            .current_dir(&overlay_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("spawn per-session nebula: {e}"))?;

        // 3. Wait up to 5s for the TUN device to appear in host netns, then move it into netns_S.
        let sys_tun = PathBuf::from(format!("/sys/class/net/{}", plan.tun_dev));
        let mut ready = false;
        for _ in 0..50 {
            if sys_tun.exists() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if !ready {
            return Err(format!(
                "ephemeral Nebula TUN {} did not appear within 5s",
                plan.tun_dev
            ));
        }

        for cmd in plan.attach_tun_commands(holder_pid) {
            let status = Command::new("sh")
                .args(["-c", &cmd])
                .status()
                .await
                .map_err(|e| format!("attach TUN failed ({cmd}): {e}"))?;
            if !status.success() {
                return Err(format!("attach TUN exited {status}: {cmd}"));
            }
        }

        self.active.insert(
            session_id.to_string(),
            ActiveSessionOverlay {
                plan: plan.clone(),
                overlay_dir,
                holder_pid,
                ns_holder,
                nebula_child,
            },
        );
        Ok((plan, holder_pid))
    }

    /// Return the active `holder_pid` for `session_id` (used with `nsenter --net=/proc/<pid>/ns/net`).
    #[must_use]
    pub fn holder_pid(&self, session_id: &str) -> Option<u32> {
        self.active.get(session_id).map(|entry| entry.holder_pid)
    }

    /// Tear down the session's Nebula sidecar, kill the `netns_S` holder (reaping the namespace
    /// and its TUN automatically in the kernel), and wipe all staged keys.
    pub async fn teardown_session(&mut self, session_id: &str) {
        if let Some(mut entry) = self.active.remove(session_id) {
            let _ = entry.nebula_child.kill().await;
            let _ = entry.ns_holder.kill().await;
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
    fn session_netns_tun_move_plan_uses_busybox_compatible_ip_and_nsenter() {
        let p1 = SessionNetnsPlan::for_session("fjord-fleet-geyser-21", "10.199.12.1/24");
        let p2 = SessionNetnsPlan::for_session("amber-brisk-canyon-42", "10.199.44.1/24");

        assert_ne!(p1.tun_dev, p2.tun_dev);
        assert!(p1.tun_dev.len() <= 15);
        assert!(p2.tun_dev.len() <= 15);

        let cmds = p1.attach_tun_commands(4242).join("\n");
        assert!(cmds.contains(&format!("ip link set {} netns 4242", p1.tun_dev)));
        assert!(cmds.contains("nsenter --net=/proc/4242/ns/net ip link set lo up"));
        assert!(cmds.contains("10.199.12.1/24"));
        assert!(!cmds.contains("iptables"));
        assert!(!cmds.contains("veth"));

        let prefix = SessionNetnsPlan::nsenter_prefix(4242);
        assert_eq!(prefix, vec!["--net=/proc/4242/ns/net", "--"]);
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
