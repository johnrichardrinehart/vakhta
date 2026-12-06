use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::session::{HostId, SessionId};

/// Trust and hardware tier of a compute host in the vakhta fabric.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComputeTier {
    MyceliumBareMetal,
    OwnedVm,
    ConstrainedEdge,
    ConfidentialCloud,
    NonConfidentialCloud,
}

/// Runtime isolation mechanism enforced on a compute host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationKind {
    IncusMicroVm,
    NamespaceCgroupLandlock,
    TmpfsStaticDriver,
    SevSnpTdxCvm,
    LuksTangFiltered,
}

/// Confidentiality classification of a workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfidentialityLevel {
    Confidential,
    Filtered,
    Public,
}

/// Hardware remote attestation state for confidential cloud hosts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum AttestationStatus {
    NotApplicable,
    Verified {
        technology: String,
        measurement: String,
        attested_at_ms: u64,
    },
    Unverified,
}

/// Registered compute host with its tier, isolation mode, capacity, and attestation state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeHost {
    pub host_id: HostId,
    pub tier: ComputeTier,
    pub isolation: IsolationKind,
    pub arch: String,
    pub ram_mib: u32,
    pub cpu_cores: u16,
    #[serde(default = "default_true")]
    pub healthy: bool,
    #[serde(default = "default_not_applicable")]
    pub attestation: AttestationStatus,
    #[serde(default)]
    pub allow_heavy_builds: bool,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

const fn default_true() -> bool {
    true
}

const fn default_not_applicable() -> AttestationStatus {
    AttestationStatus::NotApplicable
}

fn default_workspace_path() -> String {
    "/workspace".to_string()
}

/// Resource and confidentiality requirements for scheduling a session workload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadSpec {
    pub session_id: SessionId,
    pub confidentiality: ConfidentialityLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_arch: Option<String>,
    pub min_ram_mib: u32,
    #[serde(default)]
    pub needs_heavy_build: bool,
    #[serde(default)]
    pub driver_only: bool,
    #[serde(default = "default_workspace_path")]
    pub workspace_path: String,
}

/// Concrete host-side isolation launch specification emitted by the scheduler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IsolationLaunchSpec {
    IncusMicroVm {
        profile: String,
        instance_name: String,
        args: Vec<String>,
    },
    NamespaceCgroupLandlock {
        unshare_args: Vec<String>,
        cgroup_path: String,
        landlock_ro_paths: Vec<String>,
        landlock_rw_paths: Vec<String>,
        nested_kvm_forbidden: bool,
    },
    TmpfsStaticDriver {
        binary: String,
        tmpfs_dir: String,
        args: Vec<String>,
        emmc_io_forbidden: bool,
    },
    SevSnpTdxCvm {
        technology: String,
        expected_measurement: String,
        verify_attestation_before_unseal: bool,
        workspace_mount: String,
    },
    LuksTangFiltered {
        tang_bound_volume: String,
        filtered_workspace_path: String,
        redact_secrets_before_sync: bool,
    },
}

/// Placement result selecting a compute host and its concrete isolation plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlacementDecision {
    pub host_id: HostId,
    pub tier: ComputeTier,
    pub isolation: IsolationKind,
    pub launch_spec: IsolationLaunchSpec,
    pub reason: String,
}

/// Errors produced by compute host registration and workload scheduling.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ComputeError {
    #[error("host_id cannot be empty")]
    EmptyHostId,
    #[error("invalid host configuration for {host_id}: {reason}")]
    InvalidHostConfig { host_id: HostId, reason: String },
    #[error("no eligible compute host for session {session_id}: {reason}")]
    NoEligibleHost {
        session_id: SessionId,
        reason: String,
    },
}

/// Registry of compute hosts and confidentiality-tiered placement scheduler.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeRegistry {
    #[serde(default)]
    pub hosts: BTreeMap<HostId, ComputeHost>,
    #[serde(default)]
    pub allowed_cvm_measurements: BTreeSet<String>,
}

impl ComputeRegistry {
    /// Add an approved hardware measurement digest for confidential cloud VMs.
    pub fn allow_cvm_measurement(&mut self, measurement: impl Into<String>) {
        let trimmed = measurement.into().trim().to_string();
        if !trimmed.is_empty() {
            self.allowed_cvm_measurements.insert(trimmed);
        }
    }

    /// Register or update a compute host after checking tier-isolation invariants.
    pub fn register_host(&mut self, host: ComputeHost) -> Result<ComputeHost, ComputeError> {
        if host.host_id.as_str().trim().is_empty() {
            return Err(ComputeError::EmptyHostId);
        }
        if host.arch.trim().is_empty() {
            return Err(ComputeError::InvalidHostConfig {
                host_id: host.host_id,
                reason: "arch cannot be empty".to_string(),
            });
        }
        if host.tier == ComputeTier::OwnedVm
            && host.isolation != IsolationKind::NamespaceCgroupLandlock
        {
            return Err(ComputeError::InvalidHostConfig {
                host_id: host.host_id,
                reason:
                    "owned_vm hosts must use namespace_cgroup_landlock (nested KVM is forbidden)"
                        .to_string(),
            });
        }
        if host.tier == ComputeTier::ConstrainedEdge && host.allow_heavy_builds {
            return Err(ComputeError::InvalidHostConfig {
                host_id: host.host_id,
                reason: "constrained_edge hosts cannot enable allow_heavy_builds".to_string(),
            });
        }

        self.hosts.insert(host.host_id.clone(), host.clone());
        Ok(host)
    }

    /// Return all registered hosts in deterministic `host_id` order.
    #[must_use]
    pub fn list_hosts(&self) -> Vec<ComputeHost> {
        self.hosts.values().cloned().collect()
    }

    /// Select the highest-ranked eligible host and generate a concrete isolation launch spec.
    pub fn schedule(&self, workload: &WorkloadSpec) -> Result<PlacementDecision, ComputeError> {
        if workload.driver_only && workload.needs_heavy_build {
            return Err(ComputeError::NoEligibleHost {
                session_id: workload.session_id.clone(),
                reason: "workload cannot request both driver_only and needs_heavy_build"
                    .to_string(),
            });
        }

        let mut rejections: Vec<String> = Vec::new();
        let mut eligible: Vec<&ComputeHost> = Vec::new();

        for host in self.hosts.values() {
            match self.check_eligibility(host, workload) {
                Ok(()) => eligible.push(host),
                Err(why) => rejections.push(format!("{}: {why}", host.host_id)),
            }
        }

        if eligible.is_empty() {
            let reason = if self.hosts.is_empty() {
                "no compute hosts are registered".to_string()
            } else {
                rejections.join("; ")
            };
            return Err(ComputeError::NoEligibleHost {
                session_id: workload.session_id.clone(),
                reason,
            });
        }

        eligible.sort_by(|a, b| {
            tier_rank(a.tier, workload.driver_only)
                .cmp(&tier_rank(b.tier, workload.driver_only))
                .then_with(|| b.ram_mib.cmp(&a.ram_mib))
                .then_with(|| b.cpu_cores.cmp(&a.cpu_cores))
                .then_with(|| a.host_id.cmp(&b.host_id))
        });

        let chosen = eligible[0];
        let effective_isolation = effective_isolation_for(chosen);
        let launch_spec = build_launch_spec(chosen, effective_isolation, workload);

        Ok(PlacementDecision {
            host_id: chosen.host_id.clone(),
            tier: chosen.tier,
            isolation: effective_isolation,
            launch_spec,
            reason: format!(
                "selected {:?} host {} ({} MiB RAM, {} cores, {:?}) for {:?} workload",
                chosen.tier,
                chosen.host_id,
                chosen.ram_mib,
                chosen.cpu_cores,
                effective_isolation,
                workload.confidentiality
            ),
        })
    }

    fn check_eligibility(
        &self,
        host: &ComputeHost,
        workload: &WorkloadSpec,
    ) -> Result<(), &'static str> {
        if !host.healthy {
            return Err("host is unhealthy");
        }
        if host.ram_mib < workload.min_ram_mib {
            return Err("insufficient RAM");
        }
        if let Some(ref arch) = workload.required_arch {
            if host.arch != *arch {
                return Err("architecture mismatch");
            }
        }

        // Constrained edge (for example UZ801) is strictly a RAM-only driver/harness tier.
        if host.tier == ComputeTier::ConstrainedEdge {
            if workload.needs_heavy_build {
                return Err("constrained_edge refuses heavy builds");
            }
            if !workload.driver_only {
                return Err("constrained_edge accepts only driver_only workloads");
            }
        }

        if workload.needs_heavy_build && !host.allow_heavy_builds {
            return Err("host does not permit heavy builds");
        }

        if host.tier == ComputeTier::OwnedVm
            && host.isolation != IsolationKind::NamespaceCgroupLandlock
        {
            return Err("owned_vm requires namespace_cgroup_landlock");
        }

        match workload.confidentiality {
            ConfidentialityLevel::Confidential => match host.tier {
                ComputeTier::MyceliumBareMetal | ComputeTier::OwnedVm => Ok(()),
                ComputeTier::ConstrainedEdge => {
                    if workload.driver_only {
                        Ok(())
                    } else {
                        Err("constrained_edge accepts confidential workloads only when driver_only")
                    }
                }
                ComputeTier::ConfidentialCloud => self.check_verified_cvm(host),
                ComputeTier::NonConfidentialCloud => {
                    Err("confidential workloads cannot run on non_confidential_cloud")
                }
            },
            ConfidentialityLevel::Filtered | ConfidentialityLevel::Public => match host.tier {
                ComputeTier::ConfidentialCloud => self.check_verified_cvm(host),
                ComputeTier::MyceliumBareMetal
                | ComputeTier::OwnedVm
                | ComputeTier::ConstrainedEdge
                | ComputeTier::NonConfidentialCloud => Ok(()),
            },
        }
    }

    fn check_verified_cvm(&self, host: &ComputeHost) -> Result<(), &'static str> {
        if host.isolation != IsolationKind::SevSnpTdxCvm {
            return Err("confidential_cloud requires sev_snp_tdx_cvm isolation");
        }
        match &host.attestation {
            AttestationStatus::Verified { measurement, .. } => {
                if measurement.trim().is_empty() {
                    return Err("confidential_cloud attestation measurement is empty");
                }
                if !self.allowed_cvm_measurements.is_empty()
                    && !self.allowed_cvm_measurements.contains(measurement)
                {
                    return Err("confidential_cloud measurement is not in allowlist");
                }
                Ok(())
            }
            AttestationStatus::Unverified | AttestationStatus::NotApplicable => {
                Err("confidential_cloud host lacks verified hardware attestation")
            }
        }
    }
}

const fn tier_rank(tier: ComputeTier, driver_only: bool) -> u8 {
    if driver_only {
        match tier {
            ComputeTier::ConstrainedEdge => 0,
            ComputeTier::MyceliumBareMetal => 1,
            ComputeTier::OwnedVm => 2,
            ComputeTier::ConfidentialCloud => 3,
            ComputeTier::NonConfidentialCloud => 4,
        }
    } else {
        match tier {
            ComputeTier::MyceliumBareMetal => 0,
            ComputeTier::OwnedVm => 1,
            ComputeTier::ConfidentialCloud => 2,
            ComputeTier::NonConfidentialCloud => 3,
            ComputeTier::ConstrainedEdge => 4,
        }
    }
}

const fn effective_isolation_for(host: &ComputeHost) -> IsolationKind {
    match host.tier {
        ComputeTier::OwnedVm => IsolationKind::NamespaceCgroupLandlock,
        ComputeTier::ConstrainedEdge => IsolationKind::TmpfsStaticDriver,
        ComputeTier::ConfidentialCloud => IsolationKind::SevSnpTdxCvm,
        ComputeTier::MyceliumBareMetal | ComputeTier::NonConfidentialCloud => host.isolation,
    }
}

fn sanitize_instance_token(raw: &str) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    if out.len() > 40 {
        out.truncate(40);
    }
    out.trim_matches('-').to_string()
}

fn build_launch_spec(
    host: &ComputeHost,
    isolation: IsolationKind,
    workload: &WorkloadSpec,
) -> IsolationLaunchSpec {
    let safe_sid = sanitize_instance_token(workload.session_id.as_str());
    let workspace = if workload.workspace_path.trim().is_empty() {
        format!("/var/lib/vakhta/workspaces/{safe_sid}")
    } else {
        workload.workspace_path.clone()
    };

    match isolation {
        IsolationKind::IncusMicroVm => {
            let instance_name = format!("vakhta-{safe_sid}");
            let profile = "vakhta-microvm".to_string();
            let args = vec![
                "launch".to_string(),
                "images:nixos".to_string(),
                instance_name.clone(),
                "--vm".to_string(),
                "--profile".to_string(),
                profile.clone(),
                "--config".to_string(),
                format!("limits.memory={}MiB", workload.min_ram_mib.max(512)),
                "--device".to_string(),
                format!("workspace,disk,source={workspace},path=/workspace"),
            ];
            IsolationLaunchSpec::IncusMicroVm {
                profile,
                instance_name,
                args,
            }
        }
        IsolationKind::NamespaceCgroupLandlock => IsolationLaunchSpec::NamespaceCgroupLandlock {
            unshare_args: vec![
                "--user".to_string(),
                "--map-root-user".to_string(),
                "--pid".to_string(),
                "--fork".to_string(),
                "--mount".to_string(),
                "--net".to_string(),
                "--uts".to_string(),
            ],
            cgroup_path: format!("/sys/fs/cgroup/vakhta.slice/session-{safe_sid}"),
            landlock_ro_paths: vec![
                "/nix/store".to_string(),
                "/etc/ssl/certs".to_string(),
                "/usr/bin".to_string(),
            ],
            landlock_rw_paths: vec![workspace, format!("/tmp/vakhta-{safe_sid}")],
            nested_kvm_forbidden: true,
        },
        IsolationKind::TmpfsStaticDriver => {
            let tmpfs_dir = format!("/run/vakhta/{safe_sid}");
            IsolationLaunchSpec::TmpfsStaticDriver {
                binary: "vakhta-driver".to_string(),
                tmpfs_dir: tmpfs_dir.clone(),
                args: vec![
                    "--session".to_string(),
                    workload.session_id.to_string(),
                    "--host".to_string(),
                    host.host_id.to_string(),
                    "--tmpfs-dir".to_string(),
                    tmpfs_dir,
                ],
                emmc_io_forbidden: true,
            }
        }
        IsolationKind::SevSnpTdxCvm => {
            let (technology, expected_measurement) = match &host.attestation {
                AttestationStatus::Verified {
                    technology,
                    measurement,
                    ..
                } => (technology.clone(), measurement.clone()),
                _ => ("sev-snp".to_string(), String::new()),
            };
            IsolationLaunchSpec::SevSnpTdxCvm {
                technology,
                expected_measurement,
                verify_attestation_before_unseal: true,
                workspace_mount: workspace,
            }
        }
        IsolationKind::LuksTangFiltered => IsolationLaunchSpec::LuksTangFiltered {
            tang_bound_volume: format!("vakhta-luks-tang-{safe_sid}"),
            filtered_workspace_path: workspace,
            redact_secrets_before_sync: true,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_host(
        id: &str,
        tier: ComputeTier,
        isolation: IsolationKind,
        ram_mib: u32,
        attestation: AttestationStatus,
        allow_heavy_builds: bool,
    ) -> ComputeHost {
        ComputeHost {
            host_id: HostId::new(id),
            tier,
            isolation,
            arch: "x86_64-linux".to_string(),
            ram_mib,
            cpu_cores: 8,
            healthy: true,
            attestation,
            allow_heavy_builds,
            labels: BTreeMap::new(),
        }
    }

    #[test]
    fn confidential_workload_rejects_non_confidential_and_unverified_cvm() {
        let mut reg = ComputeRegistry::default();
        reg.register_host(sample_host(
            "cloud-plain",
            ComputeTier::NonConfidentialCloud,
            IsolationKind::LuksTangFiltered,
            32_768,
            AttestationStatus::NotApplicable,
            true,
        ))
        .expect("register plain");
        reg.register_host(sample_host(
            "cloud-cvm-unverified",
            ComputeTier::ConfidentialCloud,
            IsolationKind::SevSnpTdxCvm,
            32_768,
            AttestationStatus::Unverified,
            true,
        ))
        .expect("register unverified cvm");

        let spec = WorkloadSpec {
            session_id: SessionId::new("sess-secret"),
            confidentiality: ConfidentialityLevel::Confidential,
            required_arch: None,
            min_ram_mib: 4_096,
            needs_heavy_build: true,
            driver_only: false,
            workspace_path: "/work/secret".to_string(),
        };
        let err = reg
            .schedule(&spec)
            .expect_err("must reject non-confidential and unverified CVM");
        assert!(matches!(err, ComputeError::NoEligibleHost { .. }));

        reg.allow_cvm_measurement("sha384:trusted-cvm-01");
        reg.register_host(sample_host(
            "cloud-cvm-verified",
            ComputeTier::ConfidentialCloud,
            IsolationKind::SevSnpTdxCvm,
            32_768,
            AttestationStatus::Verified {
                technology: "AMD SEV-SNP".to_string(),
                measurement: "sha384:trusted-cvm-01".to_string(),
                attested_at_ms: 1_000,
            },
            true,
        ))
        .expect("register verified cvm");

        let decision = reg.schedule(&spec).expect("verified CVM accepted");
        assert_eq!(decision.host_id, HostId::new("cloud-cvm-verified"));
        assert_eq!(decision.isolation, IsolationKind::SevSnpTdxCvm);
        assert!(matches!(
            decision.launch_spec,
            IsolationLaunchSpec::SevSnpTdxCvm {
                verify_attestation_before_unseal: true,
                ..
            }
        ));
    }

    #[test]
    fn constrained_edge_refuses_heavy_builds_and_accepts_driver_only() {
        let mut reg = ComputeRegistry::default();
        let mut uz801 = sample_host(
            "uz801-0",
            ComputeTier::ConstrainedEdge,
            IsolationKind::TmpfsStaticDriver,
            400,
            AttestationStatus::NotApplicable,
            false,
        );
        uz801.arch = "aarch64-linux".to_string();
        uz801.cpu_cores = 4;
        reg.register_host(uz801).expect("register uz801");

        let heavy = WorkloadSpec {
            session_id: SessionId::new("sess-heavy"),
            confidentiality: ConfidentialityLevel::Public,
            required_arch: Some("aarch64-linux".to_string()),
            min_ram_mib: 128,
            needs_heavy_build: true,
            driver_only: false,
            workspace_path: "/work/build".to_string(),
        };
        assert!(reg.schedule(&heavy).is_err());

        let driver = WorkloadSpec {
            session_id: SessionId::new("sess-edge"),
            confidentiality: ConfidentialityLevel::Confidential,
            required_arch: Some("aarch64-linux".to_string()),
            min_ram_mib: 64,
            needs_heavy_build: false,
            driver_only: true,
            workspace_path: "/run/vakhta".to_string(),
        };
        let decision = reg.schedule(&driver).expect("driver_only accepted");
        assert_eq!(decision.host_id, HostId::new("uz801-0"));
        assert!(matches!(
            decision.launch_spec,
            IsolationLaunchSpec::TmpfsStaticDriver {
                emmc_io_forbidden: true,
                ..
            }
        ));
    }

    #[test]
    fn owned_vm_enforces_non_nested_namespace_landlock_isolation() {
        let mut reg = ComputeRegistry::default();
        let invalid = sample_host(
            "vm-bad",
            ComputeTier::OwnedVm,
            IsolationKind::IncusMicroVm,
            8_192,
            AttestationStatus::NotApplicable,
            true,
        );
        assert!(matches!(
            reg.register_host(invalid),
            Err(ComputeError::InvalidHostConfig { .. })
        ));

        reg.register_host(sample_host(
            "vm-good",
            ComputeTier::OwnedVm,
            IsolationKind::NamespaceCgroupLandlock,
            8_192,
            AttestationStatus::NotApplicable,
            true,
        ))
        .expect("register owned vm");

        let decision = reg
            .schedule(&WorkloadSpec {
                session_id: SessionId::new("sess-vm"),
                confidentiality: ConfidentialityLevel::Confidential,
                required_arch: None,
                min_ram_mib: 2_048,
                needs_heavy_build: true,
                driver_only: false,
                workspace_path: "/home/agent/work".to_string(),
            })
            .expect("schedule on owned vm");
        assert_eq!(decision.isolation, IsolationKind::NamespaceCgroupLandlock);
        assert!(matches!(
            decision.launch_spec,
            IsolationLaunchSpec::NamespaceCgroupLandlock {
                nested_kvm_forbidden: true,
                ..
            }
        ));
    }
}
