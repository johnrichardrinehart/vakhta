use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use vakhta_core::broker::{ApprovalRequest, Capability, CapabilityRequest};
use vakhta_core::cloud::{CloudInstance, CloudProviderKind, CloudProvisionSpec, ImageProvenance};
use vakhta_core::compute::{
    AttestationStatus, ComputeHost, ComputeTier, ConfidentialityLevel, IsolationKind,
};
use vakhta_core::session::{HostId, SessionId};

/// HTTP request payload submitted to `POST /v1/cloud/provision`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudProvisionHttpReq {
    pub request_id: String,
    #[serde(default = "default_deployment")]
    pub deployment: String,
    pub provider: CloudProviderKind,
    pub region: String,
    pub instance_type: String,
    pub session_id: String,
    #[serde(default)]
    pub host_id: Option<String>,
    pub confidentiality: ConfidentialityLevel,
    #[serde(default)]
    pub ttl_ms: Option<u64>,
    pub justification: String,
    pub estimated_cost_units: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_provenance: Option<ImageProvenance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spawner_ssh_pubkey: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_description: Option<String>,
}

fn default_deployment() -> String {
    "default".to_string()
}

impl CloudProvisionHttpReq {
    /// Convert this HTTP request into a policy-checkable `CloudProvisionSpec`.
    #[must_use]
    pub fn to_provision_spec(&self) -> CloudProvisionSpec {
        CloudProvisionSpec {
            provider: self.provider,
            region: self.region.clone(),
            instance_type: self.instance_type.clone(),
            session_id: SessionId::new(self.session_id.clone()),
            host_id: self
                .host_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(HostId::new),
            confidentiality: self.confidentiality,
            ttl_ms: self.ttl_ms,
            estimated_cost_units: self.estimated_cost_units,
            image_provenance: self.image_provenance.clone(),
            spawner_ssh_pubkey: self.spawner_ssh_pubkey.clone(),
            machine_description: self.machine_description.clone(),
        }
    }

    /// Translate this provisioning request into a `Capability::ProvisionCompute` broker request.
    #[must_use]
    pub fn to_capability_request(&self, timestamp_ms: u64) -> CapabilityRequest {
        let host_id = self
            .host_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(
                || HostId::new(format!("cloud-{}", self.provider.as_str())),
                HostId::new,
            );
        CapabilityRequest {
            request_id: self.request_id.clone(),
            deployment: self.deployment.clone(),
            host_id,
            session_id: SessionId::new(self.session_id.clone()),
            capability: Capability::ProvisionCompute,
            resource: format!(
                "cloud:{}:{}:{}",
                self.provider.as_str(),
                self.region.trim(),
                self.instance_type.trim()
            ),
            justification: self.justification.clone(),
            estimated_cost_units: self.estimated_cost_units,
            timestamp_ms,
        }
    }
}

/// Response returned by `POST /v1/cloud/provision` (`202 Accepted`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudProvisionResp {
    pub instance: CloudInstance,
    pub approval: ApprovalRequest,
    pub awakeable_id: String,
}

/// Response returned by `POST /v1/cloud/{id}/attest` (`200 OK`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudAttestResp {
    pub instance: CloudInstance,
    pub registered_host: ComputeHost,
}

/// Optional request body accepted by `POST /v1/cloud/{id}/teardown`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudTeardownReq {
    #[serde(default = "default_teardown_actor")]
    pub actor: String,
    #[serde(default = "default_teardown_reason")]
    pub reason: String,
}

fn default_teardown_actor() -> String {
    "operator".to_string()
}

fn default_teardown_reason() -> String {
    "manual_or_ttl_teardown".to_string()
}

/// Response returned by `POST /v1/cloud/{id}/teardown` (`200 OK`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudTeardownResp {
    pub instance: CloudInstance,
    pub host_marked_unhealthy: bool,
}

/// Synthesize the `ComputeHost` entry registered into `ComputeRegistry` after attestation.
///
/// Only instances that are `Confidential`, hold a `Verified` hardware attestation status, and
/// hold an active confidential key lease are registered as `ConfidentialCloud` with
/// `SevSnpTdxCvm` isolation. Every other cloud instance registers strictly as
/// `NonConfidentialCloud` with `LuksTangFiltered` isolation.
#[must_use]
pub fn build_compute_host_for_instance(instance: &CloudInstance) -> ComputeHost {
    let is_verified_confidential = instance.confidentiality == ConfidentialityLevel::Confidential
        && matches!(instance.attestation, AttestationStatus::Verified { .. })
        && instance
            .key_release_lease
            .as_ref()
            .is_some_and(|lease| lease.confidential_keys_released && !lease.revoked);

    let (tier, isolation) = if is_verified_confidential {
        (ComputeTier::ConfidentialCloud, IsolationKind::SevSnpTdxCvm)
    } else {
        (
            ComputeTier::NonConfidentialCloud,
            IsolationKind::LuksTangFiltered,
        )
    };

    let (ram_mib, cpu_cores) = instance_type_capacity(&instance.instance_type);
    let mut labels = BTreeMap::new();
    labels.insert("cloud_provider".to_string(), instance.provider.to_string());
    labels.insert("cloud_region".to_string(), instance.region.clone());
    labels.insert(
        "cloud_instance_type".to_string(),
        instance.instance_type.clone(),
    );
    labels.insert(
        "cloud_instance_id".to_string(),
        instance.instance_id.clone(),
    );

    ComputeHost {
        host_id: instance.host_id.clone(),
        tier,
        isolation,
        arch: "x86_64-linux".to_string(),
        ram_mib,
        cpu_cores,
        healthy: true,
        attestation: instance.attestation.clone(),
        allow_heavy_builds: true,
        labels,
    }
}

fn instance_type_capacity(instance_type: &str) -> (u32, u16) {
    match instance_type {
        "cpx21" | "sprite-sm" | "exe-vm-sm" | "cpu-4" => (8_192, 4),
        "cpx31" | "sprite-md" | "exe-vm-md" | "cpu-8" | "ccx23-sev" | "exe-vm-sev"
        | "c3d-standard-4" | "n2d-standard-4" | "c3-standard-4" => (16_384, 8),
        "cpx41" | "sprite-lg" | "performance-4x" | "ccx33-sev" | "exe-vm-tdx" | "gpu-l4"
        | "c3d-standard-8" | "n2d-standard-8" | "c3-standard-8" => (32_768, 16),
        "c3d-standard-16" | "gpu-a100-tdx" | "gpu-h100-tdx" => (65_536, 32),
        _ => (16_384, 8),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vakhta_core::cloud::{
        AttestationReport, AttestationTech, CloudRegistry, ProvisioningPolicy,
    };

    #[test]
    fn maps_verified_cvm_and_non_confidential_instances_to_strict_compute_tiers() {
        let mut reg = CloudRegistry::with_policy(ProvisioningPolicy::default());
        let cvm_spec = CloudProvisionSpec {
            provider: CloudProviderKind::Hetzner,
            region: "fsn1".to_string(),
            instance_type: "ccx23-sev".to_string(),
            session_id: SessionId::new("sess-1"),
            host_id: None,
            confidentiality: ConfidentialityLevel::Confidential,
            ttl_ms: None,
            estimated_cost_units: 200,
            image_provenance: None,
            spawner_ssh_pubkey: None,
            machine_description: None,
        };
        let pending = reg
            .create_pending(&cvm_spec, "apr-1", 1_000)
            .expect("pending");
        let awaiting = reg.activate_after_approval("apr-1", 2_000).expect("active");
        let measurement =
            "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90".to_string();
        let report = AttestationReport {
            technology: AttestationTech::AmdSevSnp,
            measurement_hex: measurement.clone(),
            nonce: awaiting.attestation_nonce.clone(),
            report_digest_sha256: AttestationReport::compute_digest(
                AttestationTech::AmdSevSnp,
                &measurement,
                &awaiting.attestation_nonce,
            ),
        };
        let attested = reg
            .verify_attestation_and_release_keys(&pending.instance_id, &report, 3_000)
            .expect("attested");
        let cvm_host = build_compute_host_for_instance(&attested);
        assert_eq!(cvm_host.tier, ComputeTier::ConfidentialCloud);
        assert_eq!(cvm_host.isolation, IsolationKind::SevSnpTdxCvm);

        // Non-confidential FlySprites instance maps strictly to NonConfidentialCloud + LuksTangFiltered.
        let plain_spec = CloudProvisionSpec {
            provider: CloudProviderKind::FlySprites,
            region: "iad".to_string(),
            instance_type: "sprite-md".to_string(),
            session_id: SessionId::new("sess-2"),
            host_id: None,
            confidentiality: ConfidentialityLevel::Public,
            ttl_ms: None,
            estimated_cost_units: 50,
            image_provenance: None,
            spawner_ssh_pubkey: None,
            machine_description: None,
        };
        let p2 = reg
            .create_pending(&plain_spec, "apr-2", 4_000)
            .expect("pending 2");
        let a2 = reg.activate_after_approval("apr-2", 5_000).expect("a2");
        let tang = AttestationReport {
            technology: AttestationTech::LuksTangNonConfidential,
            measurement_hex: String::new(),
            nonce: a2.attestation_nonce.clone(),
            report_digest_sha256: AttestationReport::compute_digest(
                AttestationTech::LuksTangNonConfidential,
                "",
                &a2.attestation_nonce,
            ),
        };
        let active_plain = reg
            .verify_attestation_and_release_keys(&p2.instance_id, &tang, 6_000)
            .expect("active plain");
        let plain_host = build_compute_host_for_instance(&active_plain);
        assert_eq!(plain_host.tier, ComputeTier::NonConfidentialCloud);
        assert_eq!(plain_host.isolation, IsolationKind::LuksTangFiltered);
    }
}
