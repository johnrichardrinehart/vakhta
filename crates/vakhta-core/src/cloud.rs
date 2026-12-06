use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::compute::{AttestationStatus, ConfidentialityLevel};
use crate::session::{HostId, SessionId};

/// Default TTL for ephemeral cloud instances (30 minutes).
pub const DEFAULT_CLOUD_TTL_MS: u64 = 30 * 60 * 1000;

/// Maximum permitted TTL ceiling for ephemeral cloud instances (4 hours).
pub const MAX_CLOUD_TTL_MS: u64 = 4 * 60 * 60 * 1000;

/// Default maximum cost units allowed for a single cloud provisioning request.
pub const DEFAULT_MAX_CLOUD_COST_UNITS: u64 = 5_000;

/// Key release scope for attested confidential cloud instances.
pub const CONFIDENTIAL_KEY_SCOPE: &str = "luks+nebula+spiffe-confidential";

/// Key release scope for non-confidential cloud instances bound to Tang only.
pub const NON_CONFIDENTIAL_KEY_SCOPE: &str = "tang-public-only";

/// Supported external cloud compute providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudProviderKind {
    Hetzner,
    FlySprites,
    ExeDev,
    Modal,
}

impl CloudProviderKind {
    /// Return the canonical snake_case identifier for this provider.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hetzner => "hetzner",
            Self::FlySprites => "fly_sprites",
            Self::ExeDev => "exe_dev",
            Self::Modal => "modal",
        }
    }
}

impl fmt::Display for CloudProviderKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Hardware or disk-binding attestation technology presented by a cloud instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationTech {
    AmdSevSnp,
    IntelTdx,
    LuksTangNonConfidential,
}

impl AttestationTech {
    /// Return the canonical snake_case key used in measurement allowlists.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AmdSevSnp => "amd_sev_snp",
            Self::IntelTdx => "intel_tdx",
            Self::LuksTangNonConfidential => "luks_tang_non_confidential",
        }
    }

    /// Return true when this technology provides hardware confidential-VM attestation.
    #[must_use]
    pub const fn is_confidential_hardware(self) -> bool {
        matches!(self, Self::AmdSevSnp | Self::IntelTdx)
    }
}

impl fmt::Display for AttestationTech {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lifecycle state of an ephemeral cloud instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudInstanceStatus {
    PendingApproval,
    AwaitingAttestation,
    Active,
    Terminated,
}

/// Per-provider allowed regions and instance types.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderAllowlist {
    pub regions: Vec<String>,
    pub instance_types: Vec<String>,
}

/// Allowlist, TTL ceiling, cost cap, and hardware measurement policy for cloud provisioning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisioningPolicy {
    pub providers: BTreeMap<CloudProviderKind, ProviderAllowlist>,
    #[serde(default = "default_cloud_ttl_ms")]
    pub default_ttl_ms: u64,
    #[serde(default = "default_max_cloud_ttl_ms")]
    pub max_ttl_ms: u64,
    #[serde(default)]
    pub allowed_measurements: BTreeMap<String, Vec<String>>,
    #[serde(default = "default_max_cloud_cost_units")]
    pub max_cost_per_provision: u64,
}

const fn default_cloud_ttl_ms() -> u64 {
    DEFAULT_CLOUD_TTL_MS
}

const fn default_max_cloud_ttl_ms() -> u64 {
    MAX_CLOUD_TTL_MS
}

const fn default_max_cloud_cost_units() -> u64 {
    DEFAULT_MAX_CLOUD_COST_UNITS
}

impl Default for ProvisioningPolicy {
    fn default() -> Self {
        let mut providers = BTreeMap::new();
        providers.insert(
            CloudProviderKind::Hetzner,
            ProviderAllowlist {
                regions: vec![
                    "fsn1".to_string(),
                    "nbg1".to_string(),
                    "hel1".to_string(),
                    "ash".to_string(),
                ],
                instance_types: vec![
                    "cpx21".to_string(),
                    "cpx31".to_string(),
                    "cpx41".to_string(),
                    "ccx23-sev".to_string(),
                    "ccx33-sev".to_string(),
                ],
            },
        );
        providers.insert(
            CloudProviderKind::FlySprites,
            ProviderAllowlist {
                regions: vec![
                    "iad".to_string(),
                    "ord".to_string(),
                    "ams".to_string(),
                    "fra".to_string(),
                    "sjc".to_string(),
                ],
                instance_types: vec![
                    "sprite-sm".to_string(),
                    "sprite-md".to_string(),
                    "sprite-lg".to_string(),
                    "performance-4x".to_string(),
                ],
            },
        );
        providers.insert(
            CloudProviderKind::ExeDev,
            ProviderAllowlist {
                regions: vec![
                    "us-east".to_string(),
                    "us-west".to_string(),
                    "eu-central".to_string(),
                ],
                instance_types: vec![
                    "exe-vm-sm".to_string(),
                    "exe-vm-md".to_string(),
                    "exe-vm-sev".to_string(),
                    "exe-vm-tdx".to_string(),
                ],
            },
        );
        providers.insert(
            CloudProviderKind::Modal,
            ProviderAllowlist {
                regions: vec![
                    "us-east".to_string(),
                    "us-west".to_string(),
                    "eu-west".to_string(),
                ],
                instance_types: vec![
                    "cpu-4".to_string(),
                    "cpu-8".to_string(),
                    "gpu-l4".to_string(),
                    "gpu-a100-tdx".to_string(),
                    "gpu-h100-tdx".to_string(),
                ],
            },
        );

        let mut allowed_measurements = BTreeMap::new();
        allowed_measurements.insert(
            AttestationTech::AmdSevSnp.as_str().to_string(),
            vec!["a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90".to_string()],
        );
        allowed_measurements.insert(
            AttestationTech::IntelTdx.as_str().to_string(),
            vec!["0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20".to_string()],
        );

        Self {
            providers,
            default_ttl_ms: DEFAULT_CLOUD_TTL_MS,
            max_ttl_ms: MAX_CLOUD_TTL_MS,
            allowed_measurements,
            max_cost_per_provision: DEFAULT_MAX_CLOUD_COST_UNITS,
        }
    }
}

impl ProvisioningPolicy {
    /// Add an allowlisted hardware measurement hex string for SEV-SNP or TDX.
    pub fn allow_measurement(&mut self, tech: AttestationTech, measurement_hex: impl Into<String>) {
        if !tech.is_confidential_hardware() {
            return;
        }
        let normalized = measurement_hex.into().trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return;
        }
        let entry = self
            .allowed_measurements
            .entry(tech.as_str().to_string())
            .or_default();
        if !entry.contains(&normalized) {
            entry.push(normalized);
        }
    }
}

/// Hardware or Tang attestation evidence presented before key release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationReport {
    pub technology: AttestationTech,
    pub measurement_hex: String,
    pub nonce: String,
    pub report_digest_sha256: String,
}

impl AttestationReport {
    /// Compute a deterministic SHA-256 report digest over technology, measurement, and nonce.
    #[must_use]
    pub fn compute_digest(
        technology: AttestationTech,
        measurement_hex: &str,
        nonce: &str,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(technology.as_str().as_bytes());
        hasher.update(b"|");
        hasher.update(measurement_hex.trim().to_ascii_lowercase().as_bytes());
        hasher.update(b"|");
        hasher.update(nonce.trim().as_bytes());
        hex_lower(&hasher.finalize())
    }
}

/// RAM-only key release lease issued after attestation verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyReleaseLease {
    pub lease_id: String,
    pub instance_id: String,
    pub scope: String,
    pub confidential_keys_released: bool,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub revoked: bool,
}

/// Provisioning specification validated before creating a pending cloud instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudProvisionSpec {
    pub provider: CloudProviderKind,
    pub region: String,
    pub instance_type: String,
    pub session_id: SessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<HostId>,
    pub confidentiality: ConfidentialityLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<u64>,
    pub estimated_cost_units: u64,
}

/// Tracked ephemeral cloud instance record persisted in the control-plane snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudInstance {
    pub instance_id: String,
    pub approval_request_id: String,
    pub provider: CloudProviderKind,
    pub region: String,
    pub instance_type: String,
    pub session_id: SessionId,
    pub host_id: HostId,
    pub confidentiality: ConfidentialityLevel,
    pub status: CloudInstanceStatus,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub ttl_ms: u64,
    pub teardown_timer_scheduled: bool,
    pub attestation_nonce: String,
    pub attestation: AttestationStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_release_lease: Option<KeyReleaseLease>,
    pub estimated_cost_units: u64,
}

/// Errors produced by cloud provisioning, attestation verification, and teardown.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CloudError {
    #[error("invalid cloud provisioning request: {0}")]
    InvalidRequest(String),
    #[error("cloud provider '{0}' is not allowlisted by policy")]
    DisallowedProvider(CloudProviderKind),
    #[error("region '{region}' is not allowlisted for provider '{provider}'")]
    DisallowedRegion {
        provider: CloudProviderKind,
        region: String,
    },
    #[error("instance type '{instance_type}' is not allowlisted for provider '{provider}'")]
    DisallowedInstanceType {
        provider: CloudProviderKind,
        instance_type: String,
    },
    #[error("requested cloud TTL {requested_ms}ms must be between 1ms and {max_ms}ms")]
    InvalidTtl { requested_ms: u64, max_ms: u64 },
    #[error("estimated cost {requested} exceeds per-provision limit {limit}")]
    ExceedsCostCap { requested: u64, limit: u64 },
    #[error("cloud instance '{0}' not found")]
    InstanceNotFound(String),
    #[error("cloud instance '{instance_id}' is in state {current:?}; expected {expected}")]
    InvalidStateTransition {
        instance_id: String,
        current: CloudInstanceStatus,
        expected: &'static str,
    },
    #[error("attestation rejected: {0}")]
    AttestationRejected(String),
}

/// Stateful registry managing multi-cloud instances, attestation, and RAM-only key leases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudRegistry {
    #[serde(default)]
    pub policy: ProvisioningPolicy,
    #[serde(default)]
    pub next_sequence: u64,
    #[serde(default)]
    pub instances: BTreeMap<String, CloudInstance>,
}

impl Default for CloudRegistry {
    fn default() -> Self {
        Self {
            policy: ProvisioningPolicy::default(),
            next_sequence: 1,
            instances: BTreeMap::new(),
        }
    }
}

impl CloudRegistry {
    /// Create a cloud registry configured with a custom `ProvisioningPolicy`.
    #[must_use]
    pub fn with_policy(policy: ProvisioningPolicy) -> Self {
        Self {
            policy,
            next_sequence: 1,
            instances: BTreeMap::new(),
        }
    }

    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_sequence.max(1);
        self.next_sequence = seq.saturating_add(1);
        seq
    }

    /// Validate a provisioning request against allowlists, TTL ceiling, and cost cap.
    ///
    /// Returns the resolved instance TTL in milliseconds.
    pub fn validate_provision(&self, spec: &CloudProvisionSpec) -> Result<u64, CloudError> {
        if spec.session_id.as_str().trim().is_empty() {
            return Err(CloudError::InvalidRequest(
                "session_id cannot be empty".to_string(),
            ));
        }
        if spec.region.trim().is_empty() || spec.instance_type.trim().is_empty() {
            return Err(CloudError::InvalidRequest(
                "region and instance_type cannot be empty".to_string(),
            ));
        }

        let allowlist = self
            .policy
            .providers
            .get(&spec.provider)
            .ok_or(CloudError::DisallowedProvider(spec.provider))?;

        if !allowlist.regions.iter().any(|r| r == spec.region.trim()) {
            return Err(CloudError::DisallowedRegion {
                provider: spec.provider,
                region: spec.region.clone(),
            });
        }
        if !allowlist
            .instance_types
            .iter()
            .any(|t| t == spec.instance_type.trim())
        {
            return Err(CloudError::DisallowedInstanceType {
                provider: spec.provider,
                instance_type: spec.instance_type.clone(),
            });
        }

        let max_ttl = self.policy.max_ttl_ms.min(MAX_CLOUD_TTL_MS);
        let ttl_ms = spec.ttl_ms.unwrap_or(self.policy.default_ttl_ms);
        if ttl_ms == 0 || ttl_ms > max_ttl {
            return Err(CloudError::InvalidTtl {
                requested_ms: ttl_ms,
                max_ms: max_ttl,
            });
        }

        if spec.estimated_cost_units > self.policy.max_cost_per_provision {
            return Err(CloudError::ExceedsCostCap {
                requested: spec.estimated_cost_units,
                limit: self.policy.max_cost_per_provision,
            });
        }

        Ok(ttl_ms)
    }

    /// Create a new `PendingApproval` cloud instance linked to `approval_request_id`.
    pub fn create_pending(
        &mut self,
        spec: &CloudProvisionSpec,
        approval_request_id: impl Into<String>,
        now_ms: u64,
    ) -> Result<CloudInstance, CloudError> {
        let ttl_ms = self.validate_provision(spec)?;
        let approval_id = approval_request_id.into();
        if approval_id.trim().is_empty() {
            return Err(CloudError::InvalidRequest(
                "approval_request_id cannot be empty".to_string(),
            ));
        }

        let seq = self.alloc_seq();
        let instance_id = format!("cld-{seq:06}");
        let host_id = match &spec.host_id {
            Some(hid) if !hid.as_str().trim().is_empty() => hid.clone(),
            _ => HostId::new(format!("cloud-{}-{instance_id}", spec.provider.as_str())),
        };
        let attestation_nonce = deterministic_nonce(
            seq,
            &instance_id,
            &approval_id,
            spec.provider,
            spec.region.trim(),
            &spec.session_id,
            now_ms,
        );
        let initial_attestation = if spec.confidentiality == ConfidentialityLevel::Confidential {
            AttestationStatus::Unverified
        } else {
            AttestationStatus::NotApplicable
        };

        let instance = CloudInstance {
            instance_id: instance_id.clone(),
            approval_request_id: approval_id,
            provider: spec.provider,
            region: spec.region.trim().to_string(),
            instance_type: spec.instance_type.trim().to_string(),
            session_id: spec.session_id.clone(),
            host_id,
            confidentiality: spec.confidentiality,
            status: CloudInstanceStatus::PendingApproval,
            created_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(ttl_ms),
            ttl_ms,
            teardown_timer_scheduled: false,
            attestation_nonce,
            attestation: initial_attestation,
            key_release_lease: None,
            estimated_cost_units: spec.estimated_cost_units,
        };
        self.instances.insert(instance_id, instance.clone());
        Ok(instance)
    }

    /// Advance a `PendingApproval` instance to `AwaitingAttestation` after human approval.
    pub fn activate_after_approval(
        &mut self,
        approval_request_id: &str,
        now_ms: u64,
    ) -> Option<CloudInstance> {
        let key = self
            .instances
            .iter()
            .find(|(_, inst)| {
                inst.approval_request_id == approval_request_id
                    && inst.status == CloudInstanceStatus::PendingApproval
            })
            .map(|(k, _)| k.clone())?;

        let inst = self.instances.get_mut(&key)?;
        inst.status = CloudInstanceStatus::AwaitingAttestation;
        inst.expires_at_ms = now_ms.saturating_add(inst.ttl_ms);
        Some(inst.clone())
    }

    /// Record that a Restate delayed TTL teardown timer was scheduled for `instance_id`.
    pub fn mark_teardown_timer_scheduled(&mut self, instance_id: &str) -> Option<CloudInstance> {
        let inst = self.instances.get_mut(instance_id)?;
        inst.teardown_timer_scheduled = true;
        Some(inst.clone())
    }

    /// Terminate any `PendingApproval` instance linked to a rejected or timed-out approval.
    pub fn reject_pending_for_approval(
        &mut self,
        approval_request_id: &str,
    ) -> Option<CloudInstance> {
        let key = self
            .instances
            .iter()
            .find(|(_, inst)| {
                inst.approval_request_id == approval_request_id
                    && inst.status == CloudInstanceStatus::PendingApproval
            })
            .map(|(k, _)| k.clone())?;

        let inst = self.instances.get_mut(&key)?;
        inst.status = CloudInstanceStatus::Terminated;
        if let Some(ref mut lease) = inst.key_release_lease {
            lease.revoked = true;
        }
        Some(inst.clone())
    }

    /// Verify attestation evidence and release RAM-only keys according to confidentiality invariants.
    ///
    /// Security invariants:
    /// - `Confidential` instances require `AmdSevSnp` or `IntelTdx`, an exact nonce match,
    ///   and a measurement present in `policy.allowed_measurements`.
    /// - `Filtered` and `Public` instances using `LuksTangNonConfidential` never receive
    ///   confidential keys (`confidential_keys_released == false`, `scope == "tang-public-only"`).
    pub fn verify_attestation_and_release_keys(
        &mut self,
        instance_id: &str,
        report: &AttestationReport,
        now_ms: u64,
    ) -> Result<CloudInstance, CloudError> {
        let existing = self
            .instances
            .get(instance_id)
            .cloned()
            .ok_or_else(|| CloudError::InstanceNotFound(instance_id.to_string()))?;

        if existing.status != CloudInstanceStatus::AwaitingAttestation {
            return Err(CloudError::InvalidStateTransition {
                instance_id: instance_id.to_string(),
                current: existing.status,
                expected: "awaiting_attestation",
            });
        }

        if report.nonce.trim() != existing.attestation_nonce {
            return Err(CloudError::AttestationRejected(
                "attestation nonce mismatch".to_string(),
            ));
        }

        if !is_valid_sha256_hex(&report.report_digest_sha256) {
            return Err(CloudError::AttestationRejected(
                "report_digest_sha256 must be a 64-character hexadecimal SHA-256 digest"
                    .to_string(),
            ));
        }

        let normalized_measurement = report.measurement_hex.trim().to_ascii_lowercase();

        let (attestation_status, scope, confidential_keys_released) = match existing.confidentiality
        {
            ConfidentialityLevel::Confidential => {
                if !report.technology.is_confidential_hardware() {
                    return Err(CloudError::AttestationRejected(format!(
                        "confidential instance requires amd_sev_snp or intel_tdx attestation; got {}",
                        report.technology
                    )));
                }
                self.check_measurement_allowlist(report.technology, &normalized_measurement)?;
                (
                    AttestationStatus::Verified {
                        technology: report.technology.as_str().to_string(),
                        measurement: normalized_measurement,
                        attested_at_ms: now_ms,
                    },
                    CONFIDENTIAL_KEY_SCOPE.to_string(),
                    true,
                )
            }
            ConfidentialityLevel::Filtered | ConfidentialityLevel::Public => {
                if report.technology == AttestationTech::LuksTangNonConfidential {
                    (
                        AttestationStatus::NotApplicable,
                        NON_CONFIDENTIAL_KEY_SCOPE.to_string(),
                        false,
                    )
                } else {
                    self.check_measurement_allowlist(report.technology, &normalized_measurement)?;
                    (
                        AttestationStatus::Verified {
                            technology: report.technology.as_str().to_string(),
                            measurement: normalized_measurement,
                            attested_at_ms: now_ms,
                        },
                        NON_CONFIDENTIAL_KEY_SCOPE.to_string(),
                        false,
                    )
                }
            }
        };

        let lease_seq = self.alloc_seq();
        let lease = KeyReleaseLease {
            lease_id: format!("keylease-{lease_seq:06}"),
            instance_id: existing.instance_id.clone(),
            scope,
            confidential_keys_released,
            issued_at_ms: now_ms,
            expires_at_ms: existing.expires_at_ms,
            revoked: false,
        };

        let inst = self
            .instances
            .get_mut(instance_id)
            .expect("instance checked above");
        inst.attestation = attestation_status;
        inst.key_release_lease = Some(lease);
        inst.status = CloudInstanceStatus::Active;
        Ok(inst.clone())
    }

    fn check_measurement_allowlist(
        &self,
        technology: AttestationTech,
        normalized_measurement: &str,
    ) -> Result<(), CloudError> {
        if normalized_measurement.is_empty() {
            return Err(CloudError::AttestationRejected(
                "measurement_hex cannot be empty".to_string(),
            ));
        }
        let allowed = self
            .policy
            .allowed_measurements
            .get(technology.as_str())
            .filter(|list| !list.is_empty())
            .ok_or_else(|| {
                CloudError::AttestationRejected(format!(
                    "no allowlisted measurements configured for {technology}"
                ))
            })?;
        if !allowed
            .iter()
            .any(|m| m.trim().eq_ignore_ascii_case(normalized_measurement))
        {
            return Err(CloudError::AttestationRejected(format!(
                "measurement '{normalized_measurement}' is not in {technology} allowlist"
            )));
        }
        Ok(())
    }

    /// Terminate a cloud instance and immediately revoke any active key release lease.
    pub fn teardown(&mut self, instance_id: &str) -> Result<CloudInstance, CloudError> {
        let inst = self
            .instances
            .get_mut(instance_id)
            .ok_or_else(|| CloudError::InstanceNotFound(instance_id.to_string()))?;
        inst.status = CloudInstanceStatus::Terminated;
        if let Some(ref mut lease) = inst.key_release_lease {
            lease.revoked = true;
        }
        Ok(inst.clone())
    }

    /// Return a single cloud instance by ID.
    #[must_use]
    pub fn get(&self, instance_id: &str) -> Option<&CloudInstance> {
        self.instances.get(instance_id)
    }

    /// Find a cloud instance by its originating capability approval request ID.
    #[must_use]
    pub fn find_by_approval_id(&self, approval_request_id: &str) -> Option<&CloudInstance> {
        self.instances
            .values()
            .find(|inst| inst.approval_request_id == approval_request_id)
    }

    /// List all tracked cloud instances in deterministic ID order.
    #[must_use]
    pub fn list_instances(&self) -> Vec<CloudInstance> {
        self.instances.values().cloned().collect()
    }
}

fn deterministic_nonce(
    seq: u64,
    instance_id: &str,
    approval_id: &str,
    provider: CloudProviderKind,
    region: &str,
    session_id: &SessionId,
    now_ms: u64,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(seq.to_be_bytes());
    hasher.update(instance_id.as_bytes());
    hasher.update(approval_id.as_bytes());
    hasher.update(provider.as_str().as_bytes());
    hasher.update(region.as_bytes());
    hasher.update(session_id.as_str().as_bytes());
    hasher.update(now_ms.to_be_bytes());
    let digest = hasher.finalize();
    hex_lower(&digest[..16])
}

fn is_valid_sha256_hex(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sev_measurement() -> String {
        "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90".to_string()
    }

    fn sample_confidential_spec() -> CloudProvisionSpec {
        CloudProvisionSpec {
            provider: CloudProviderKind::Hetzner,
            region: "fsn1".to_string(),
            instance_type: "ccx23-sev".to_string(),
            session_id: SessionId::new("sess-cvm"),
            host_id: None,
            confidentiality: ConfidentialityLevel::Confidential,
            ttl_ms: Some(30 * 60 * 1000),
            estimated_cost_units: 250,
        }
    }

    #[test]
    fn enforces_provider_region_instance_ttl_and_cost_policy() {
        let reg = CloudRegistry::default();
        assert_eq!(
            reg.validate_provision(&sample_confidential_spec())
                .expect("valid spec"),
            30 * 60 * 1000
        );

        let mut bad_region = sample_confidential_spec();
        bad_region.region = "mars-1".to_string();
        assert!(matches!(
            reg.validate_provision(&bad_region),
            Err(CloudError::DisallowedRegion { .. })
        ));

        let mut bad_type = sample_confidential_spec();
        bad_type.instance_type = "mega-unlisted".to_string();
        assert!(matches!(
            reg.validate_provision(&bad_type),
            Err(CloudError::DisallowedInstanceType { .. })
        ));

        let mut excessive_ttl = sample_confidential_spec();
        excessive_ttl.ttl_ms = Some(MAX_CLOUD_TTL_MS + 1);
        assert!(matches!(
            reg.validate_provision(&excessive_ttl),
            Err(CloudError::InvalidTtl { .. })
        ));

        let mut zero_ttl = sample_confidential_spec();
        zero_ttl.ttl_ms = Some(0);
        assert!(matches!(
            reg.validate_provision(&zero_ttl),
            Err(CloudError::InvalidTtl { .. })
        ));

        let mut over_cost = sample_confidential_spec();
        over_cost.estimated_cost_units = DEFAULT_MAX_CLOUD_COST_UNITS + 1;
        assert!(matches!(
            reg.validate_provision(&over_cost),
            Err(CloudError::ExceedsCostCap { .. })
        ));
    }

    #[test]
    fn confidential_cvm_requires_sev_or_tdx_matching_nonce_and_allowlisted_measurement() {
        let mut reg = CloudRegistry::default();
        let pending = reg
            .create_pending(&sample_confidential_spec(), "apr-000001", 10_000)
            .expect("create pending");
        assert_eq!(pending.status, CloudInstanceStatus::PendingApproval);
        assert!(pending.key_release_lease.is_none());

        // Cannot attest before human approval transitions to AwaitingAttestation.
        let valid_report = AttestationReport {
            technology: AttestationTech::AmdSevSnp,
            measurement_hex: sev_measurement(),
            nonce: pending.attestation_nonce.clone(),
            report_digest_sha256: AttestationReport::compute_digest(
                AttestationTech::AmdSevSnp,
                &sev_measurement(),
                &pending.attestation_nonce,
            ),
        };
        assert!(matches!(
            reg.verify_attestation_and_release_keys(&pending.instance_id, &valid_report, 11_000),
            Err(CloudError::InvalidStateTransition { .. })
        ));

        let awaiting = reg
            .activate_after_approval("apr-000001", 12_000)
            .expect("activate after approval");
        assert_eq!(awaiting.status, CloudInstanceStatus::AwaitingAttestation);

        // Tang non-confidential report MUST be rejected for a Confidential instance.
        let tang_report = AttestationReport {
            technology: AttestationTech::LuksTangNonConfidential,
            measurement_hex: String::new(),
            nonce: awaiting.attestation_nonce.clone(),
            report_digest_sha256: AttestationReport::compute_digest(
                AttestationTech::LuksTangNonConfidential,
                "",
                &awaiting.attestation_nonce,
            ),
        };
        assert!(matches!(
            reg.verify_attestation_and_release_keys(&awaiting.instance_id, &tang_report, 13_000),
            Err(CloudError::AttestationRejected(_))
        ));

        // Wrong measurement MUST be rejected.
        let wrong_measurement = AttestationReport {
            technology: AttestationTech::AmdSevSnp,
            measurement_hex: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                .to_string(),
            nonce: awaiting.attestation_nonce.clone(),
            report_digest_sha256: AttestationReport::compute_digest(
                AttestationTech::AmdSevSnp,
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                &awaiting.attestation_nonce,
            ),
        };
        assert!(matches!(
            reg.verify_attestation_and_release_keys(
                &awaiting.instance_id,
                &wrong_measurement,
                13_500
            ),
            Err(CloudError::AttestationRejected(_))
        ));

        // Wrong nonce MUST be rejected.
        let wrong_nonce = AttestationReport {
            nonce: "00000000000000000000000000000000".to_string(),
            ..valid_report.clone()
        };
        assert!(matches!(
            reg.verify_attestation_and_release_keys(&awaiting.instance_id, &wrong_nonce, 13_600),
            Err(CloudError::AttestationRejected(_))
        ));

        // Valid SEV-SNP report releases confidential RAM-only keys and activates instance.
        let active = reg
            .verify_attestation_and_release_keys(&awaiting.instance_id, &valid_report, 14_000)
            .expect("valid SEV-SNP attestation");
        assert_eq!(active.status, CloudInstanceStatus::Active);
        assert!(matches!(
            active.attestation,
            AttestationStatus::Verified { .. }
        ));
        let lease = active
            .key_release_lease
            .as_ref()
            .expect("confidential key lease issued");
        assert_eq!(lease.scope, CONFIDENTIAL_KEY_SCOPE);
        assert!(lease.confidential_keys_released);
        assert!(!lease.revoked);

        // Teardown terminates instance and revokes the key lease.
        let terminated = reg
            .teardown(&active.instance_id)
            .expect("teardown succeeds");
        assert_eq!(terminated.status, CloudInstanceStatus::Terminated);
        assert!(
            terminated
                .key_release_lease
                .as_ref()
                .expect("lease retained for audit")
                .revoked
        );
    }

    #[test]
    fn non_confidential_instance_never_receives_confidential_keys() {
        let mut reg = CloudRegistry::default();
        let spec = CloudProvisionSpec {
            provider: CloudProviderKind::FlySprites,
            region: "iad".to_string(),
            instance_type: "sprite-md".to_string(),
            session_id: SessionId::new("sess-public"),
            host_id: None,
            confidentiality: ConfidentialityLevel::Filtered,
            ttl_ms: None,
            estimated_cost_units: 80,
        };
        let pending = reg
            .create_pending(&spec, "apr-000002", 20_000)
            .expect("create non-confidential pending");
        assert_eq!(pending.status, CloudInstanceStatus::PendingApproval);
        let awaiting = reg
            .activate_after_approval("apr-000002", 21_000)
            .expect("activate");

        let tang = AttestationReport {
            technology: AttestationTech::LuksTangNonConfidential,
            measurement_hex: String::new(),
            nonce: awaiting.attestation_nonce.clone(),
            report_digest_sha256: AttestationReport::compute_digest(
                AttestationTech::LuksTangNonConfidential,
                "",
                &awaiting.attestation_nonce,
            ),
        };
        let active = reg
            .verify_attestation_and_release_keys(&awaiting.instance_id, &tang, 22_000)
            .expect("tang attestation accepted for filtered workload");
        assert_eq!(active.status, CloudInstanceStatus::Active);
        assert_eq!(active.attestation, AttestationStatus::NotApplicable);
        let lease = active
            .key_release_lease
            .as_ref()
            .expect("tang public lease issued");
        assert_eq!(lease.scope, NON_CONFIDENTIAL_KEY_SCOPE);
        assert!(!lease.confidential_keys_released);
        assert!(!lease.revoked);
    }

    #[test]
    fn rejected_approval_terminates_linked_pending_instance() {
        let mut reg = CloudRegistry::default();
        let pending = reg
            .create_pending(&sample_confidential_spec(), "apr-000003", 30_000)
            .expect("pending");
        let terminated = reg
            .reject_pending_for_approval("apr-000003")
            .expect("terminated pending");
        assert_eq!(terminated.instance_id, pending.instance_id);
        assert_eq!(terminated.status, CloudInstanceStatus::Terminated);
    }
}
