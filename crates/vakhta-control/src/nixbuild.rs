use serde::{Deserialize, Serialize};
use thiserror::Error;
use vakhta_core::broker::{Capability, CapabilityRequest};
use vakhta_core::session::{HostId, SessionId};

/// Allowlist, flag filter, and cost-cap policy for the `nixbuild.net` capability provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NixBuildPolicy {
    pub endpoint: String,
    pub allowed_systems: Vec<String>,
    pub allowed_attr_prefixes: Vec<String>,
    pub forbidden_flags: Vec<String>,
    pub max_cost_units_per_build: u64,
    #[serde(default = "default_max_jobs")]
    pub max_jobs_per_grant: u32,
    #[serde(default = "default_ssh_cert_ttl_secs")]
    pub ssh_cert_ttl_secs: u64,
}

const fn default_max_jobs() -> u32 {
    4
}

const fn default_ssh_cert_ttl_secs() -> u64 {
    900
}

impl Default for NixBuildPolicy {
    fn default() -> Self {
        Self {
            endpoint: "eu.nixbuild.net".to_string(),
            allowed_systems: vec!["x86_64-linux".to_string(), "aarch64-linux".to_string()],
            allowed_attr_prefixes: vec![".#packages.".to_string(), ".#checks.".to_string()],
            forbidden_flags: vec![
                "--impure".to_string(),
                "--option extra-sandbox-paths".to_string(),
                "extra-sandbox-paths".to_string(),
                "--no-sandbox".to_string(),
                "--option sandbox false".to_string(),
            ],
            max_cost_units_per_build: 2_500,
            max_jobs_per_grant: default_max_jobs(),
            ssh_cert_ttl_secs: default_ssh_cert_ttl_secs(),
        }
    }
}

/// Request payload submitted to `POST /v1/providers/nixbuild/submit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NixBuildSubmitReq {
    pub request_id: String,
    #[serde(default = "default_deployment")]
    pub deployment: String,
    pub host_id: String,
    pub session_id: String,
    pub flake_ref: String,
    pub attr: String,
    pub target_system: String,
    #[serde(default)]
    pub extra_flags: Vec<String>,
    pub justification: String,
    pub estimated_cost_units: u64,
}

fn default_deployment() -> String {
    "default".to_string()
}

/// Short-lived builder grant returned when the capability broker approves a `nixbuild.net` build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NixBuildGrant {
    pub status: String,
    pub request_id: String,
    pub lease_id: String,
    pub endpoint: String,
    pub target_system: String,
    pub flake_ref: String,
    pub attr: String,
    pub nix_builder_spec: String,
    pub ssh_auth_mode: String,
    pub ssh_cert_ttl_secs: u64,
    pub expires_at_ms: u64,
    pub charged_cost_units: u64,
    pub remaining_session_budget: u64,
}

/// Policy rejection errors raised before invoking the capability broker.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum NixBuildPolicyError {
    #[error("invalid nixbuild request: {0}")]
    InvalidRequest(String),
    #[error("target system '{system}' is not allowlisted for nixbuild")]
    DisallowedSystem { system: String },
    #[error("flake attribute '{attr}' does not match any allowlisted prefix")]
    DisallowedAttr { attr: String },
    #[error("forbidden nix build flag detected: '{flag}'")]
    ForbiddenFlag { flag: String },
    #[error("estimated cost {requested} exceeds per-build limit {limit}")]
    ExceedsBuildCostCap { requested: u64, limit: u64 },
}

impl NixBuildPolicy {
    /// Validate `req` against target system, attribute prefix, forbidden flag, and cost policies.
    pub fn validate(&self, req: &NixBuildSubmitReq) -> Result<(), NixBuildPolicyError> {
        if req.request_id.trim().is_empty()
            || req.host_id.trim().is_empty()
            || req.session_id.trim().is_empty()
            || req.flake_ref.trim().is_empty()
            || req.attr.trim().is_empty()
        {
            return Err(NixBuildPolicyError::InvalidRequest(
                "request_id, host_id, session_id, flake_ref, and attr are required".to_string(),
            ));
        }

        if !self.allowed_systems.iter().any(|s| s == &req.target_system) {
            return Err(NixBuildPolicyError::DisallowedSystem {
                system: req.target_system.clone(),
            });
        }

        let attr = req.attr.trim();
        if attr.chars().any(char::is_whitespace)
            || !self
                .allowed_attr_prefixes
                .iter()
                .any(|prefix| attr.starts_with(prefix))
        {
            return Err(NixBuildPolicyError::DisallowedAttr {
                attr: req.attr.clone(),
            });
        }

        let joined_flags = req
            .extra_flags
            .iter()
            .map(|f| f.trim().to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join(" ");

        for forbidden in &self.forbidden_flags {
            let needle = forbidden.trim().to_ascii_lowercase();
            if needle.is_empty() {
                continue;
            }
            if req.extra_flags.iter().any(|flag| {
                let lower = flag.trim().to_ascii_lowercase();
                lower == needle
                    || lower.starts_with(&format!("{needle}="))
                    || lower.contains(&needle)
            }) || joined_flags.contains(&needle)
            {
                return Err(NixBuildPolicyError::ForbiddenFlag {
                    flag: forbidden.clone(),
                });
            }
        }

        if req.estimated_cost_units > self.max_cost_units_per_build {
            return Err(NixBuildPolicyError::ExceedsBuildCostCap {
                requested: req.estimated_cost_units,
                limit: self.max_cost_units_per_build,
            });
        }

        Ok(())
    }

    /// Translate a validated `NixBuildSubmitReq` into a broker `CapabilityRequest`.
    #[must_use]
    pub fn to_capability_request(
        &self,
        req: &NixBuildSubmitReq,
        timestamp_ms: u64,
    ) -> CapabilityRequest {
        CapabilityRequest {
            request_id: req.request_id.clone(),
            deployment: req.deployment.clone(),
            host_id: HostId::new(req.host_id.clone()),
            session_id: SessionId::new(req.session_id.clone()),
            capability: Capability::NixBuild,
            resource: format!(
                "nixbuild:{}:{}|{}|{}",
                self.endpoint,
                req.flake_ref.trim(),
                req.attr.trim(),
                req.target_system.trim()
            ),
            justification: req.justification.clone(),
            estimated_cost_units: req.estimated_cost_units,
            timestamp_ms,
        }
    }

    /// Construct a short-lived SSH-certificate-backed builder grant after broker approval.
    #[must_use]
    pub fn build_grant(
        &self,
        req: &NixBuildSubmitReq,
        lease_id: String,
        expires_at_ms: u64,
        remaining_session_budget: u64,
    ) -> NixBuildGrant {
        // `-` in the SSH key field enforces short-lived OpenBao SSH certificate auth with zero static keys.
        let nix_builder_spec = format!(
            "ssh://{} {} - {} 1 kvm,nixos-test,big-parallel,benchmark - -",
            self.endpoint, req.target_system, self.max_jobs_per_grant
        );
        NixBuildGrant {
            status: "granted".to_string(),
            request_id: req.request_id.clone(),
            lease_id,
            endpoint: self.endpoint.clone(),
            target_system: req.target_system.clone(),
            flake_ref: req.flake_ref.clone(),
            attr: req.attr.clone(),
            nix_builder_spec,
            ssh_auth_mode: "openbao_ephemeral_ssh_cert".to_string(),
            ssh_cert_ttl_secs: self.ssh_cert_ttl_secs,
            expires_at_ms,
            charged_cost_units: req.estimated_cost_units,
            remaining_session_budget,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_req() -> NixBuildSubmitReq {
        NixBuildSubmitReq {
            request_id: "nb-1".to_string(),
            deployment: "prod".to_string(),
            host_id: "host-a".to_string(),
            session_id: "sess-1".to_string(),
            flake_ref: "github:johnrichardrinehart/vakhta".to_string(),
            attr: ".#packages.x86_64-linux.vakhta-driver".to_string(),
            target_system: "x86_64-linux".to_string(),
            extra_flags: vec!["--print-build-logs".to_string()],
            justification: "cross-build static edge driver".to_string(),
            estimated_cost_units: 200,
        }
    }

    #[test]
    fn rejects_forbidden_flags_and_disallowed_attrs() {
        let policy = NixBuildPolicy::default();
        assert!(policy.validate(&valid_req()).is_ok());

        let mut impure = valid_req();
        impure.extra_flags.push("--impure".to_string());
        assert!(matches!(
            policy.validate(&impure),
            Err(NixBuildPolicyError::ForbiddenFlag { .. })
        ));

        let mut sandbox_escape = valid_req();
        sandbox_escape.extra_flags = vec![
            "--option".to_string(),
            "extra-sandbox-paths".to_string(),
            "/etc/secrets".to_string(),
        ];
        assert!(matches!(
            policy.validate(&sandbox_escape),
            Err(NixBuildPolicyError::ForbiddenFlag { .. })
        ));

        let mut bad_attr = valid_req();
        bad_attr.attr = ".#devShells.x86_64-linux.default".to_string();
        assert!(matches!(
            policy.validate(&bad_attr),
            Err(NixBuildPolicyError::DisallowedAttr { .. })
        ));

        let mut bad_sys = valid_req();
        bad_sys.target_system = "riscv64-linux".to_string();
        assert!(matches!(
            policy.validate(&bad_sys),
            Err(NixBuildPolicyError::DisallowedSystem { .. })
        ));
    }
}
