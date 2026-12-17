use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Extension;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use vakhta_core::broker::{ApprovalRequest, BrokerDecision, Capability, CapabilityRequest};
use vakhta_core::cloud::{
    CloudInstance, CloudProviderKind, CloudProvisionSpec, GoldenImageSpec, ImageProvenance,
};
use vakhta_core::compute::ConfidentialityLevel;
use vakhta_core::compute_broker::{
    ArtifactKind, ComputeAuditEvent, ComputeAuditKind, ComputeLease, ComputeLeaseTier,
    ComputeProviderConnectionConfig, ComputeTargetDescriptor, ProviderQuotaConfig,
    ProviderQuotaReport, SessionArtifact, normalize_provider_key,
};
use vakhta_core::identity::{HardwareCsrMetadata, HardwareKeyKind};
use vakhta_core::now_ms;
use vakhta_core::session::{HostId, SessionId};

use crate::api::{ApiError, ControlPlane};
use crate::authz::{AuthzResource, VakhtaAction};
use crate::cloud_drivers::{
    CloudLaunchRequest, ExeDevDriver, ExeDevDriverConfig, GceConfidentialDriver, GceDriverConfig,
};
use crate::mtls::MtlsPeerIdentity;
use crate::nebula_ca::EphemeralNebulaPeerBundle;
use crate::nixbuild::NixBuildPolicy;
use crate::openbao::{SignSshRequest, SignedSshCert};
use crate::repos::DEFAULT_OPENBAO_KV_MOUNT;
use crate::tailscale::{DEFAULT_TAILSCALE_API_BASE, TailscaleBroker, TailscaleBrokerConfig};

/// Public status view for a configured compute provider (never contains secret material).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComputeProviderStatusView {
    pub provider: String,
    pub enabled: bool,
    pub configured_in_openbao: bool,
    pub driver_active: bool,
    pub openbao_kv_mount: String,
    pub openbao_kv_path: String,
    #[serde(default)]
    pub settings: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Summary returned by `reload_compute_providers_from_openbao` and `POST /v1/compute/providers/reload`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProviderReloadResp {
    pub openbao_ssh_ca_loaded: bool,
    pub active_providers: Vec<String>,
    pub providers: Vec<ComputeProviderStatusView>,
}

/// Full compute catalog returned by `GET /v1/compute/catalog` and `vakhta_list_compute`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComputeCatalogResp {
    pub targets: Vec<ComputeTargetDescriptor>,
    pub golden_images: Vec<GoldenImageSpec>,
    pub nixbuild_policy: NixBuildPolicy,
    pub configured_cloud_drivers: Vec<CloudProviderKind>,
    pub tailscale_broker_configured: bool,
    pub openbao_ssh_ca_configured: bool,
    #[serde(default)]
    pub nixbuild_configured: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provider_quotas: Vec<ProviderQuotaReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub configured_providers: Vec<ComputeProviderStatusView>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_leases: Vec<ComputeLease>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_cloud_instances: Vec<CloudInstance>,
}

/// Request payload for `POST /v1/compute/leases` and `vakhta_request_builder_lease`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestComputeLeaseReq {
    pub session_id: String,
    #[serde(default)]
    pub spawning_host_id: Option<String>,
    pub target_id: String,
    /// Ephemeral OpenSSH `ssh-ed25519` public key generated on the spawning host.
    pub ssh_pubkey: String,
    #[serde(default)]
    pub ssh_principal: Option<String>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    pub justification: String,
    #[serde(default)]
    pub estimated_cost_units: u64,
}

/// Response returned when a builder or audit lease is granted directly or queued for approval.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestComputeLeaseResp {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease: Option<ComputeLease>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_ssh_cert: Option<SignedSshCert>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailscale_auth_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailscale_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<ApprovalRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approve_cmd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_command_hint: Option<String>,
}

/// Request payload for `POST /v1/sessions/{id}/artifacts` and `vakhta_store_artifact`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreArtifactReq {
    pub name: String,
    #[serde(default = "default_artifact_kind")]
    pub kind: ArtifactKind,
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub content_text: Option<String>,
    #[serde(default)]
    pub content_base64: Option<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

const fn default_artifact_kind() -> ArtifactKind {
    ArtifactKind::Other
}

/// Response returned by `POST /v1/compute/sessions/{id}/preapprove-tailscale`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreapproveTailscaleResp {
    pub session_id: String,
    pub tailscale_preapproved: bool,
}

/// Summary returned by `ControlPlane::reap_expired_compute`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ComputeReapReport {
    pub reaped_cloud_instances: Vec<String>,
    pub reaped_leases: Vec<String>,
}

/// Return MCP JSON-RPC tool definitions for centralized compute brokering and CAS artifacts.
#[must_use]
pub fn compute_mcp_tool_defs() -> Vec<Value> {
    vec![
        json!({
            "name": "vakhta_list_compute",
            "description": "List available compute and audit targets across all four tiers (Tier 0 owned Mycelium Nebula builders, Tier 1 shared Tailscale builders, Tier 2 nixbuild.net, Tier 3 golden reproducible GCE Confidential VM and exe.dev images), plus active leases and cloud instances for this session.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tier": {
                        "type": "string",
                        "enum": ["mycelium", "tailscale", "nixbuild", "cloud", "prod_audit"],
                        "description": "Optional tier filter"
                    }
                }
            }
        }),
        json!({
            "name": "vakhta_request_builder_lease",
            "description": "Request a short-lived direct-access lease (OpenBao SSH CA certificate and optional audited ephemeral Tailscale auth key + scoped ACL) for a preexisting builder or read-only prod audit target (such as k8s-neocache). Always generate an ephemeral Ed25519 keypair locally and pass ONLY the public key.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_id": {
                        "type": "string",
                        "description": "Target identifier from vakhta_list_compute (e.g. framie, k8s-neocache, ts-connor-1)"
                    },
                    "ssh_pubkey": {
                        "type": "string",
                        "description": "Ephemeral OpenSSH ssh-ed25519 public key generated on the spawning host"
                    },
                    "ssh_principal": {
                        "type": "string",
                        "description": "Optional SSH username/principal (defaults to target default_principal, e.g. neocache-audit or vakhta-builder)"
                    },
                    "ttl_secs": {
                        "type": "integer",
                        "description": "Requested lease TTL in seconds (default 1800, max 14400)"
                    },
                    "justification": {
                        "type": "string",
                        "description": "Why this session needs access to this target"
                    },
                    "estimated_cost_units": {
                        "type": "integer",
                        "description": "Estimated cost units (0 for owned/Tailscale builders)"
                    }
                },
                "required": ["target_id", "ssh_pubkey", "justification"]
            }
        }),
        json!({
            "name": "vakhta_provision_compute",
            "description": "Request human-approved ephemeral cloud compute (GCE Confidential VM SEV-SNP/TDX or exe.dev NixOS microVM) with reproducible Nix image provenance (flake_ref, .drv, .toplevel/digest) and a session-private ephemeral Nebula VPN. Always prompts the human operator via ntfy with the machine description, provenance, TTL, and estimated cost.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "provider": {
                        "type": "string",
                        "enum": ["gce", "exe_dev", "hetzner", "fly_sprites", "modal"],
                        "description": "Cloud compute provider (prefer 'gce' for Confidential Compute or 'exe_dev' for lightweight NixOS microVMs)"
                    },
                    "region": {
                        "type": "string",
                        "description": "Provider region/zone (e.g. us-east4 for GCE, us-east for exe_dev)"
                    },
                    "instance_type": {
                        "type": "string",
                        "description": "Machine type (e.g. c3d-standard-8, n2d-standard-8, c3-standard-8, exe-vm-md)"
                    },
                    "confidentiality": {
                        "type": "string",
                        "enum": ["confidential", "filtered", "public"],
                        "description": "Confidentiality tier (default 'confidential' for GCE SEV-SNP/TDX)"
                    },
                    "image_id": {
                        "type": "string",
                        "description": "Registered golden image ID from vakhta_list_compute (optional if image_provenance is supplied)"
                    },
                    "image_provenance": {
                        "type": "object",
                        "description": "Reproducible Nix image provenance ({ flake_ref, drv_path, toplevel_path?, image_digest?, cvm_measurement?, custom_nix_expr?, built_on_tier? })"
                    },
                    "ssh_pubkey": {
                        "type": "string",
                        "description": "Ephemeral OpenSSH ssh-ed25519 public key generated on the spawning host"
                    },
                    "ttl_secs": {
                        "type": "integer",
                        "description": "Hard VM lifetime in seconds (default 1800, max 14400)"
                    },
                    "estimated_cost_units": {
                        "type": "integer",
                        "description": "Estimated cost units for budget tracking"
                    },
                    "machine_description": {
                        "type": "string",
                        "description": "Human-readable description of the machine to provision shown in the approval prompt"
                    },
                    "justification": {
                        "type": "string",
                        "description": "Why this machine is needed"
                    }
                },
                "required": ["provider", "region", "instance_type", "machine_description", "justification"]
            }
        }),
        json!({
            "name": "vakhta_destroy_compute",
            "description": "Immediately destroy a session-owned ephemeral cloud VM and/or revoke a compute/Tailscale lease, tearing down ephemeral overlays and Tailscale ACL rules with immutable audit records.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "instance_id": {
                        "type": "string",
                        "description": "Cloud instance ID (cld-...) to terminate"
                    },
                    "lease_id": {
                        "type": "string",
                        "description": "Compute lease ID (cl-...) to revoke"
                    },
                    "reason": {
                        "type": "string",
                        "description": "Reason for teardown/revocation"
                    }
                }
            }
        }),
        json!({
            "name": "vakhta_store_artifact",
            "description": "Persist a durable session artifact (audit report, git format-patch series, git bundle, or build log) into vakhtad CAS (/v1/cas) so it survives ephemeral VM teardown and can be inspected/applied from framie via vakhta CLI.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Artifact filename or logical name (e.g. report.md, 0001-fix-pack-reaper.patch)"
                    },
                    "kind": {
                        "type": "string",
                        "enum": ["audit_report", "git_patch", "git_bundle", "build_log", "other"]
                    },
                    "repo": {
                        "type": "string",
                        "description": "Optional repository locator (e.g. git.sr.ht/~fuzzybear3965/neocache)"
                    },
                    "content_text": {
                        "type": "string",
                        "description": "UTF-8 text artifact content (mutually exclusive with content_base64)"
                    },
                    "content_base64": {
                        "type": "string",
                        "description": "Base64-encoded binary artifact content (for git bundles or archives)"
                    },
                    "metadata": {
                        "type": "object",
                        "description": "Optional string key-value metadata (e.g. commit, drv_path, tests_passed)"
                    }
                },
                "required": ["name", "kind"]
            }
        }),
    ]
}

fn mcp_ok(rpc_id: &Value, payload: &Value) -> Value {
    let text = serde_json::to_string_pretty(payload).unwrap_or_else(|_| payload.to_string());
    json!({
        "jsonrpc": "2.0",
        "id": rpc_id,
        "result": {
            "isError": false,
            "content": [{ "type": "text", "text": text }]
        }
    })
}

fn mcp_err(rpc_id: &Value, msg: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": rpc_id,
        "result": {
            "isError": true,
            "content": [{ "type": "text", "text": msg.into() }]
        }
    })
}

/// Dispatch compute-brokering and durable CAS artifact control-plane MCP tools.
pub(crate) async fn execute_compute_mcp_tool(
    cp: &Arc<ControlPlane>,
    sid: &SessionId,
    rpc_id: &Value,
    tool_name: &str,
    args: &Value,
) -> Result<Option<Value>, ApiError> {
    match tool_name {
        "vakhta_list_compute" => {
            let tier_filter = args
                .get("tier")
                .and_then(Value::as_str)
                .and_then(|s| serde_json::from_value::<ComputeLeaseTier>(json!(s)).ok());
            let resp = build_compute_catalog(cp, Some(sid), tier_filter);
            Ok(Some(mcp_ok(
                rpc_id,
                &serde_json::to_value(resp).unwrap_or(Value::Null),
            )))
        }
        "vakhta_request_builder_lease" => {
            let Some(target_id) = args
                .get("target_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
            else {
                return Ok(Some(mcp_err(rpc_id, "target_id is required")));
            };
            let Some(ssh_pubkey) = args
                .get("ssh_pubkey")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
            else {
                return Ok(Some(mcp_err(
                    rpc_id,
                    "ssh_pubkey (ephemeral ssh-ed25519 public key) is required",
                )));
            };
            let justification = args
                .get("justification")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("agent compute lease request")
                .to_string();
            let req = RequestComputeLeaseReq {
                session_id: sid.to_string(),
                spawning_host_id: None,
                target_id,
                ssh_pubkey,
                ssh_principal: args
                    .get("ssh_principal")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
                ttl_secs: args.get("ttl_secs").and_then(Value::as_u64),
                justification,
                estimated_cost_units: args
                    .get("estimated_cost_units")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
            };
            match request_compute_lease_inner(cp, req, &format!("session:{sid}")).await {
                Ok(resp) => Ok(Some(mcp_ok(
                    rpc_id,
                    &serde_json::to_value(resp).unwrap_or(Value::Null),
                ))),
                Err(err) => Ok(Some(mcp_err(rpc_id, err.message))),
            }
        }
        "vakhta_provision_compute" => {
            let Some(provider_str) = args.get("provider").and_then(Value::as_str) else {
                return Ok(Some(mcp_err(
                    rpc_id,
                    "provider is required (e.g. 'gce' or 'exe_dev')",
                )));
            };
            let provider: CloudProviderKind = match serde_json::from_value(json!(provider_str)) {
                Ok(p) => p,
                Err(_) => {
                    return Ok(Some(mcp_err(
                        rpc_id,
                        format!("unknown cloud provider '{provider_str}'"),
                    )));
                }
            };
            let region = args
                .get("region")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let instance_type = args
                .get("instance_type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let machine_description = args
                .get("machine_description")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let justification = args
                .get("justification")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if region.is_empty()
                || instance_type.is_empty()
                || machine_description.is_empty()
                || justification.is_empty()
            {
                return Ok(Some(mcp_err(
                    rpc_id,
                    "region, instance_type, machine_description, and justification are required",
                )));
            }
            let confidentiality = args
                .get("confidentiality")
                .and_then(Value::as_str)
                .and_then(|s| serde_json::from_value::<ConfidentialityLevel>(json!(s)).ok())
                .unwrap_or(if provider == CloudProviderKind::Gce {
                    ConfidentialityLevel::Confidential
                } else {
                    ConfidentialityLevel::Filtered
                });
            let ssh_pubkey = args
                .get("ssh_pubkey")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let ttl_ms = args
                .get("ttl_secs")
                .and_then(Value::as_u64)
                .map(|s| s.saturating_mul(1000));
            let estimated_cost_units = args
                .get("estimated_cost_units")
                .and_then(Value::as_u64)
                .unwrap_or(250);

            // Resolve explicit ImageProvenance or golden image catalog entry.
            let image_provenance: Option<ImageProvenance> =
                if let Some(raw_prov) = args.get("image_provenance") {
                    match serde_json::from_value::<ImageProvenance>(raw_prov.clone()) {
                        Ok(p) => Some(p),
                        Err(err) => {
                            return Ok(Some(mcp_err(
                                rpc_id,
                                format!("invalid image_provenance: {err}"),
                            )));
                        }
                    }
                } else if let Some(img_id) = args
                    .get("image_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let guard = cp.inner_read();
                    match guard.cloud.image_catalog.get(img_id) {
                        Some(golden) => Some(golden.provenance.clone()),
                        None => {
                            return Ok(Some(mcp_err(
                                rpc_id,
                                format!("golden image '{img_id}' not found in image_catalog"),
                            )));
                        }
                    }
                } else {
                    None
                };

            // GCE and exe.dev provisions MUST carry reproducible Nix provenance (ADR 0002).
            if matches!(provider, CloudProviderKind::Gce | CloudProviderKind::ExeDev)
                && image_provenance.is_none()
            {
                return Ok(Some(mcp_err(
                    rpc_id,
                    "GCE and exe_dev provisions require image_id (from golden catalog) or explicit image_provenance with flake_ref, .drv path, and toplevel_path/image_digest",
                )));
            }

            let ts = now_ms();
            let spec = CloudProvisionSpec {
                provider,
                region: region.clone(),
                instance_type: instance_type.clone(),
                session_id: sid.clone(),
                host_id: None,
                confidentiality,
                ttl_ms,
                estimated_cost_units,
                image_provenance: image_provenance.clone(),
                spawner_ssh_pubkey: ssh_pubkey,
                machine_description: Some(machine_description.clone()),
            };
            let full_justification = format!(
                "{machine_description} — {justification}{}",
                image_provenance
                    .as_ref()
                    .map(|p| format!(" [flake={} drv={}]", p.flake_ref, p.drv_path))
                    .unwrap_or_default()
            );
            let cap_req = CapabilityRequest {
                request_id: format!("mcp-cloud-{ts}"),
                deployment: "default".to_string(),
                host_id: HostId::new(format!("cloud-{}", provider.as_str())),
                session_id: sid.clone(),
                capability: Capability::ProvisionCompute,
                resource: format!("cloud:{}:{region}:{instance_type}", provider.as_str()),
                justification: full_justification,
                estimated_cost_units,
                timestamp_ms: ts,
            };

            let (instance, approval) = {
                let mut guard = cp.inner_write();
                let provider_key = provider.as_str();
                let active_cloud_for_provider = guard
                    .cloud
                    .list_instances()
                    .into_iter()
                    .filter(|i| {
                        i.provider == provider
                            && i.status != vakhta_core::cloud::CloudInstanceStatus::Terminated
                    })
                    .count() as u32;
                let requested_ttl_secs = spec
                    .ttl_ms
                    .unwrap_or(guard.cloud.policy.default_ttl_ms)
                    .div_ceil(1000);
                if let Err(err) = guard.compute_broker.check_provider_quota(
                    provider_key,
                    active_cloud_for_provider,
                    ts,
                    requested_ttl_secs,
                    estimated_cost_units,
                    Some(&region),
                    Some(&instance_type),
                ) {
                    guard.compute_broker.push_audit(
                        ComputeAuditKind::QuotaExceeded,
                        sid.clone(),
                        format!("session:{sid}"),
                        provider_key,
                        err.to_string(),
                        json!({
                            "provider": provider_key,
                            "region": region,
                            "instance_type": instance_type,
                            "requested_ttl_secs": requested_ttl_secs,
                            "estimated_cost_units": estimated_cost_units,
                        }),
                        ts,
                    );
                    cp.persist_snapshot_locked(guard)?;
                    return Ok(Some(mcp_err(rpc_id, err.to_string())));
                }
                if let Err(err) = guard.cloud.validate_provision(&spec) {
                    return Ok(Some(mcp_err(rpc_id, err.to_string())));
                }
                match guard.broker.evaluate(cap_req) {
                    BrokerDecision::RequireApproval(approval) => {
                        cp.register_restate_awakeable(
                            approval.awakeable_id.clone(),
                            approval.request.session_id.to_string(),
                            approval.created_at_ms,
                        );
                        let inst = match guard.cloud.create_pending(
                            &spec,
                            approval.approval_id.clone(),
                            ts,
                        ) {
                            Ok(i) => i,
                            Err(err) => return Ok(Some(mcp_err(rpc_id, err.to_string()))),
                        };
                        guard.compute_broker.record_provider_usage(
                            provider_key,
                            estimated_cost_units,
                            sid.clone(),
                            inst.instance_id.clone(),
                            ts,
                        );
                        guard.compute_broker.push_audit(
                            ComputeAuditKind::CloudProvisionRequested,
                            sid.clone(),
                            format!("session:{sid}"),
                            inst.instance_id.clone(),
                            format!(
                                "requested {} {} in {} ({machine_description})",
                                provider.as_str(),
                                instance_type,
                                region
                            ),
                            json!({
                                "approval_id": approval.approval_id,
                                "provider": provider,
                                "region": region,
                                "instance_type": instance_type,
                                "confidentiality": confidentiality,
                                "ttl_ms": inst.ttl_ms,
                                "estimated_cost_units": estimated_cost_units,
                                "image_provenance": image_provenance,
                            }),
                            ts,
                        );
                        cp.persist_snapshot_locked(guard)?;
                        (inst, *approval)
                    }
                    BrokerDecision::Deny { reason } => {
                        cp.persist_snapshot_locked(guard)?;
                        return Ok(Some(mcp_err(rpc_id, format!("provision denied: {reason}"))));
                    }
                    BrokerDecision::Allow { .. } => {
                        return Ok(Some(mcp_err(
                            rpc_id,
                            "provision_compute must always require human approval",
                        )));
                    }
                }
            };

            let _ = cp.dispatch_approval_escalation(&approval).await;
            let approve_cmd = format!(
                "vakhta approvals resolve {} --approve",
                approval.approval_id
            );
            Ok(Some(mcp_ok(
                rpc_id,
                &json!({
                    "status": "pending_approval",
                    "instance": instance,
                    "approval_id": approval.approval_id,
                    "awakeable_id": approval.awakeable_id,
                    "approve_cmd": approve_cmd,
                    "instruction": "Human approval prompt dispatched via vakhtad/ntfy. Wait for operator approval before connecting."
                }),
            )))
        }
        "vakhta_destroy_compute" => {
            let instance_id = args
                .get("instance_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let lease_id = args
                .get("lease_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let reason = args
                .get("reason")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("session_requested_teardown")
                .to_string();
            if instance_id.is_none() && lease_id.is_none() {
                return Ok(Some(mcp_err(
                    rpc_id,
                    "provide instance_id and/or lease_id to destroy",
                )));
            }
            let mut destroyed_instance = None;
            let mut revoked_lease = None;
            if let Some(iid) = instance_id {
                // Enforce session ownership before destroying cloud compute.
                let owns = {
                    let guard = cp.inner_read();
                    guard
                        .cloud
                        .get(&iid)
                        .is_some_and(|inst| &inst.session_id == sid)
                };
                if !owns {
                    return Ok(Some(mcp_err(
                        rpc_id,
                        format!("cloud instance '{iid}' not found or not owned by session {sid}"),
                    )));
                }
                match destroy_cloud_instance_inner(cp, &iid, &format!("session:{sid}"), &reason)
                    .await
                {
                    Ok(inst) => destroyed_instance = Some(inst),
                    Err(err) => return Ok(Some(mcp_err(rpc_id, err.message))),
                }
            }
            if let Some(lid) = lease_id {
                let owns = {
                    let guard = cp.inner_read();
                    guard
                        .compute_broker
                        .leases
                        .get(&lid)
                        .is_some_and(|l| &l.session_id == sid)
                };
                if !owns {
                    return Ok(Some(mcp_err(
                        rpc_id,
                        format!("compute lease '{lid}' not found or not owned by session {sid}"),
                    )));
                }
                match revoke_compute_lease_inner(cp, &lid, &format!("session:{sid}"), &reason).await
                {
                    Ok(lease) => revoked_lease = Some(lease),
                    Err(err) => return Ok(Some(mcp_err(rpc_id, err.message))),
                }
            }
            Ok(Some(mcp_ok(
                rpc_id,
                &json!({
                    "ok": true,
                    "destroyed_instance": destroyed_instance,
                    "revoked_lease": revoked_lease,
                }),
            )))
        }
        "vakhta_store_artifact" => {
            let req: StoreArtifactReq = match serde_json::from_value(args.clone()) {
                Ok(r) => r,
                Err(err) => {
                    return Ok(Some(mcp_err(
                        rpc_id,
                        format!("invalid vakhta_store_artifact arguments: {err}"),
                    )));
                }
            };
            match store_session_artifact_inner(cp, sid, req, &format!("session:{sid}")).await {
                Ok(art) => Ok(Some(mcp_ok(
                    rpc_id,
                    &serde_json::to_value(art).unwrap_or(Value::Null),
                ))),
                Err(err) => Ok(Some(mcp_err(rpc_id, err.message))),
            }
        }
        _ => Ok(None),
    }
}

pub(crate) fn build_compute_catalog(
    cp: &ControlPlane,
    session_filter: Option<&SessionId>,
    tier_filter: Option<ComputeLeaseTier>,
) -> ComputeCatalogResp {
    let ts = now_ms();
    let guard = cp.inner_read();
    let targets = guard.compute_broker.list_targets(tier_filter);
    let golden_images = guard.cloud.list_golden_images();
    let active_leases = match session_filter {
        Some(sid) => guard.compute_broker.active_leases_for_session(sid, ts),
        None => guard
            .compute_broker
            .leases
            .values()
            .filter(|l| l.is_active(ts))
            .cloned()
            .collect(),
    };
    let active_cloud_instances = guard
        .cloud
        .list_instances()
        .into_iter()
        .filter(|i| {
            i.status != vakhta_core::cloud::CloudInstanceStatus::Terminated
                && session_filter.is_none_or(|sid| &i.session_id == sid)
        })
        .collect();

    let provider_quotas = collect_provider_quota_reports_locked(&guard, ts);
    let configured_providers = collect_provider_status_views(cp, &guard);

    ComputeCatalogResp {
        targets,
        golden_images,
        nixbuild_policy: cp.nixbuild_policy().clone(),
        configured_cloud_drivers: cp.configured_cloud_driver_kinds(),
        tailscale_broker_configured: cp.tailscale_broker().is_some(),
        openbao_ssh_ca_configured: cp.openbao().is_some() && cp.openbao_token().is_some(),
        nixbuild_configured: cp.nixbuild_configured(),
        provider_quotas,
        configured_providers,
        active_leases,
        active_cloud_instances,
    }
}

pub(crate) async fn request_compute_lease_inner(
    cp: &Arc<ControlPlane>,
    req: RequestComputeLeaseReq,
    actor: &str,
) -> Result<RequestComputeLeaseResp, ApiError> {
    let pubkey = req.ssh_pubkey.trim();
    if !pubkey.starts_with("ssh-ed25519 ") {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "ssh_pubkey must be an ephemeral OpenSSH ssh-ed25519 public key",
        ));
    }
    if req.justification.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "justification is required",
        ));
    }

    let sid = SessionId::new(req.session_id.trim());
    let ts = now_ms();
    let ttl_ms = vakhta_core::compute_broker::ComputeBrokerState::resolve_lease_ttl_ms(
        req.ttl_secs.map(|s| s.saturating_mul(1000)),
    )
    .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;
    let ttl_secs = (ttl_ms / 1000).max(60);

    let (target, principal, spawning_host_id, needs_approval) = {
        let guard = cp.inner_read();
        let (t, p) = guard
            .compute_broker
            .resolve_target_and_principal(&req.target_id, req.ssh_principal.as_deref())
            .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;
        let host_id = req
            .spawning_host_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(HostId::new)
            .or_else(|| guard.sessions.get(&sid).map(|s| s.host_id.clone()))
            .unwrap_or_else(|| HostId::new("unknown-spawner"));
        let needs_approval = guard
            .compute_broker
            .requires_human_approval(t.tier, &sid, &p);
        (t.clone(), p, host_id, needs_approval)
    };

    // Enforce administrator-configured provider quota before approval or minting credentials.
    {
        let mut guard = cp.inner_write();
        let provider_key = target.tier.as_str();
        if let Err(err) = guard.compute_broker.check_provider_quota(
            provider_key,
            0,
            ts,
            ttl_secs,
            req.estimated_cost_units,
            None,
            None,
        ) {
            guard.compute_broker.push_audit(
                ComputeAuditKind::QuotaExceeded,
                sid.clone(),
                actor,
                target.target_id.clone(),
                err.to_string(),
                json!({
                    "provider": provider_key,
                    "target_id": target.target_id,
                    "requested_ttl_secs": ttl_secs,
                    "estimated_cost_units": req.estimated_cost_units,
                }),
                ts,
            );
            cp.persist_snapshot_locked(guard)?;
            let status = if err.to_string().contains("disabled by administrator quota") {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::TOO_MANY_REQUESTS
            };
            return Err(ApiError::new(status, err.to_string()));
        }
    }

    let cap = match target.tier {
        ComputeLeaseTier::Tailscale => Capability::TailscaleLease,
        ComputeLeaseTier::ProdAudit => Capability::ProdAuditRead,
        ComputeLeaseTier::Nixbuild => Capability::NixBuild,
        ComputeLeaseTier::Cloud => Capability::ProvisionCompute,
        ComputeLeaseTier::Mycelium => Capability::NixBuild,
    };

    if needs_approval {
        let cap_req = CapabilityRequest {
            request_id: format!("lease-{}-{ts}", target.target_id),
            deployment: "default".to_string(),
            host_id: spawning_host_id.clone(),
            session_id: sid.clone(),
            capability: cap,
            resource: format!(
                "compute:{}:{}:principal={principal}",
                target.tier.as_str(),
                target.target_id
            ),
            justification: req.justification.clone(),
            estimated_cost_units: req.estimated_cost_units,
            timestamp_ms: ts,
        };
        let approval = {
            let mut guard = cp.inner_write();
            let prev_mode = guard.broker.trust_policy.sessions.get(&sid).copied();
            // Force interactive approval via Untrusted evaluation for approval-gated lease tiers.
            guard
                .broker
                .trust_policy
                .sessions
                .insert(sid.clone(), vakhta_core::broker::TrustMode::Untrusted);
            let decision = guard.broker.evaluate(cap_req);
            if let Some(prev) = prev_mode {
                guard.broker.trust_policy.sessions.insert(sid.clone(), prev);
            } else {
                guard.broker.trust_policy.sessions.remove(&sid);
            }
            match decision {
                BrokerDecision::RequireApproval(approval) => {
                    cp.register_restate_awakeable(
                        approval.awakeable_id.clone(),
                        approval.request.session_id.to_string(),
                        approval.created_at_ms,
                    );
                    cp.persist_snapshot_locked(guard)?;
                    *approval
                }
                BrokerDecision::Deny { reason } => {
                    cp.persist_snapshot_locked(guard)?;
                    return Err(ApiError::new(StatusCode::FORBIDDEN, reason));
                }
                BrokerDecision::Allow { .. } => {
                    return Err(ApiError::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "expected human approval gate for lease",
                    ));
                }
            }
        };
        let _ = cp.dispatch_approval_escalation(&approval).await;
        let approve_cmd = format!(
            "vakhta approvals resolve {} --approve",
            approval.approval_id
        );
        return Ok(RequestComputeLeaseResp {
            status: "pending_approval".to_string(),
            lease: None,
            signed_ssh_cert: None,
            tailscale_auth_key: None,
            tailscale_tag: None,
            approval: Some(approval),
            approve_cmd: Some(approve_cmd),
            ssh_command_hint: None,
        });
    }

    // Auto-approved (audited) path: check budget if estimated_cost_units > 0.
    if req.estimated_cost_units > 0 {
        let mut guard = cp.inner_write();
        guard
            .broker
            .budget
            .charge(&sid, req.estimated_cost_units)
            .map_err(|reason| ApiError::new(StatusCode::FORBIDDEN, reason))?;
        cp.persist_snapshot_locked(guard)?;
    }

    // Mint OpenBao SSH CA certificate when OpenBao is configured.
    let signed_ssh_cert = if let (Some(openbao), Some(token)) = (cp.openbao(), cp.openbao_token()) {
        let max_ssh_ttl = openbao.ttl_policy().max_ssh_ttl_secs;
        let ssh_req = SignSshRequest {
            public_key: pubkey.to_string(),
            metadata: HardwareCsrMetadata {
                spiffe_id: format!(
                    "spiffe://vakhta.internal/host/{}/session/{}",
                    spawning_host_id.as_str(),
                    sid.as_str()
                ),
                key_kind: HardwareKeyKind::SpireAttested,
                requested_ttl_secs: ttl_secs.min(max_ssh_ttl),
                attestation_evidence: None,
            },
            valid_principals: vec![principal.clone()],
        };
        let cert = openbao
            .sign_ssh_public_key(token, &ssh_req)
            .await
            .map_err(|err| {
                ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    format!("OpenBao SSH CA sign failed: {err}"),
                )
            })?;
        Some(cert)
    } else {
        None
    };

    // For pre-authorized Tailscale builders, mint audited ephemeral auth key + scoped ACL rule.
    let mut ts_key_id = None;
    let mut ts_tag = None;
    let mut ts_acl_rule_id = None;
    let mut ts_auth_key = None;
    let mut ts_acl_audit = None;
    let mut ts_key_audit = None;
    if target.tier == ComputeLeaseTier::Tailscale {
        if let Some(ts_broker) = cp.tailscale_broker() {
            let dst = format!("{}:{}", target.endpoint, target.port);
            let ts_lease = ts_broker
                .create_session_lease(sid.as_str(), &ts.to_string(), &[dst], ttl_secs)
                .await
                .map_err(|err| {
                    ApiError::new(
                        StatusCode::BAD_GATEWAY,
                        format!("Tailscale ephemeral lease failed: {err}"),
                    )
                })?;
            ts_key_id = Some(ts_lease.key_id);
            ts_tag = Some(ts_lease.session_tag);
            ts_acl_rule_id = Some(ts_lease.acl_rule_id);
            ts_auth_key = Some(ts_lease.auth_key);
            ts_acl_audit = Some(ts_lease.acl_create_audit);
            ts_key_audit = Some(ts_lease.key_create_audit);
        }
    }

    let lease = {
        let mut guard = cp.inner_write();
        if let Some(ref cert) = signed_ssh_cert {
            guard.compute_broker.push_audit(
                ComputeAuditKind::OpenBaoSshCertIssued,
                sid.clone(),
                actor,
                target.target_id.clone(),
                format!(
                    "issued OpenBao SSH CA cert serial={} principal={} ttl={}s",
                    cert.serial_number, principal, cert.ttl_secs
                ),
                json!({
                    "serial_number": cert.serial_number,
                    "principal": principal,
                    "ttl_secs": cert.ttl_secs,
                    "endpoint": target.endpoint,
                }),
                ts,
            );
        }
        if let Some(acl_details) = ts_acl_audit {
            guard.compute_broker.push_audit(
                ComputeAuditKind::TailscaleAclRuleCreated,
                sid.clone(),
                actor,
                target.target_id.clone(),
                format!("created Tailscale ACL rule for {}", target.target_id),
                acl_details,
                ts,
            );
        }
        if let Some(key_details) = ts_key_audit {
            guard.compute_broker.push_audit(
                ComputeAuditKind::TailscaleAuthKeyCreated,
                sid.clone(),
                actor,
                target.target_id.clone(),
                format!(
                    "created ephemeral Tailscale auth key for {}",
                    target.target_id
                ),
                key_details,
                ts,
            );
        }

        let lease = guard.compute_broker.record_lease(
            sid.clone(),
            spawning_host_id,
            target.tier,
            target.target_id.clone(),
            target.endpoint.clone(),
            target.port,
            principal.clone(),
            signed_ssh_cert.as_ref().map(|c| c.serial_number.clone()),
            None,
            ts_key_id,
            ts_tag.clone(),
            ts_acl_rule_id,
            None,
            req.justification.clone(),
            ts,
            ttl_ms,
        );
        guard.compute_broker.record_provider_usage(
            target.tier.as_str(),
            req.estimated_cost_units,
            sid.clone(),
            lease.lease_id.clone(),
            ts,
        );
        guard.compute_broker.push_audit(
            ComputeAuditKind::ComputeLeaseGranted,
            sid.clone(),
            actor,
            target.target_id.clone(),
            format!(
                "granted {} lease {} for {}@{}:{}",
                target.tier.as_str(),
                lease.lease_id,
                principal,
                target.endpoint,
                target.port
            ),
            json!({
                "lease_id": lease.lease_id,
                "tier": target.tier,
                "expires_at_ms": lease.expires_at_ms,
            }),
            ts,
        );
        cp.persist_snapshot_locked(guard)?;
        lease
    };

    let ssh_hint = format!(
        "ssh -o KexAlgorithms=mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256 -o IdentitiesOnly=yes -i <ephemeral_key> -o CertificateFile=<signed_cert> -p {} {}@{}",
        target.port, principal, target.endpoint
    );

    Ok(RequestComputeLeaseResp {
        status: "granted".to_string(),
        lease: Some(lease),
        signed_ssh_cert,
        tailscale_auth_key: ts_auth_key,
        tailscale_tag: ts_tag,
        approval: None,
        approve_cmd: None,
        ssh_command_hint: Some(ssh_hint),
    })
}

/// Revoke a compute lease, cleaning up any ephemeral Tailscale devices, auth key, and ACL rule
/// while recording immutable audit events.
pub(crate) async fn revoke_compute_lease_inner(
    cp: &Arc<ControlPlane>,
    lease_id: &str,
    actor: &str,
    reason: &str,
) -> Result<ComputeLease, ApiError> {
    let existing = {
        let guard = cp.inner_read();
        guard
            .compute_broker
            .leases
            .get(lease_id)
            .cloned()
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    format!("compute lease '{lease_id}' not found"),
                )
            })?
    };

    let mut ts_report = None;
    if let (Some(ts_broker), Some(tag), Some(key_id)) = (
        cp.tailscale_broker(),
        existing.tailscale_tag.as_deref(),
        existing.tailscale_key_id.as_deref(),
    ) {
        if let Ok(rep) = ts_broker.revoke_session_lease(tag, key_id).await {
            ts_report = Some(rep);
        }
    }

    let ts = now_ms();
    let mut guard = cp.inner_write();
    let revoked = guard
        .compute_broker
        .revoke_lease(lease_id, reason, ts)
        .map_err(|e| ApiError::new(StatusCode::NOT_FOUND, e.to_string()))?;

    if let Some(rep) = ts_report {
        for dev_id in &rep.deleted_device_ids {
            guard.compute_broker.push_audit(
                ComputeAuditKind::TailscaleDeviceDeleted,
                revoked.session_id.clone(),
                actor,
                revoked.target_id.clone(),
                format!("deleted ephemeral Tailscale device {dev_id}"),
                json!({ "device_id": dev_id, "session_tag": rep.session_tag }),
                ts,
            );
        }
        guard.compute_broker.push_audit(
            ComputeAuditKind::TailscaleAuthKeyRevoked,
            revoked.session_id.clone(),
            actor,
            revoked.target_id.clone(),
            format!("revoked ephemeral Tailscale auth key {}", rep.key_id),
            json!({ "key_id": rep.key_id, "revoked": rep.key_revoked }),
            ts,
        );
        guard.compute_broker.push_audit(
            ComputeAuditKind::TailscaleAclRuleDestroyed,
            revoked.session_id.clone(),
            actor,
            revoked.target_id.clone(),
            format!("destroyed Tailscale ACL rule for {}", rep.session_tag),
            rep.acl_destroy_audit,
            ts,
        );
    }

    guard.compute_broker.push_audit(
        ComputeAuditKind::ComputeLeaseRevoked,
        revoked.session_id.clone(),
        actor,
        revoked.target_id.clone(),
        format!("revoked lease {lease_id}: {reason}"),
        json!({ "lease_id": lease_id, "reason": reason }),
        ts,
    );
    cp.persist_snapshot_locked(guard)?;
    Ok(revoked)
}

/// After human approval of a cloud instance, mint its session-private ephemeral Nebula overlay
/// and invoke the registered `CloudProviderDriver` (if configured), returning the spawner's
/// ephemeral Nebula bundle and updated `CloudInstance`.
pub(crate) async fn launch_approved_cloud_instance(
    cp: &Arc<ControlPlane>,
    instance: &CloudInstance,
    actor: &str,
) -> Option<(CloudInstance, Option<EphemeralNebulaPeerBundle>)> {
    let ts = now_ms();
    let driver = cp.cloud_driver(instance.provider);
    let Some(driver) = driver else {
        let mut guard = cp.inner_write();
        guard.compute_broker.push_audit(
            ComputeAuditKind::CloudProvisionApproved,
            instance.session_id.clone(),
            actor,
            instance.instance_id.clone(),
            format!(
                "approved {} {} in {} (no live driver attached)",
                instance.provider.as_str(),
                instance.instance_type,
                instance.region
            ),
            json!({ "instance_id": instance.instance_id }),
            ts,
        );
        let _ = cp.persist_snapshot_locked(guard);
        return None;
    };

    let ttl_secs = (instance.ttl_ms / 1000).max(60);
    let nebula_ca = cp.nebula_ca().clone();
    let sid_owned = instance.session_id.as_str().to_string();
    let inst_owned = instance.instance_id.clone();
    let mesh = tokio::task::spawn_blocking(move || {
        nebula_ca.mint_session_mesh(&sid_owned, &inst_owned, None, ttl_secs, ts)
    })
    .await
    .ok()
    .and_then(Result::ok);

    let (provenance, provider_image_uri) = {
        let guard = cp.inner_read();
        let prov = instance
            .image_provenance
            .clone()
            .unwrap_or_else(|| ImageProvenance {
                image_id: None,
                flake_ref: "unspecified".to_string(),
                drv_path: "/nix/store/00000000000000000000000000000000-unknown.drv".to_string(),
                toplevel_path: None,
                image_digest: Some("unknown".to_string()),
                cvm_measurement: None,
                custom_nix_expr: None,
                built_on_tier: None,
            });
        let uri = prov
            .image_id
            .as_deref()
            .and_then(|id| guard.cloud.image_catalog.get(id))
            .map(|g| g.provider_image_uri.clone())
            .unwrap_or_default();
        (prov, uri)
    };

    let launch_req = CloudLaunchRequest {
        instance: instance.clone(),
        provenance: provenance.clone(),
        provider_image_uri,
        spawner_ssh_pubkey: instance.spawner_ssh_pubkey.clone(),
        openbao_ssh_ca_pubkey: cp.openbao_ssh_ca_pubkey(),
        worker_nebula: mesh.as_ref().map(|m| m.worker.clone()),
        ttl_secs,
    };

    let launched = match driver.launch(&launch_req).await {
        Ok(resp) => resp,
        Err(err) => {
            eprintln!(
                "vakhtad: cloud driver launch failed for {}: {err}",
                instance.instance_id
            );
            return None;
        }
    };

    let mut overlay = mesh.as_ref().map(|m| m.overlay.clone());
    if let (Some(ov), Some(pub_ip)) = (overlay.as_mut(), launched.public_ip.as_deref()) {
        ov.lighthouse_endpoint = Some(format!("{pub_ip}:4242"));
    }

    let mut guard = cp.inner_write();
    let updated = guard
        .cloud
        .attach_runtime(
            &instance.instance_id,
            Some(launched.provider_instance_id.clone()),
            launched.public_ip.clone(),
            overlay.clone(),
        )
        .ok()?;
    guard.compute_broker.push_audit(
        ComputeAuditKind::CloudProvisionApproved,
        instance.session_id.clone(),
        actor,
        instance.instance_id.clone(),
        format!(
            "approved {} {} in {}",
            instance.provider.as_str(),
            instance.instance_type,
            instance.region
        ),
        json!({ "provenance": provenance }),
        ts,
    );
    if let Some(ref ov) = overlay {
        guard.compute_broker.push_audit(
            ComputeAuditKind::EphemeralNebulaCaCreated,
            instance.session_id.clone(),
            "vakhtad",
            instance.instance_id.clone(),
            format!(
                "minted session-private Nebula CA {} ({})",
                ov.overlay_id, ov.cidr
            ),
            json!({
                "overlay_id": ov.overlay_id,
                "ca_fingerprint": ov.ca_fingerprint,
                "cidr": ov.cidr,
                "lighthouse_endpoint": ov.lighthouse_endpoint,
            }),
            ts,
        );
    }
    guard.compute_broker.push_audit(
        ComputeAuditKind::CloudInstanceBooted,
        instance.session_id.clone(),
        "vakhtad",
        instance.instance_id.clone(),
        format!(
            "booted {} instance {}",
            instance.provider.as_str(),
            launched.provider_instance_id
        ),
        json!({
            "provider_instance_id": launched.provider_instance_id,
            "public_ip": launched.public_ip,
            "ssh_user": launched.ssh_user,
        }),
        ts,
    );
    let _ = cp.persist_snapshot_locked(guard);
    Some((updated, mesh.map(|m| m.spawner)))
}

/// Tear down a cloud instance via its driver (if launched), revoke its ephemeral Nebula overlay,
/// and append immutable audit records.
pub(crate) async fn destroy_cloud_instance_inner(
    cp: &Arc<ControlPlane>,
    instance_id: &str,
    actor: &str,
    reason: &str,
) -> Result<CloudInstance, ApiError> {
    let existing = {
        let guard = cp.inner_read();
        guard.cloud.get(instance_id).cloned().ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                format!("cloud instance '{instance_id}' not found"),
            )
        })?
    };

    if let (Some(driver), Some(provider_id)) = (
        cp.cloud_driver(existing.provider),
        existing.provider_instance_id.as_deref(),
    ) {
        if let Err(err) = driver.destroy(&existing.region, provider_id).await {
            eprintln!("vakhtad: cloud driver destroy error for {instance_id}: {err}");
        }
    }

    let ts = now_ms();
    let mut guard = cp.inner_write();
    let terminated = guard
        .cloud
        .teardown(instance_id)
        .map_err(|e| ApiError::new(StatusCode::NOT_FOUND, e.to_string()))?;
    if let Some(host) = guard.compute.hosts.get_mut(&terminated.host_id) {
        host.healthy = false;
    }
    if let Some(ref ov) = terminated.nebula_overlay {
        guard.compute_broker.push_audit(
            ComputeAuditKind::EphemeralNebulaOverlayDestroyed,
            terminated.session_id.clone(),
            actor,
            terminated.instance_id.clone(),
            format!("destroyed ephemeral Nebula overlay {}", ov.overlay_id),
            json!({ "overlay_id": ov.overlay_id, "ca_fingerprint": ov.ca_fingerprint }),
            ts,
        );
    }
    guard.compute_broker.push_audit(
        ComputeAuditKind::CloudInstanceDestroyed,
        terminated.session_id.clone(),
        actor,
        terminated.instance_id.clone(),
        format!(
            "destroyed {} instance: {reason}",
            terminated.provider.as_str()
        ),
        json!({
            "provider": terminated.provider,
            "provider_instance_id": terminated.provider_instance_id,
            "reason": reason,
        }),
        ts,
    );
    cp.persist_snapshot_locked(guard)?;
    Ok(terminated)
}

/// Reap all expired cloud instances and expired compute/Tailscale leases.
pub async fn reap_expired_compute(cp: &Arc<ControlPlane>) -> ComputeReapReport {
    let ts = now_ms();
    let (expired_instances, expired_leases) = {
        let guard = cp.inner_read();
        (
            guard.cloud.expired_active_instances(ts),
            guard.compute_broker.expired_unrevoked_leases(ts),
        )
    };
    let mut report = ComputeReapReport::default();
    for inst in expired_instances {
        if destroy_cloud_instance_inner(cp, &inst.instance_id, "ttl-reaper", "ttl_expired")
            .await
            .is_ok()
        {
            report.reaped_cloud_instances.push(inst.instance_id);
        }
    }
    for lease in expired_leases {
        if revoke_compute_lease_inner(cp, &lease.lease_id, "ttl-reaper", "ttl_expired")
            .await
            .is_ok()
        {
            report.reaped_leases.push(lease.lease_id);
        }
    }
    report
}

pub(crate) async fn store_session_artifact_inner(
    cp: &Arc<ControlPlane>,
    sid: &SessionId,
    req: StoreArtifactReq,
    actor: &str,
) -> Result<SessionArtifact, ApiError> {
    let name = req.name.trim();
    if name.is_empty() || name.contains("..") || name.contains('\0') {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "artifact name must be non-empty without '..'",
        ));
    }
    let bytes = match (req.content_text, req.content_base64) {
        (Some(text), None) => text.into_bytes(),
        (None, Some(b64)) => base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|err| {
                ApiError::new(StatusCode::BAD_REQUEST, format!("invalid base64: {err}"))
            })?,
        _ => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "provide exactly one of content_text or content_base64",
            ));
        }
    };
    let size = bytes.len() as u64;
    let write_report = cp
        .cas()
        .put(&bytes)
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let digest = write_report.digest;
    let ts = now_ms();
    let mut guard = cp.inner_write();
    let art = guard.compute_broker.record_artifact(
        sid.clone(),
        name.to_string(),
        req.kind,
        req.repo,
        digest.clone(),
        size,
        req.metadata,
        ts,
    );
    guard.compute_broker.push_audit(
        ComputeAuditKind::SessionArtifactStored,
        sid.clone(),
        actor,
        art.artifact_id.clone(),
        format!(
            "stored session artifact '{}' ({} bytes)",
            art.name, art.bytes
        ),
        json!({
            "artifact_id": art.artifact_id,
            "name": art.name,
            "kind": art.kind,
            "cas_digest": art.cas_digest,
            "bytes": art.bytes,
        }),
        ts,
    );
    cp.persist_snapshot_locked(guard)?;
    Ok(art)
}

// ---------------------------------------------------------------------------
// HTTP Route Handlers
// ---------------------------------------------------------------------------

pub(crate) async fn get_compute_catalog(
    State(cp): State<Arc<ControlPlane>>,
) -> Json<ComputeCatalogResp> {
    Json(build_compute_catalog(&cp, None, None))
}

pub(crate) async fn upsert_compute_target(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Json(target): Json<ComputeTargetDescriptor>,
) -> Result<Json<ComputeTargetDescriptor>, ApiError> {
    let principal = cp.caller_principal_pub(peer.as_deref(), &headers)?;
    cp.authorize_pub(
        &principal,
        VakhtaAction::RunnerManage,
        AuthzResource::Runner {
            host_id: target.target_id.clone(),
            owner_spiffe_id: principal.spiffe_id.clone(),
            tenancy: "personal".to_string(),
            isolation_tier: target.tier.as_str().to_string(),
            allow_collaborators: false,
        },
    )?;
    let mut guard = cp.inner_write();
    let saved = guard
        .compute_broker
        .upsert_target(target)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;
    cp.persist_snapshot_locked(guard)?;
    Ok(Json(saved))
}

pub(crate) async fn register_golden_image(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Json(spec): Json<GoldenImageSpec>,
) -> Result<Json<GoldenImageSpec>, ApiError> {
    let principal = cp.caller_principal_pub(peer.as_deref(), &headers)?;
    cp.authorize_pub(
        &principal,
        VakhtaAction::RunnerManage,
        AuthzResource::Runner {
            host_id: spec.image_id.clone(),
            owner_spiffe_id: principal.spiffe_id.clone(),
            tenancy: "personal".to_string(),
            isolation_tier: spec.provider.as_str().to_string(),
            allow_collaborators: false,
        },
    )?;
    let mut guard = cp.inner_write();
    guard
        .cloud
        .register_golden_image(spec.clone())
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;
    cp.persist_snapshot_locked(guard)?;
    Ok(Json(spec))
}

pub(crate) async fn create_compute_lease(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Json(req): Json<RequestComputeLeaseReq>,
) -> Result<Json<RequestComputeLeaseResp>, ApiError> {
    let principal = cp.caller_principal_pub(peer.as_deref(), &headers)?;
    let resp = request_compute_lease_inner(&cp, req, &principal.spiffe_id).await?;
    Ok(Json(resp))
}

pub(crate) async fn delete_compute_lease(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(lease_id): Path<String>,
) -> Result<Json<ComputeLease>, ApiError> {
    let principal = cp.caller_principal_pub(peer.as_deref(), &headers)?;
    let revoked =
        revoke_compute_lease_inner(&cp, &lease_id, &principal.spiffe_id, "http_revoke").await?;
    Ok(Json(revoked))
}

pub(crate) async fn preapprove_session_tailscale(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
) -> Result<Json<PreapproveTailscaleResp>, ApiError> {
    let principal = cp.caller_principal_pub(peer.as_deref(), &headers)?;
    cp.authorize_pub(
        &principal,
        VakhtaAction::AuthzPolicyManage,
        AuthzResource::Policy {
            target: format!("tailscale-preapprove:{session_id}"),
        },
    )?;
    let sid = SessionId::new(session_id.clone());
    let mut guard = cp.inner_write();
    guard
        .compute_broker
        .tailscale_preapproved_sessions
        .insert(sid);
    cp.persist_snapshot_locked(guard)?;
    Ok(Json(PreapproveTailscaleResp {
        session_id,
        tailscale_preapproved: true,
    }))
}

pub(crate) async fn list_compute_audit(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
) -> Result<Json<Vec<ComputeAuditEvent>>, ApiError> {
    let principal = cp.caller_principal_pub(peer.as_deref(), &headers)?;
    cp.authorize_pub(
        &principal,
        VakhtaAction::AuthzPolicyRead,
        AuthzResource::Policy {
            target: "compute-audit".to_string(),
        },
    )?;
    let guard = cp.inner_read();
    Ok(Json(guard.compute_broker.audit_events.clone()))
}

pub(crate) async fn list_session_artifacts(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Vec<SessionArtifact>>, ApiError> {
    let principal = cp.caller_principal_pub(peer.as_deref(), &headers)?;
    let sid = cp.resolve_session_id_pub(&principal, &id)?;
    let guard = cp.inner_read();
    Ok(Json(guard.compute_broker.list_artifacts_for_session(&sid)))
}

pub(crate) async fn post_session_artifact(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<StoreArtifactReq>,
) -> Result<Json<SessionArtifact>, ApiError> {
    let principal = cp.caller_principal_pub(peer.as_deref(), &headers)?;
    let sid = cp.resolve_session_id_pub(&principal, &id)?;
    let art = store_session_artifact_inner(&cp, &sid, req, &principal.spiffe_id).await?;
    Ok(Json(art))
}

fn active_cloud_instances_for_provider(
    guard: &vakhta_storage::snapshot::ControlPlaneSnapshot,
    provider_key: &str,
) -> u32 {
    guard
        .cloud
        .list_instances()
        .into_iter()
        .filter(|inst| {
            inst.provider.as_str() == provider_key
                && inst.status != vakhta_core::cloud::CloudInstanceStatus::Terminated
        })
        .count() as u32
}

pub(crate) fn collect_provider_quota_reports_locked(
    guard: &vakhta_storage::snapshot::ControlPlaneSnapshot,
    ts: u64,
) -> Vec<ProviderQuotaReport> {
    guard
        .compute_broker
        .all_provider_keys()
        .into_iter()
        .map(|key| {
            let extra = active_cloud_instances_for_provider(guard, &key);
            guard.compute_broker.provider_quota_report(&key, extra, ts)
        })
        .collect()
}

fn default_provider_kv_path(provider: &str) -> Option<&'static str> {
    match provider {
        "tailscale" => Some("vakhta/tailscale"),
        "gce" => Some("vakhta/gcp"),
        "exe_dev" => Some("vakhta/exedev"),
        "nixbuild" => Some("vakhta/nixbuild"),
        _ => None,
    }
}

fn known_external_providers(guard: &vakhta_storage::snapshot::ControlPlaneSnapshot) -> Vec<String> {
    let mut keys: std::collections::BTreeSet<String> = ["tailscale", "gce", "exe_dev", "nixbuild"]
        .into_iter()
        .map(ToString::to_string)
        .collect();
    keys.extend(guard.compute_broker.provider_connections.keys().cloned());
    keys.into_iter().collect()
}

fn is_provider_driver_active(cp: &ControlPlane, provider: &str) -> bool {
    match provider {
        "tailscale" => cp.tailscale_broker().is_some(),
        "gce" => cp.cloud_driver(CloudProviderKind::Gce).is_some(),
        "exe_dev" => cp.cloud_driver(CloudProviderKind::ExeDev).is_some(),
        "nixbuild" => cp.nixbuild_configured(),
        "mycelium" | "prod_audit" => true,
        _ => false,
    }
}

pub(crate) fn collect_provider_status_views(
    cp: &ControlPlane,
    guard: &vakhta_storage::snapshot::ControlPlaneSnapshot,
) -> Vec<ComputeProviderStatusView> {
    known_external_providers(guard)
        .into_iter()
        .map(|provider| {
            let conn = guard.compute_broker.provider_connections.get(&provider);
            let driver_active = is_provider_driver_active(cp, &provider);
            let last_error = cp.provider_load_error(&provider);
            let (enabled, mount, path, settings) = match conn {
                Some(c) => (
                    c.enabled,
                    c.openbao_kv_mount.clone(),
                    c.openbao_kv_path.clone(),
                    c.settings.clone(),
                ),
                None => (
                    true,
                    DEFAULT_OPENBAO_KV_MOUNT.to_string(),
                    default_provider_kv_path(&provider)
                        .unwrap_or("")
                        .to_string(),
                    BTreeMap::new(),
                ),
            };
            ComputeProviderStatusView {
                provider,
                enabled,
                configured_in_openbao: driver_active,
                driver_active,
                openbao_kv_mount: mount,
                openbao_kv_path: path,
                settings,
                last_error,
            }
        })
        .collect()
}

fn kv_str(
    kv: &serde_json::Map<String, Value>,
    settings: &BTreeMap<String, String>,
    keys: &[&str],
) -> Option<String> {
    for &k in keys {
        if let Some(v) = kv.get(k).and_then(Value::as_str) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        if let Some(v) = settings.get(k) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn kv_bool(
    kv: &serde_json::Map<String, Value>,
    settings: &BTreeMap<String, String>,
    key: &str,
    default_val: bool,
) -> bool {
    if let Some(v) = kv.get(key) {
        if let Some(b) = v.as_bool() {
            return b;
        }
        if let Some(s) = v.as_str() {
            return matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes");
        }
    }
    if let Some(s) = settings.get(key) {
        return matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes");
    }
    default_val
}

/// Hydrate live compute provider drivers and the OpenBao SSH CA public key directly from OpenBao.
///
/// Secrets are fetched from OpenBao KV v2 into memory only and are never persisted to `state.json`.
pub async fn reload_compute_providers_from_openbao(cp: &ControlPlane) -> ProviderReloadResp {
    let mut openbao_ssh_ca_loaded = cp.openbao_ssh_ca_pubkey().is_some();

    let (openbao, token) = match (
        cp.openbao().cloned(),
        cp.openbao_token().map(ToString::to_string),
    ) {
        (Some(client), Some(tok)) => (client, tok),
        _ => {
            let guard = cp.inner_read();
            let providers = collect_provider_status_views(cp, &guard);
            let active_providers = providers
                .iter()
                .filter(|p| p.driver_active)
                .map(|p| p.provider.clone())
                .collect();
            return ProviderReloadResp {
                openbao_ssh_ca_loaded,
                active_providers,
                providers,
            };
        }
    };

    if let Ok(pubkey) = openbao.read_ssh_ca_public_key().await {
        cp.set_openbao_ssh_ca_pubkey(Some(pubkey));
        openbao_ssh_ca_loaded = true;
    }

    let specs: Vec<ComputeProviderConnectionConfig> = {
        let guard = cp.inner_read();
        known_external_providers(&guard)
            .into_iter()
            .filter_map(|provider| {
                if let Some(conn) = guard.compute_broker.provider_connections.get(&provider) {
                    Some(conn.clone())
                } else {
                    default_provider_kv_path(&provider).map(|path| {
                        ComputeProviderConnectionConfig {
                            provider,
                            enabled: true,
                            openbao_kv_mount: DEFAULT_OPENBAO_KV_MOUNT.to_string(),
                            openbao_kv_path: path.to_string(),
                            settings: BTreeMap::new(),
                        }
                    })
                }
            })
            .collect()
    };

    for spec in specs {
        let key = normalize_provider_key(&spec.provider);
        if !spec.enabled {
            match key.as_str() {
                "tailscale" => cp.set_tailscale_broker(None),
                "gce" => cp.remove_cloud_driver(CloudProviderKind::Gce),
                "exe_dev" => cp.remove_cloud_driver(CloudProviderKind::ExeDev),
                "nixbuild" => cp.set_nixbuild_configured(false),
                _ => {}
            }
            cp.set_provider_load_error(&key, None);
            continue;
        }

        let kv = match openbao
            .read_kv_v2_data(&token, &spec.openbao_kv_mount, &spec.openbao_kv_path)
            .await
        {
            Ok(data) => data,
            Err(err) => {
                // Only surface an error when explicitly configured in provider_connections.
                let is_explicit = {
                    let guard = cp.inner_read();
                    guard.compute_broker.provider_connections.contains_key(&key)
                };
                if is_explicit {
                    cp.set_provider_load_error(&key, Some(err.to_string()));
                } else {
                    cp.set_provider_load_error(&key, None);
                }
                continue;
            }
        };

        match key.as_str() {
            "tailscale" => {
                let tailnet = kv_str(&kv, &spec.settings, &["tailnet", "tailscale_tailnet"]);
                let client_id = kv_str(
                    &kv,
                    &spec.settings,
                    &["oauth_client_id", "client_id", "tailscale_oauth_client_id"],
                );
                let client_secret = kv_str(
                    &kv,
                    &spec.settings,
                    &[
                        "oauth_client_secret",
                        "client_secret",
                        "tailscale_oauth_client_secret",
                    ],
                );
                let api_base = kv_str(&kv, &spec.settings, &["api_base"])
                    .unwrap_or_else(|| DEFAULT_TAILSCALE_API_BASE.to_string());
                match (tailnet, client_id, client_secret) {
                    (Some(tailnet), Some(oauth_client_id), Some(oauth_client_secret)) => {
                        match TailscaleBroker::new(TailscaleBrokerConfig {
                            api_base,
                            tailnet,
                            oauth_client_id,
                            oauth_client_secret,
                        }) {
                            Ok(broker) => {
                                cp.set_tailscale_broker(Some(broker));
                                cp.set_provider_load_error(&key, None);
                            }
                            Err(err) => {
                                cp.set_tailscale_broker(None);
                                cp.set_provider_load_error(&key, Some(err.to_string()));
                            }
                        }
                    }
                    _ => {
                        cp.set_tailscale_broker(None);
                        cp.set_provider_load_error(
                            &key,
                            Some("OpenBao secret missing tailnet, oauth_client_id, or oauth_client_secret".to_string()),
                        );
                    }
                }
            }
            "gce" => {
                let service_account_json = kv_str(
                    &kv,
                    &spec.settings,
                    &["service_account_json", "sa_json", "credentials_json"],
                )
                .or_else(|| {
                    // Support storing raw SA JSON fields directly in the KV object.
                    if kv.contains_key("client_email") && kv.contains_key("private_key") {
                        serde_json::to_string(&kv).ok()
                    } else {
                        None
                    }
                });
                let bearer_token = kv_str(&kv, &spec.settings, &["bearer_token", "access_token"])
                    .unwrap_or_default();
                let project_id = kv_str(&kv, &spec.settings, &["project_id"]).or_else(|| {
                    service_account_json
                        .as_deref()
                        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
                        .and_then(|v| {
                            v.get("project_id")
                                .and_then(Value::as_str)
                                .map(ToString::to_string)
                        })
                });
                let api_base = kv_str(&kv, &spec.settings, &["api_base"])
                    .unwrap_or_else(|| "https://compute.googleapis.com".to_string());
                let default_zone_suffix = kv_str(&kv, &spec.settings, &["default_zone_suffix"])
                    .unwrap_or_else(|| "a".to_string());
                let use_spot_vm = kv_bool(&kv, &spec.settings, "use_spot_vm", true);
                match project_id {
                    Some(project_id) => match GceConfidentialDriver::new(GceDriverConfig {
                        api_base,
                        project_id,
                        default_zone_suffix,
                        bearer_token,
                        service_account_json,
                        use_spot_vm,
                    }) {
                        Ok(driver) => {
                            cp.set_cloud_driver(CloudProviderKind::Gce, Arc::new(driver));
                            cp.set_provider_load_error(&key, None);
                        }
                        Err(err) => {
                            cp.remove_cloud_driver(CloudProviderKind::Gce);
                            cp.set_provider_load_error(&key, Some(err.to_string()));
                        }
                    },
                    None => {
                        cp.remove_cloud_driver(CloudProviderKind::Gce);
                        cp.set_provider_load_error(
                            &key,
                            Some("OpenBao GCP secret missing project_id".to_string()),
                        );
                    }
                }
            }
            "exe_dev" => {
                let api_base = kv_str(&kv, &spec.settings, &["api_base"])
                    .unwrap_or_else(|| "https://api.exe.dev".to_string());
                let bearer_token =
                    kv_str(&kv, &spec.settings, &["api_token", "bearer_token", "token"]);
                let default_image_uri = kv_str(&kv, &spec.settings, &["default_image_uri"])
                    .unwrap_or_else(|| {
                        "ghcr.io/johnrichardrinehart/exe.dev-nixos:latest".to_string()
                    });
                match bearer_token {
                    Some(bearer_token) => match ExeDevDriver::new(ExeDevDriverConfig {
                        api_base,
                        bearer_token,
                        default_image_uri,
                    }) {
                        Ok(driver) => {
                            cp.set_cloud_driver(CloudProviderKind::ExeDev, Arc::new(driver));
                            cp.set_provider_load_error(&key, None);
                        }
                        Err(err) => {
                            cp.remove_cloud_driver(CloudProviderKind::ExeDev);
                            cp.set_provider_load_error(&key, Some(err.to_string()));
                        }
                    },
                    None => {
                        cp.remove_cloud_driver(CloudProviderKind::ExeDev);
                        cp.set_provider_load_error(
                            &key,
                            Some(
                                "OpenBao exe.dev secret missing api_token or bearer_token"
                                    .to_string(),
                            ),
                        );
                    }
                }
            }
            "nixbuild" => {
                let has_key = kv_str(
                    &kv,
                    &spec.settings,
                    &["ssh_private_key", "private_key", "token", "ssh_key"],
                )
                .is_some();
                if has_key {
                    cp.set_nixbuild_configured(true);
                    cp.set_provider_load_error(&key, None);
                } else {
                    cp.set_nixbuild_configured(false);
                    cp.set_provider_load_error(
                        &key,
                        Some(
                            "OpenBao nixbuild secret missing ssh_private_key or token".to_string(),
                        ),
                    );
                }
            }
            _ => {
                cp.set_provider_load_error(&key, None);
            }
        }
    }

    let guard = cp.inner_read();
    let providers = collect_provider_status_views(cp, &guard);
    let active_providers = providers
        .iter()
        .filter(|p| p.driver_active)
        .map(|p| p.provider.clone())
        .collect();
    ProviderReloadResp {
        openbao_ssh_ca_loaded,
        active_providers,
        providers,
    }
}

fn sync_cloud_policy_from_quota(
    guard: &mut vakhta_storage::snapshot::ControlPlaneSnapshot,
    quota: &ProviderQuotaConfig,
) {
    let provider_kind = match quota.provider.as_str() {
        "gce" => Some(CloudProviderKind::Gce),
        "exe_dev" => Some(CloudProviderKind::ExeDev),
        "hetzner" => Some(CloudProviderKind::Hetzner),
        "fly_sprites" => Some(CloudProviderKind::FlySprites),
        "modal" => Some(CloudProviderKind::Modal),
        _ => None,
    };
    if let Some(kind) = provider_kind {
        let entry = guard.cloud.policy.providers.entry(kind).or_insert_with(|| {
            vakhta_core::cloud::ProviderAllowlist {
                regions: Vec::new(),
                instance_types: Vec::new(),
            }
        });
        if !quota.allowed_regions.is_empty() {
            entry.regions = quota.allowed_regions.clone();
        }
        if !quota.allowed_instance_types.is_empty() {
            entry.instance_types = quota.allowed_instance_types.clone();
        }
    }
}

pub(crate) async fn get_compute_target(
    State(cp): State<Arc<ControlPlane>>,
    Path(id): Path<String>,
) -> Result<Json<ComputeTargetDescriptor>, ApiError> {
    let guard = cp.inner_read();
    let target = guard
        .compute_broker
        .targets
        .get(&id)
        .cloned()
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                format!("compute target '{id}' not found"),
            )
        })?;
    Ok(Json(target))
}

pub(crate) async fn put_compute_target(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(mut target): Json<ComputeTargetDescriptor>,
) -> Result<Json<ComputeTargetDescriptor>, ApiError> {
    let principal = cp.caller_principal_pub(peer.as_deref(), &headers)?;
    cp.authorize_pub(
        &principal,
        VakhtaAction::RunnerManage,
        AuthzResource::Runner {
            host_id: id.clone(),
            owner_spiffe_id: principal.spiffe_id.clone(),
            tenancy: "personal".to_string(),
            isolation_tier: target.tier.as_str().to_string(),
            allow_collaborators: false,
        },
    )?;
    target.target_id = id;
    let mut guard = cp.inner_write();
    let saved = guard
        .compute_broker
        .upsert_target(target)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;
    cp.persist_snapshot_locked(guard)?;
    Ok(Json(saved))
}

pub(crate) async fn delete_compute_target(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<ComputeTargetDescriptor>, ApiError> {
    let principal = cp.caller_principal_pub(peer.as_deref(), &headers)?;
    cp.authorize_pub(
        &principal,
        VakhtaAction::RunnerManage,
        AuthzResource::Runner {
            host_id: id.clone(),
            owner_spiffe_id: principal.spiffe_id.clone(),
            tenancy: "personal".to_string(),
            isolation_tier: "compute".to_string(),
            allow_collaborators: false,
        },
    )?;
    let mut guard = cp.inner_write();
    let removed = guard.compute_broker.delete_target(&id).ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            format!("compute target '{id}' not found"),
        )
    })?;
    cp.persist_snapshot_locked(guard)?;
    Ok(Json(removed))
}

pub(crate) async fn get_golden_image(
    State(cp): State<Arc<ControlPlane>>,
    Path(id): Path<String>,
) -> Result<Json<GoldenImageSpec>, ApiError> {
    let guard = cp.inner_read();
    let image = guard.cloud.get_golden_image(&id).cloned().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            format!("golden image '{id}' not found"),
        )
    })?;
    Ok(Json(image))
}

pub(crate) async fn put_golden_image(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(mut spec): Json<GoldenImageSpec>,
) -> Result<Json<GoldenImageSpec>, ApiError> {
    let principal = cp.caller_principal_pub(peer.as_deref(), &headers)?;
    cp.authorize_pub(
        &principal,
        VakhtaAction::RunnerManage,
        AuthzResource::Runner {
            host_id: id.clone(),
            owner_spiffe_id: principal.spiffe_id.clone(),
            tenancy: "personal".to_string(),
            isolation_tier: spec.provider.as_str().to_string(),
            allow_collaborators: false,
        },
    )?;
    spec.image_id = id;
    let mut guard = cp.inner_write();
    guard
        .cloud
        .register_golden_image(spec.clone())
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;
    cp.persist_snapshot_locked(guard)?;
    Ok(Json(spec))
}

pub(crate) async fn delete_golden_image(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<GoldenImageSpec>, ApiError> {
    let principal = cp.caller_principal_pub(peer.as_deref(), &headers)?;
    cp.authorize_pub(
        &principal,
        VakhtaAction::RunnerManage,
        AuthzResource::Runner {
            host_id: id.clone(),
            owner_spiffe_id: principal.spiffe_id.clone(),
            tenancy: "personal".to_string(),
            isolation_tier: "cloud".to_string(),
            allow_collaborators: false,
        },
    )?;
    let mut guard = cp.inner_write();
    let removed = guard.cloud.delete_golden_image(&id).ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            format!("golden image '{id}' not found"),
        )
    })?;
    cp.persist_snapshot_locked(guard)?;
    Ok(Json(removed))
}

pub(crate) async fn list_provider_quotas(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
) -> Result<Json<Vec<ProviderQuotaReport>>, ApiError> {
    let principal = cp.caller_principal_pub(peer.as_deref(), &headers)?;
    cp.authorize_pub(
        &principal,
        VakhtaAction::AuthzPolicyRead,
        AuthzResource::Policy {
            target: "compute-quotas".to_string(),
        },
    )?;
    let ts = now_ms();
    let guard = cp.inner_read();
    Ok(Json(collect_provider_quota_reports_locked(&guard, ts)))
}

pub(crate) async fn get_provider_quota(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(provider): Path<String>,
) -> Result<Json<ProviderQuotaReport>, ApiError> {
    let principal = cp.caller_principal_pub(peer.as_deref(), &headers)?;
    let key = normalize_provider_key(&provider);
    cp.authorize_pub(
        &principal,
        VakhtaAction::AuthzPolicyRead,
        AuthzResource::Policy {
            target: format!("compute-quota:{key}"),
        },
    )?;
    let ts = now_ms();
    let guard = cp.inner_read();
    let extra = active_cloud_instances_for_provider(&guard, &key);
    Ok(Json(
        guard.compute_broker.provider_quota_report(&key, extra, ts),
    ))
}

pub(crate) async fn put_provider_quota(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(provider): Path<String>,
    Json(mut quota): Json<ProviderQuotaConfig>,
) -> Result<Json<ProviderQuotaReport>, ApiError> {
    let principal = cp.caller_principal_pub(peer.as_deref(), &headers)?;
    let key = normalize_provider_key(&provider);
    cp.authorize_pub(
        &principal,
        VakhtaAction::AuthzPolicyManage,
        AuthzResource::Policy {
            target: format!("compute-quota:{key}"),
        },
    )?;
    quota.provider = key.clone();
    let ts = now_ms();
    let mut guard = cp.inner_write();
    let saved = guard
        .compute_broker
        .upsert_provider_quota(quota)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;
    sync_cloud_policy_from_quota(&mut guard, &saved);
    guard.compute_broker.push_audit(
        ComputeAuditKind::QuotaUpdated,
        SessionId::new("admin"),
        &principal.spiffe_id,
        key.clone(),
        format!(
            "updated quota for provider '{key}' (enabled={}, max_concurrent={}, max_daily={}, daily_budget_cents={}, monthly_budget_cents={})",
            saved.enabled,
            saved.max_concurrent_leases,
            saved.max_daily_provisions,
            saved.daily_budget_usd_cents,
            saved.monthly_budget_usd_cents
        ),
        serde_json::to_value(&saved).unwrap_or(Value::Null),
        ts,
    );
    let extra = active_cloud_instances_for_provider(&guard, &key);
    let report = guard.compute_broker.provider_quota_report(&key, extra, ts);
    cp.persist_snapshot_locked(guard)?;
    Ok(Json(report))
}

pub(crate) async fn delete_provider_quota(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(provider): Path<String>,
) -> Result<Json<ProviderQuotaReport>, ApiError> {
    let principal = cp.caller_principal_pub(peer.as_deref(), &headers)?;
    let key = normalize_provider_key(&provider);
    cp.authorize_pub(
        &principal,
        VakhtaAction::AuthzPolicyManage,
        AuthzResource::Policy {
            target: format!("compute-quota:{key}"),
        },
    )?;
    let ts = now_ms();
    let mut guard = cp.inner_write();
    let _ = guard.compute_broker.delete_provider_quota(&key);
    guard.compute_broker.push_audit(
        ComputeAuditKind::QuotaUpdated,
        SessionId::new("admin"),
        &principal.spiffe_id,
        key.clone(),
        format!("reset quota for provider '{key}' to defaults"),
        json!({ "provider": key, "reset_to_default": true }),
        ts,
    );
    let extra = active_cloud_instances_for_provider(&guard, &key);
    let report = guard.compute_broker.provider_quota_report(&key, extra, ts);
    cp.persist_snapshot_locked(guard)?;
    Ok(Json(report))
}

pub(crate) async fn list_compute_providers(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
) -> Result<Json<Vec<ComputeProviderStatusView>>, ApiError> {
    let principal = cp.caller_principal_pub(peer.as_deref(), &headers)?;
    cp.authorize_pub(
        &principal,
        VakhtaAction::AuthzPolicyRead,
        AuthzResource::Policy {
            target: "compute-providers".to_string(),
        },
    )?;
    let guard = cp.inner_read();
    Ok(Json(collect_provider_status_views(&cp, &guard)))
}

pub(crate) async fn get_compute_provider(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(provider): Path<String>,
) -> Result<Json<ComputeProviderStatusView>, ApiError> {
    let principal = cp.caller_principal_pub(peer.as_deref(), &headers)?;
    let key = normalize_provider_key(&provider);
    cp.authorize_pub(
        &principal,
        VakhtaAction::AuthzPolicyRead,
        AuthzResource::Policy {
            target: format!("compute-provider:{key}"),
        },
    )?;
    let guard = cp.inner_read();
    let view = collect_provider_status_views(&cp, &guard)
        .into_iter()
        .find(|p| p.provider == key)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                format!("compute provider '{key}' not found"),
            )
        })?;
    Ok(Json(view))
}

pub(crate) async fn put_compute_provider(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(provider): Path<String>,
    Json(mut conn): Json<ComputeProviderConnectionConfig>,
) -> Result<Json<ComputeProviderStatusView>, ApiError> {
    let principal = cp.caller_principal_pub(peer.as_deref(), &headers)?;
    let key = normalize_provider_key(&provider);
    cp.authorize_pub(
        &principal,
        VakhtaAction::AuthzPolicyManage,
        AuthzResource::Policy {
            target: format!("compute-provider:{key}"),
        },
    )?;
    conn.provider = key.clone();
    let ts = now_ms();
    {
        let mut guard = cp.inner_write();
        let saved = guard
            .compute_broker
            .upsert_provider_connection(conn)
            .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?;
        guard.compute_broker.push_audit(
            ComputeAuditKind::ProviderConfigured,
            SessionId::new("admin"),
            &principal.spiffe_id,
            key.clone(),
            format!(
                "configured provider '{key}' from OpenBao {}/{} (enabled={})",
                saved.openbao_kv_mount, saved.openbao_kv_path, saved.enabled
            ),
            serde_json::to_value(&saved).unwrap_or(Value::Null),
            ts,
        );
        cp.persist_snapshot_locked(guard)?;
    }

    let reload = reload_compute_providers_from_openbao(&cp).await;
    let view = reload
        .providers
        .into_iter()
        .find(|p| p.provider == key)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("provider '{key}' missing after reload"),
            )
        })?;
    Ok(Json(view))
}

pub(crate) async fn delete_compute_provider(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    Path(provider): Path<String>,
) -> Result<Json<ComputeProviderStatusView>, ApiError> {
    let principal = cp.caller_principal_pub(peer.as_deref(), &headers)?;
    let key = normalize_provider_key(&provider);
    cp.authorize_pub(
        &principal,
        VakhtaAction::AuthzPolicyManage,
        AuthzResource::Policy {
            target: format!("compute-provider:{key}"),
        },
    )?;
    let ts = now_ms();
    {
        let mut guard = cp.inner_write();
        let _ = guard.compute_broker.delete_provider_connection(&key);
        guard.compute_broker.push_audit(
            ComputeAuditKind::ProviderConfigured,
            SessionId::new("admin"),
            &principal.spiffe_id,
            key.clone(),
            format!("removed custom provider connection for '{key}'"),
            json!({ "provider": key, "deleted": true }),
            ts,
        );
        cp.persist_snapshot_locked(guard)?;
    }

    match key.as_str() {
        "tailscale" => cp.set_tailscale_broker(None),
        "gce" => cp.remove_cloud_driver(CloudProviderKind::Gce),
        "exe_dev" => cp.remove_cloud_driver(CloudProviderKind::ExeDev),
        "nixbuild" => cp.set_nixbuild_configured(false),
        _ => {}
    }
    cp.set_provider_load_error(&key, None);
    let reload = reload_compute_providers_from_openbao(&cp).await;
    let view = reload
        .providers
        .into_iter()
        .find(|p| p.provider == key)
        .unwrap_or(ComputeProviderStatusView {
            provider: key,
            enabled: false,
            configured_in_openbao: false,
            driver_active: false,
            openbao_kv_mount: DEFAULT_OPENBAO_KV_MOUNT.to_string(),
            openbao_kv_path: String::new(),
            settings: BTreeMap::new(),
            last_error: None,
        });
    Ok(Json(view))
}

pub(crate) async fn reload_compute_providers(
    State(cp): State<Arc<ControlPlane>>,
    peer: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
) -> Result<Json<ProviderReloadResp>, ApiError> {
    let principal = cp.caller_principal_pub(peer.as_deref(), &headers)?;
    cp.authorize_pub(
        &principal,
        VakhtaAction::AuthzPolicyManage,
        AuthzResource::Policy {
            target: "compute-providers".to_string(),
        },
    )?;
    Ok(Json(reload_compute_providers_from_openbao(&cp).await))
}
