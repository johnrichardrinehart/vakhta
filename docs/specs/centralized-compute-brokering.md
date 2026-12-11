# Specification: Centralized Compute Brokering, Ephemeral Overlays, and Reproducible Cloud Builders

- **Related ADR:** [ADR 0002: Centralized Compute Brokering and Direct Ephemeral Overlays](../adr/0002-centralized-compute-brokering-and-direct-ephemeral-overlays.md)
- **Status:** Implementing
- **Date:** 2026-12-10

## 1. Goals

This specification defines the control-plane models, MCP tools, OpenBao/Nebula/Tailscale credential brokers, cloud drivers, runner isolation, and `neocache-prod-audit` end-to-end flow for centralized compute authorization with direct host-to-compute execution:

1. Expose typed compute discovery, builder lease, cloud provision/destroy, and CAS artifact MCP tools on `vakhtad` (`POST /v1/sessions/{id}/mcp`) for all runner sessions.
2. Enforce tiered Cedar authorization, cost caps, TTL ceilings (30 m default, 4 h max), human approval prompts via `ntfy.johnrinehart.dev`, and immutable auditing for every credential, Tailscale ACL mutation, and cloud VM lifecycle transition.
3. Support four compute tiers without routing data-plane traffic through `vakhtad`:
   - Tier 0: Owned Mycelium Nebula hosts (`framie`, family machines, etc.)
   - Tier 1: Shared Tailscale builders (Connor's / Justin's peers)
   - Tier 2: `nixbuild.net` (budget-gated)
   - Tier 3: Ephemeral GCE Confidential VMs (AMD SEV-SNP / Intel TDX) and `exe.dev` NixOS microVMs
4. Require full Nix reproducibility metadata (`flake_ref`, `drv_path`, `toplevel_path`, `image_digest`, `cvm_measurement`) on every provisioned image, with a two-tier golden + dynamic image build model.
5. Isolate every session on `uz801-0` and `uz801-1` inside its own Linux network namespace (`netns_S`), unprivileged UID, session-private ephemeral Nebula VPN, and `openssh --without-openssl` (`mlkem768x25519-sha256` PQ-hybrid KEX + `ssh-ed25519-cert-v01@openssh.com`).
6. Enable `uz801-0` and `uz801-1` to run `neocache-prod-audit` against `k8s.neocache.io` (`neocache-audit` read-only SSH principal), build and test patches on remote machines, and persist reports and patchsets in `vakhtad` CAS.

## 2. Phase 1: Core Models, Policy, Audit Trail, and Control-Plane MCP Tools

### 2.1 Core types (`vakhta-core`)

1. **Cloud providers and image provenance (`vakhta-core/src/cloud.rs`):**
   - Extend `CloudProviderKind` with `Gce` (`"gce"`) and `ExeDev` (`"exe_dev"`, existing).
   - Add `ImageProvenance`:
     ```json
     {
       "flake_ref": "github:johnrichardrinehart/nix-config/59e4443#gce-cvm-builder",
       "drv_path": "/nix/store/...-nixos-gce-cvm.drv",
       "toplevel_path": "/nix/store/...-nixos-system-gce-builder",
       "image_digest": "sha256:...",
       "cvm_measurement": "sev-snp:...",
       "custom_nix_expr": null,
       "built_on_tier": "mycelium"
     }
     ```
   - Validate that every `CloudProvisionSpec` targeting `Gce` or `ExeDev` carries a valid `ImageProvenance` (non-empty `flake_ref`, `.drv` path ending in `.drv`, and non-empty `toplevel_path` or `image_digest`) or references a registered golden image ID in `ImageCatalog` whose provenance is already recorded.
   - Add `EphemeralNebulaOverlaySpec` on `CloudInstance`:
     - `overlay_id`, `ca_fingerprint`, `cidr` (e.g., `10.199.<session-octet>.0/24`), `spawner_ip`, `instance_ip`, `lighthouse_endpoint` (`<vm-public-ip>:4242`), `expires_at_ms`.
   - Record `spawner_ssh_pubkey` (Ed25519 public key generated on the spawning host; private key never sent to `vakhtad`) and `machine_description` (human-readable summary displayed in approval prompts).

2. **Compute catalog, leases, and immutable audit events (`vakhta-core/src/compute.rs` & `broker.rs`):**
   - Add `Capability::TailscaleLease` and `Capability::ProdAuditRead`:
     - `Capability::ProvisionCompute`: always requires human approval.
     - `Capability::TailscaleLease`: requires human approval unless session has an active pre-authorization grant for Tailscale ACL mutation.
     - `Capability::NixBuild`: auto-allowed within `NixBuildPolicy` + `BudgetLedger` cap; escalates to human approval above soft threshold or in `Untrusted` mode.
     - `Capability::ProdAuditRead`: auto-allowed for dedicated read-only principals (`neocache-audit`) with audit; `root` principal always requires human approval.
   - Add `ComputeLease` tracking active ephemeral direct-access leases:
     - `lease_id`, `session_id`, `spawning_host_id`, `tier` (`mycelium` | `tailscale` | `nixbuild` | `cloud` | `prod_audit`), `target_id`, `endpoint`, `ssh_principal`, `ssh_cert_serial`, `nebula_overlay_id`, `tailscale_key_id`, `tailscale_acl_rule_id`, `created_at_ms`, `expires_at_ms`, `revoked_at_ms`.
   - Add `ComputeAuditEvent` (append-only, persisted in Postgres, read-gated by Cedar `VakhtaAction::AuditRead`):
     - `TailscaleAuthKeyCreated` / `TailscaleAuthKeyRevoked` / `TailscaleDeviceDeleted`
     - `TailscaleAclRuleCreated` / `TailscaleAclRuleDestroyed` (recording ETag + before/after rule JSON diff)
     - `OpenBaoSshCertIssued` (serial, principal, target host, TTL, session ID)
     - `EphemeralNebulaCaCreated` / `EphemeralNebulaOverlayDestroyed`
     - `CloudProvisionRequested` / `CloudProvisionApproved` / `CloudInstanceBooted` / `CloudInstanceAttested` / `CloudInstanceDestroyed`
     - `SessionArtifactStored` (CAS digest, name, kind, size)

3. **Session durable artifacts (`vakhta-core/src/session.rs`):**
   - Add `SessionArtifact`:
     `{ artifact_id, session_id, name, kind ("audit_report" | "git_patch" | "git_bundle" | "build_log" | "other"), repo, cas_digest, blob_ref, bytes, sha256, created_at_ms, metadata }`.

### 2.2 Control-plane HTTP & MCP tools (`vakhta-control`)

All five control-plane compute/artifact tools are advertised via `POST /v1/sessions/{id}/mcp` (`tools/list`) to every runner session:

1. **`vakhta_list_compute`**
   - Lists registered Tier 0 Mycelium hosts, Tier 1 Tailscale builder definitions, Tier 2 `nixbuild.net` budget/policy status, Tier 3 golden GCE/exe.dev images (with `.drv`/`.toplevel`/measurement), `k8s.neocache.io` audit target, and active leases/instances for the calling session.
2. **`vakhta_request_builder_lease`**
   - Inputs: `{ tier, target_id, ssh_pubkey, ssh_principal?, ttl_secs?, justification }`.
   - Enforces Cedar policy + tiered approval matrix.
   - For auto-approved leases: signs `ssh_pubkey` via `OpenBaoClient::sign_ssh_public_key`, mints ephemeral overlay/Tailscale credentials if needed, logs immutable `ComputeAuditEvent`, and returns direct connection info (`endpoint`, `port`, `user`, `ssh_cert`, `host_key`, `nebula_config?`, `tailscale_auth_key?`, `nix_builder_spec?`, `expires_at_ms`).
   - For approval-gated leases (e.g., Tailscale ACL mutation or `root@k8s.neocache.io`): creates an `ApprovalRequest`, dispatches an `ntfy.johnrinehart.dev` alert with target/ACL/principal details, and returns `{ status: "pending_approval", approval_id, approve_cmd }` (or waits when requested).
3. **`vakhta_provision_compute`**
   - Inputs: `{ provider ("gce" | "exe_dev"), region, instance_type, confidentiality ("confidential" | "filtered" | "public"), image_id?, image_provenance?, custom_nix_expr?, ssh_pubkey, ttl_secs?, machine_description, justification }`.
   - Validates `ProvisioningPolicy`, cost cap, TTL ceiling (30 m default, 4 h max), and image provenance.
   - Always creates a `Capability::ProvisionCompute` approval request, sends an `ntfy.johnrinehart.dev` prompt describing the exact machine, provider, region, image `.drv`/`.toplevel`, TTL, and estimated cost, and returns `{ status: "pending_approval", instance_id, approval_id, approve_cmd }`.
   - Upon approval (`POST /v1/approvals/{id}/resolve`), `vakhtad` invokes the `CloudProviderDriver`, mints the session-private ephemeral Nebula CA + certs, boots the instance, records audit events, and wakes the session.
4. **`vakhta_destroy_compute`**
   - Inputs: `{ instance_id?, lease_id?, reason? }`.
   - Immediately destroys the cloud instance and/or revokes the Tailscale device + ACL rule and ephemeral Nebula overlay, recording immutable audit events.
5. **`vakhta_store_artifact`**
   - Inputs: `{ name, kind, repo?, content_text?, content_base64?, metadata? }`.
   - Stores bytes in `/v1/cas`, attaches a `SessionArtifact` record to the session, and returns `{ artifact_id, cas_digest, blob_ref, bytes }`.

Matching HTTP endpoints on `vakhtad`:

- `GET /v1/compute/catalog`
- `POST /v1/compute/leases` and `DELETE /v1/compute/leases/{id}`
- `GET /v1/compute/audit` (Cedar `AuditRead` gated)
- `GET /v1/sessions/{id}/artifacts` and `POST /v1/sessions/{id}/artifacts`

## 3. Phase 2: Real Drivers, Ephemeral Nebula CA, Audited Tailscale Broker, and Reaper

### 3.1 `CloudProviderDriver` trait (`vakhta-control/src/cloud_drivers.rs`)

- **`GceConfidentialDriver`:**
  - Reads GCP service account JSON from OpenBao KV (`secret/cloud/gce`).
  - Mints short-lived OAuth2 bearer tokens (RS256 JWT assertion).
  - Creates GCE instances via `compute.googleapis.com/compute/v1/projects/{project}/zones/{zone}/instances` with:
    - `confidentialInstanceConfig`: `{ enableConfidentialCompute: true, confidentialInstanceType: "SEV_SNP" | "TDX" }` for confidential workloads (`c3d` / `n2d` / `c3`).
    - `scheduling.onHostMaintenance = "TERMINATE"`, optional `provisioningModel = "SPOT"`.
    - `labels`: `vakhta-instance-id`, `vakhta-session-id`, `vakhta-drv-hash`, `vakhta-expires-at`.
    - `metadata.user-data`: cloud-init / NixOS boot metadata injecting the session's ephemeral Nebula cert/config (acting as lighthouse on UDP 4242), the OpenBao SSH CA public key + `spawner_ssh_pubkey`, `neocache` substituter config, and a hard systemd `OnBootSec` self-poweroff fail-safe matching `ttl_secs`.
  - Deletes instances via `DELETE .../instances/{name}` on teardown or TTL expiry.
- **`ExeDevDriver`:**
  - Reads `exe.dev` SSH/API identity from OpenBao KV (`secret/cloud/exedev`).
  - Launches custom NixOS OCI microVMs from `ghcr.io/johnrichardrinehart/exe.dev-nixos:<drv-tag>` (or approved custom `.drv` image) with session ephemeral SSH pubkey + ephemeral Nebula cert.
  - Destroys microVMs on teardown or TTL expiry.

### 3.2 `EphemeralNebulaCa` (`vakhta-control/src/nebula_ca.rs`)

- Generates a fresh per-session Ed25519 Nebula CA keypair in memory (never reused across sessions).
- Signs two short-lived Nebula v1/v2 certificates (`ttl <= lease_ttl`):
  - Spawning host (`10.199.<x>.1/24`, group `session:<id>-spawner`),
  - Provisioned VM (`10.199.<x>.2/24`, group `session:<id>-worker`, firewall allowing inbound TCP 22 only from `session:<id>-spawner`).
- Drops the CA private key once the session ends or all overlays are torn down.

### 3.3 `TailscaleBroker` (`vakhta-control/src/tailscale.rs`)

- Reads Tailscale OAuth client credentials + tailnet name from OpenBao KV (`secret/network/tailscale`).
- `create_session_lease(session_id, allowed_target_ips, ttl_secs)`:
  1. Allocates unique session tag `tag:vakhta-s-<short-hash>`.
  2. Fetches current ACL policy + `ETag` (`GET /api/v2/tailnet/{tailnet}/acl`), appends a minimal allow rule `src: [tag:vakhta-s-<short-hash>], dst: [<target_ip>:22]`, submits with `If-Match: <etag>`, and records `TailscaleAclRuleCreated` (old/new ETag + exact rule JSON).
  3. Mints a single-use, ephemeral, pre-authorized auth key (`POST /api/v2/tailnet/{tailnet}/keys`) tagged `tag:vakhta-s-<short-hash>` with `expirySeconds = min(ttl_secs, 3600)` and records `TailscaleAuthKeyCreated`.
- `revoke_session_lease(lease)`:
  1. Lists/deletes ephemeral device(s) matching `tag:vakhta-s-<short-hash>` (`DELETE /api/v2/device/{id}`) and revokes the auth key (`DELETE /api/v2/tailnet/{tailnet}/keys/{key_id}`), recording `TailscaleDeviceDeleted` / `TailscaleAuthKeyRevoked`.
  2. Removes the session's ACL rule with `If-Match: <etag>` and records `TailscaleAclRuleDestroyed`.

### 3.4 TTL and session-end reaper (`vakhta-control`)

- Periodic background task (every 30 s) and session-termination hook:
  - Finds any `CloudInstance` where `now_ms >= expires_at_ms` or owning session terminated -> calls `CloudProviderDriver::destroy` and tears down its `EphemeralNebulaOverlay`.
  - Finds any `ComputeLease` where `now_ms >= expires_at_ms` or owning session terminated -> revokes Tailscale device + ACL rule and marks lease revoked.

## 4. Phase 3: `uz801` Runner `netns` Isolation, OpenSSH `--without-openssl`, and `neocache` Audit Enablement

### 4.1 `vakhta-runner` session network isolation (`crates/vakhta-runner/src/netns.rs`)

- For each active session `S`, `vakhta-runner` creates an isolated network namespace `vakhta-s-<short>` + dedicated unprivileged UID + `0700` tmpfs workdir `/run/vakhta/sessions/<short>`.
- Attaches a `veth` pair (`vh-<short>` <-> `vs-<short>`) with NAT to `wlan0` and an nftables/iptables drop rule blocking `10.77.0.0/24` (`nebula.mycelium`) from `vs-<short>` unless explicitly permitted by a Tier 0 lease.
- When `S` acquires an ephemeral Nebula overlay or Tailscale lease, `vakhta-runner` launches the per-session `nebula` (or ephemeral userspace `tailscaled`) process inside `netns_S` under a runner-owned UID with `0600` credentials so `S` can use the overlay interface but cannot read the overlay private key or reach sibling sessions' tunnels.
- On lease revoke or session exit, kills the sidecar, removes the `veth` pair, deletes `netns_S`, and wipes the tmpfs dir.

### 4.2 `nix-config` host integration

- **`uz801-common.nix`:** Package `openssh` built `--without-openssl` (`ssh` + `ssh-keygen` only, ~700–900 KiB, zero OpenSSL dependency, preserving `mlkem768x25519-sha256` PQ-hybrid KEX and `ssh-ed25519-cert-v01@openssh.com`).
- **Owned Mycelium builders (`framie`, etc.):** Configure OpenBao SSH CA `TrustedUserCAKeys` and an unprivileged `vakhta-builder` principal allowed in `nix.settings.trusted-users`.
- **`k8s.neocache.io`:** Configure OpenBao SSH CA `TrustedUserCAKeys` with a dedicated read-only `neocache-audit` user restricted to read-only `kubectl`, SQL, and host diagnostic commands used by `collect.sh` / `collect-host.sh` / `collect-db-backups.sh`.
- **Golden Nix images:** Publish reproducible GCE Confidential VM NixOS image (`nix-config`) and `exe.dev` NixOS OCI image (`exe.dev-nixos`) with provenance manifests (`flake_ref`, `drv_path`, `toplevel_path`, `image_digest`, `cvm_measurement`) loaded into `vakhtad`'s image catalog.

## 5. Verification Plan

- **Phase 1 unit & integration tests:**
  - `vakhta-core`: Image provenance validation, GCE/exe.dev allowlists, tiered approval matrix (`Mycelium` auto-allow vs `TailscaleLease` / `ProvisionCompute` human approval), lease expiry, and audit serialization.
  - `vakhta-control`: End-to-end HTTP + MCP `tools/list` / `tools/call` tests for all five tools (`vakhta_list_compute`, `vakhta_request_builder_lease`, `vakhta_provision_compute`, `vakhta_destroy_compute`, `vakhta_store_artifact`), OpenBao SSH CA mock signing, approval escalation + `ntfy` dispatch, and Cedar `AuditRead` enforcement.
- **Phase 2 integration tests:**
  - Mock HTTP server tests for `GceConfidentialDriver` (verifying `SEV_SNP` / `TDX` config, labels, cloud-init Nebula + TTL fail-safe, and DELETE), `TailscaleBroker` (verifying ETag optimistic concurrency on ACL create/destroy, auth-key mint/revoke, device delete, and audit diffs), `EphemeralNebulaCa` cert verification, and automatic TTL reaper.
- **Phase 3 end-to-end validation:**
  - Verify `openssh --without-openssl` negotiates `mlkem768x25519-sha256` + `ssh-ed25519-cert-v01@openssh.com` from `uz801-0`.
  - Verify sibling sessions on `uz801-0` in separate `netns` cannot ping or connect to another session's ephemeral Nebula overlay.
  - Run `neocache-prod-audit` from `uz801-0`, execute remote `nix build` / `cargo test`, and retrieve the stored report + patch bundle from `vakhtad` CAS on `framie`.
