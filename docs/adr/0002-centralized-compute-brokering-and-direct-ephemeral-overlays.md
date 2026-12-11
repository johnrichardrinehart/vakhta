# ADR 0002: Centralized Compute Brokering and Direct Ephemeral Overlays

- **Status:** Accepted
- **Date:** 2026-12-10

## Context

Constrained edge runners such as `uz801-0` and `uz801-1` (MixOS ARM64, 471 MiB RAM, read-only `/state`, no Nix daemon, no Rust toolchain) run autonomous agent sessions like `neocache-prod-audit`.
Those sessions must collect read-only production diagnostics from `k8s.neocache.io`, generate patches across `neocache`, `app-neocache-io`, and `neocache-cloud-infra`, and verify fixes with `cargo build`, `nix build`, `nix flake check`, `pnpm build`, and `terraform validate`.

`vakhta` must centralize authorization, human approval, budget control, and auditing for remote builders and cloud compute without introducing two failure modes:

1. **Control-plane bottleneck and blast radius:** Proxying SSH, Nix store transfers, source trees, or build logs through `vakhtad` overloads the control plane and exposes workload data to it.
2. **Cross-session lateral movement on shared edge hosts:** Multiple untrusted sessions can share one `uz801` host. A sibling session on the same host must not see or reach cloud VMs or builders leased by another session.

## Decision

### 1. MCP control plane, direct data plane (no ACP)

`vakhtad` and OpenBao act strictly as the control plane over the existing native MCP-over-mTLS interface (`POST /v1/sessions/{id}/mcp`, [ADR 0001](0001-driver-takeover-and-mcp-over-mtls.md)).

- `vakhtad` handles compute discovery, Cedar authorization, budget accounting, human approval prompts (`ntfy.johnrinehart.dev` + `vakhta approvals resolve`), cloud VM lifecycle, ephemeral credential minting, and immutable auditing.
- `vakhtad` never proxies SSH streams, Nix builds, repository checkouts, or build logs.
- Every spawning host connects directly to leased preexisting builders, `k8s.neocache.io`, and freshly provisioned cloud VMs using short-lived session-scoped credentials.
- ACP (Agent Client Protocol) is out of scope for compute and build brokering. ACP addresses editor-to-agent session control, whereas compute provisioning and builder leasing are brokered infrastructure tools owned by `vakhtad`.

### 2. Four-tier compute and build substrate

Sessions discover and lease compute across four tiers:

1. **Tier 0 — Owned Mycelium Nebula hosts** (`framie`, family workstations, etc.) trusting OpenBao's SSH CA (`TrustedUserCAKeys`).
2. **Tier 1 — Shared Tailscale builders** (shared tailnet peers) accessed via single-use ephemeral Tailscale auth keys and session-scoped ACL rules.
3. **Tier 2 — `nixbuild.net`** via OpenBao-brokered credentials constrained by `vakhtad`'s `BudgetLedger` and `NixBuildPolicy`.
4. **Tier 3 — Ephemeral cloud compute** behind a pluggable `CloudProviderDriver` trait:
   - **GCE Confidential Compute** (AMD SEV-SNP / Intel TDX) as the primary heavy build tier.
   - **`exe.dev`** NixOS microVMs (extending `exe.dev-nixos`) as the lightweight secondary tier.

### 3. Per-session `netns` isolation, ephemeral overlays, and post-quantum SSH

- **Host isolation:** `vakhta-runner` isolates each session `S` in a dedicated Linux network namespace (`netns_S`) and unprivileged UID.
- **Ephemeral Nebula VPN:** When session `S` provisions cloud compute, `vakhtad` generates a session-private ephemeral Nebula CA and signs short-lived Nebula certificates for `S`'s `netns_S` and the spawned VM(s). The spawned VM's public IP serves directly as `static_host_map` / lighthouse. `vakhta-runner` runs the per-session `nebula` process inside `netns_S` under a runner-owned UID (`0600` key, unreadable by `S`) with `veth` egress blocking `10.77.0.0/24` (`nebula.mycelium`). Sibling sessions on the same `uz801` host cannot see or route to `S`'s spawned hosts.
- **Audited ephemeral Tailscale:** When session `S` requests a Tier 1 Tailscale builder, `vakhtad` uses Tailscale OAuth credentials in OpenBao to mint a single-use ephemeral tagged auth key and adds an ACL rule allowing only the approved builder IP(s). On lease expiry or teardown, `vakhtad` deletes the ephemeral device and removes the ACL rule.
- **Post-quantum hybrid SSH client:** `uz801` ships `openssh` built `--without-openssl` (~700–900 KiB, zero OpenSSL dependency). It retains `mlkem768x25519-sha256` and `sntrup761x25519-sha512@openssh.com` post-quantum hybrid key exchange, `ssh-ed25519-cert-v01@openssh.com` user certificates, `chacha20-poly1305@openssh.com`, `ControlMaster`, and `ProxyJump`. The spawning host generates an ephemeral Ed25519 keypair locally and sends only the public key to `vakhtad` for OpenBao SSH CA signing or cloud-init injection.

### 4. Two-tier reproducible Nix image provenance

Every provisioned cloud image must record verifiable provenance in `vakhtad`:

- Reproducible Nix expression or flake reference (`flake_ref`),
- Derivation store path (`drv_path`),
- Output store path (`toplevel_path`) or OCI image digest (`image_digest`), and
- Expected Confidential VM launch measurement (`cvm_measurement`) for GCE SEV-SNP / TDX images.

Sessions use a two-tier image model:

1. **Fast path:** Boot a pre-built golden reproducible NixOS GCE (CVM-attested) or `exe.dev` base image (~30 s). Sessions may apply a custom Nix flake/module post-boot (`nixos-rebuild switch` or `nix develop`) and report the realized `.drv` and `.toplevel` back to `vakhtad`.
2. **Custom image path:** Sessions may define a custom Nix boot image built on Tier 0, Tier 1, or Tier 2 builders (`mycelium`, Tailscale, or `nixbuild.net`), cached by `.drv` hash, and verified before boot.

### 5. Tiered authorization, guardrails, and immutable auditing

| Resource / Action                             | Approval Policy                                             | Guardrails                                                                                                                 |
| --------------------------------------------- | ----------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| Tier 0 owned Mycelium builder                 | Auto-approve (audited)                                      | Short-lived OpenBao SSH CA cert (15–60 min), unprivileged builder principal                                                |
| Tier 1 Tailscale builder                      | Human approval required (unless pre-authorized for session) | Single-use ephemeral auth key, host-specific ACL rule, auto-revoke on TTL                                                  |
| Tier 2 `nixbuild.net`                         | Auto-approve within budget cap; approval above cap          | `NixBuildPolicy` flag/system filter + `BudgetLedger` cap                                                                   |
| Tier 3 GCE CVM / `exe.dev` VM or custom image | Always require human approval                               | Description of machine spec, `.drv`/`.toplevel`, TTL (default 30 m, max 4 h), cost cap, auto-destroy on TTL or session end |
| `k8s.neocache.io` `neocache-audit`            | Auto-approve (audited)                                      | Read-only OpenBao SSH CA principal; `root` always requires human approval                                                  |
| Remote `GitPush`                              | Always require human approval                               | Default patch delivery is immutable `vakhtad` CAS artifacts                                                                |

`vakhtad` records immutable, Cedar-protected audit entries for every Tailscale auth-key creation/revocation, Tailscale ACL create/destroy diff, OpenBao SSH CA certificate issuance, and cloud VM provision/attestation/teardown event.

### 6. Durable artifact persistence

Because `uz801` uses volatile tmpfs and cloud VMs auto-destroy on TTL or session end, sessions persist audit reports (`report.md`, `ledger.md`, `steps.tsv`) and tested `git format-patch` series or git bundles as immutable session artifacts in `vakhtad` CAS (`/v1/cas`). Operators inspect and apply patches from `framie` via `vakhta` CLI.

## Consequences

- `vakhta-core` gains reproducible image provenance, compute lease, and overlay/Tailscale audit types while preserving existing `CloudProvisionSpec` and `CapabilityBroker` contracts.
- `vakhta-control` implements `CloudProviderDriver` (GCE Confidential VM + `exe.dev`), `TailscaleBroker`, `EphemeralNebulaCa`, control-plane MCP compute tools, session artifact tracking, and a TTL/session-end reaper.
- `vakhta-runner` manages per-session `netns` and runner-owned ephemeral `nebula` / `tailscaled` sidecars on `uz801`.
- `nix-config` adds `openssh --without-openssl` to `uz801`, configures OpenBao `TrustedUserCAKeys` on owned builders and `k8s.neocache.io`, and publishes golden reproducible GCE CVM and `exe.dev` Nix images.
