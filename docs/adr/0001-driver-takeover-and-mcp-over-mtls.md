# ADR 0001: Exclusive Driver Takeover and Native MCP-over-mTLS

- **Status:** Accepted
- **Date:** 2026-12-08

## Context

`vakhta` manages long-running agent sessions across edge runners and workstations.
An agent harness combines three separate layers:

1. **Terminal UI:** Input editor, keybindings, tool folding, slash commands, and clipboard image paste.
2. **Agent loop (driver):** Conversation history, system prompt, model selection, and LLM requests.
3. **Execution host:** Filesystem, network, processes, and local tools on the target machine.

Mirrored text-only steering bridges cannot reuse a local harness's full UI, extensions, or multimodal image paste.
Raw PTY streaming bypasses the local harness UI and does not transfer local clipboard files across hosts.
`vakhta` needs a harness-agnostic attach architecture that works for `omp`, `pi`, `claude-code`, `psi`, and future clients.

## Decision

### 1. Exclusive driver lease takeover

When no external client is attached, the assigned runner owns the session driver lease and runs its persistent worker autonomously.
When an operator attaches from a local harness, the local harness acquires the exclusive driver lease and runs the agent loop locally.

- On attach, `vakhtad` waits for any in-flight remote turn to complete.
- Pass `--force` to interrupt an in-flight turn immediately.
- The driver lease uses a heartbeat TTL.
- If the workstation disconnects or hibernates, the lease expires and control returns to the runner.
- The attached driver syncs the updated `.jsonl` checkpoint and semantic deltas to `vakhtad` after every completed turn and on detach.

### 2. Session-bound LLM gateway

LLM provider routes, credentials, overflow accounts, budgets, and usage accounting stay bound to the session in `vakhtad`.
Attached drivers send LLM requests through a local session-bound loopback shim that forwards to `vakhtad`.
Both the runner and the attached driver can change models for the root session or subsessions.
Model changes persist in the session checkpoint and survive handoffs in both directions.

### 3. Native MCP-over-mTLS for remote tool execution

`vakhta-runner` exposes all remote host capabilities through one protocol: MCP (`tools/list`, `tools/call`, and `resources/read`) over `vakhta`'s mTLS channel.
Each runner aggregates a built-in host MCP server (shell, filesystem, and search) with any host-configured MCP servers (LSP, Docker, databases, or hardware).

- `vakhta-cli` exposes a local stdio MCP bridge (`vakhta mcp <session-id>`) for any MCP-capable harness.
- Attached sessions default to `--tools=remote` for hosted sessions.
- Users can configure the default in `~/.config/vakhta/config.toml` or `VAKHTA_ATTACH_TOOLS`.
- Users can override tool locality at attach time (`--tools=local` or `--tools=remote`) and toggle it mid-session.
- `PtyManager` (`vakhta attach --pty`) remains dedicated to raw interactive terminal shells.

### 4. Canonical CAS binary and image references

Session checkpoints store binary and image references as `blob:sha256:<hash>` backed by `/v1/cas/<hash>`.
Content addressing deduplicates blobs across sessions and harnesses.

- `omp` maps `blob:sha256:<hash>` directly between `~/.omp/agent/blobs/<hash>` and `/v1/cas/<hash>`.
- Harnesses that store inline base64 images (`psi`, `claude-code`, and `pi`) externalize blobs to CAS on upload and hydrate them on load.

## Trade-off: Dynamic MCP Discovery (`tools/list`) vs. Opaque mTLS Stream/Exec

We evaluated two general remote-capability architectures:

1. **Native MCP-over-mTLS (`tools/list` + `tools/call`):** `vakhta-runner` and `vakhtad` speak structured MCP JSON-RPC over mTLS.
2. **Opaque mTLS Stream/Exec:** `vakhta-runner` exposes only a SPIFFE-authenticated process byte stream (similar to SSH). The client spawns remote MCP servers over that opaque stream.

### Comparison

| Dimension             | Native MCP-over-mTLS (`tools/list`)                                   | Opaque mTLS Stream/Exec                                                   |
| --------------------- | --------------------------------------------------------------------- | ------------------------------------------------------------------------- |
| Tool discovery        | Dynamic via `tools/list` across host tools and configured MCP servers | Requires out-of-band server listing plus MCP layered over the byte stream |
| Control-plane privacy | `vakhtad` sees structured tool names and typed arguments in transit   | `vakhtad` sees only process launch metadata and opaque bytes              |
| Auditing              | Structured per-tool audit records protected by Cedar `authz`          | Process-level audit only                                                  |
| Policy enforcement    | Fine-grained Cedar policy and approvals per tool call and argument    | Process-launch gating only without per-tool enforcement                   |
| Runner complexity     | Includes an MCP router and built-in host tool server                  | Smaller transport-only runner                                             |

### Rationale

Privacy matters in `vakhta`, and an opaque mTLS byte stream reduces what the control plane inspects.
However, two factors make native MCP-over-mTLS the better choice:

1. **Tool-call-level policy enforcement:** An opaque byte stream prevents `vakhtad`'s capability broker from inspecting individual tool calls.
   With native MCP-over-mTLS, `vakhtad` can enforce Cedar policies, trust modes (`strict`, `balanced`, and `yolo`), and human approval gates per tool and per argument.
   For example, a policy can auto-allow `fs_read` while it requires approval for `exec` or `fs_write`.
2. **Authorized auditing without sacrificing organizational privacy:** Structured tool auditing is valuable for operations and incident review.
   `vakhta` already enforces Cedar authorization (`authz`) on session transcripts, deltas, and audit views.
   Organizations can restrict audit access strictly to privileged principals rather than giving up policy enforcement to gain privacy.
3. **Uniform dynamic discovery:** `tools/list` gives every attached harness exact JSON Schemas for whatever tools a runner provides.
   `vakhta` avoids ad-hoc per-tool RPCs and avoids per-harness glue code.

## Consequences

- `vakhta-runner` must maintain an MCP aggregator and a compact built-in host MCP server that fits within edge RAM budgets (such as UZ801).
- `vakhtad` must route MCP `tools/call` requests through the capability broker and enforce Cedar `authz` on all stored tool-call audit records.
- Non-MCP interactive shell use cases continue to use `PtyManager` without complicating the structured tool plane.
- Harness adapters must translate local image blobs to and from `blob:sha256:<hash>` at checkpoint boundaries.
