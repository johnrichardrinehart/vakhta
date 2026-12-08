# Specification: Exclusive Driver Takeover, Session-Bound LLM Shim, and Native MCP-over-mTLS

- **Related ADR:** [ADR 0001: Exclusive Driver Takeover and Native MCP-over-mTLS](../adr/0001-driver-takeover-and-mcp-over-mtls.md)
- **Status:** Implementing
- **Date:** 2026-12-08

## 1. Goals

This specification defines the wire protocol, control-plane state, runner behavior, CLI commands, and harness adapters for four capabilities:

1. Exclusive session-driver lease takeover with drain, `--force` interrupt, heartbeat TTL auto-release, and per-turn checkpoint sync.
2. Session-bound LLM routing through a shared local loopback shim so attached drivers and remote runners share the same provider routes, budgets, and model switches.
3. Native MCP-over-mTLS (`tools/list`, `tools/call`, and `resources/read`) on `vakhta-runner` and `vakhtad` with per-tool capability brokering and Cedar authorization.
4. Canonical `blob:sha256:<hash>` binary persistence backed by `/v1/cas/<hash>` across `omp`, `psi`, `pi`, `claude-code`, and other harnesses.

## 2. Phase 1: Exclusive Driver Lease and Canonical CAS Blobs

### 2.1 Control-plane lease state

`SessionState` in `vakhta-core` gains an optional `driver_lease`:

```json
{
  "driver_id": "omp-framie-1234",
  "driver_spiffe_id": "spiffe://vakhta.internal/human/john",
  "epoch": 5,
  "tool_locality": "remote",
  "lease_ttl_ms": 30000,
  "acquired_at_ms": 1796750000000,
  "last_heartbeat_ms": 1796750000000,
  "expires_at_ms": 1796750030000
}
```

Lease invariants:

- At most one active driver lease exists per session.
- While a non-expired `driver_lease` is held by an external driver, `vakhtad` does not dispatch queued `steer` work for that session to a remote runner.
- When `now_ms() >= expires_at_ms`, `vakhtad` reaps the expired lease, records a `status_changed` delta, and restores autonomous runner dispatch.
- Every lease acquire increments `session.epoch` to fence stale workers.

### 2.2 Driver lease HTTP endpoints

All driver endpoints require `VakhtaAction::SessionSteer` authorization.

1. **`POST /v1/sessions/{id}/driver/acquire`**
   - Request: `{ "driver_id": "...", "lease_ttl_ms": 30000, "force": false, "tool_locality": "remote", "drain_timeout_ms": 15000 }`
   - Behavior:
     - If another external driver holds a live lease and `force` is `false`, return `409 Conflict`.
     - If a remote runner turn is currently in flight and `force` is `false`, wait up to `drain_timeout_ms` for turn completion before granting the lease.
     - If `force` is `true`, bump the epoch immediately to fence the in-flight turn and grant the lease.
   - Response (`200 OK`): `{ "lease": ..., "session": ..., "checkpoint_cas_digest": "...", "checkpoint_text": "...", "blob_digests": ["..."] }`

2. **`POST /v1/sessions/{id}/driver/heartbeat`**
   - Request: `{ "driver_id": "...", "epoch": 5, "lease_ttl_ms": 30000, "tool_locality": "remote" }`
   - Behavior: Verify `driver_id` and `epoch` match the active lease and extend `expires_at_ms`. Return `409 Conflict` on mismatch or expiry.

3. **`POST /v1/sessions/{id}/driver/checkpoint`**
   - Request: `{ "driver_id": "...", "epoch": 5, "checkpoint_text": "...", "summary": "...", "model": "...", "deltas": [...] }`
   - Behavior: Store `checkpoint_text` in CAS, update `session.checkpoint_cas_digest`, append optional semantic deltas (`turn_digest`, `tool_call`, `tool_result`), and broadcast SSE updates for `tabnet` and observers.

4. **`POST /v1/sessions/{id}/driver/release`**
   - Request: `{ "driver_id": "...", "epoch": 5, "checkpoint_text": "...", "summary": "..." }`
   - Behavior: Store final `checkpoint_text` in CAS when provided, clear `driver_lease`, emit a `status_changed` delta, and resume autonomous runner dispatch.

### 2.3 Canonical CAS blob endpoints and adapter rules

- **`POST /v1/cas`** accepts raw binary bytes (`application/octet-stream`) or JSON (`{ "base64": "...", "mime_type": "..." }`) and returns `{ "digest": "<64-hex>", "blob_ref": "blob:sha256:<64-hex>", "bytes": 43045 }`.
- **`GET /v1/cas/{digest}`** returns the raw bytes (existing endpoint).
- Checkpoint JSONL entries reference binary/image blocks with `"type": "image", "data": "blob:sha256:<64-hex>", "mimeType": "image/png"`.
- Adapter behavior:
  - `omp`: Copies missing blobs 1:1 between `~/.omp/agent/blobs/<hash>` and `/v1/cas/<hash>`.
  - `psi`, `claude-code`, and `pi`: Externalize inline base64 image blocks to `/v1/cas/<hash>` during checkpoint upload and hydrate `blob:sha256:<hash>` into inline base64 when loading a session.

### 2.4 CLI commands (Phase 1)

- `vakhta driver acquire <session-id> [--force] [--tools remote|local] [--ttl-secs 30] [--json]`
- `vakhta driver heartbeat <session-id> --driver-id <id> --epoch <n> [--ttl-secs 30]`
- `vakhta driver release <session-id> --driver-id <id> --epoch <n> [--checkpoint-file <path>]`
- `vakhta cas put <file> [--json]` and `vakhta cas get <digest> [--out <file>]`

## 3. Phase 2: Session-Bound Local LLM Loopback Shim

- Move `LlmLoopbackShim` from `crates/vakhta-runner/src/llm_shim.rs` into `crates/vakhta-client/src/llm_shim.rs` so both `vakhta-runner` and `vakhta-cli` share one implementation.
- Add `vakhta llm-shim <session-id> [--bind 127.0.0.1:0] [--json]`:
  - Authenticates to `vakhtad` using the caller's mTLS certs.
  - Fetches active brokered LLM routes from `/v1/llm/routes` and refreshes them periodically.
  - Binds an ephemeral loopback listener with a per-process bearer token.
  - Emits one JSON readiness line on stdout: `{ "bind_addr": "127.0.0.1:41234", "local_token": "vakhta-local-...", "session_id": "...", "routes": [...] }`.
  - Proxies `/s/{session_id}/r/{route}/*` to `vakhtad`'s LLM gateway so usage, budgets, overflow accounts, and model recommendations remain session-bound.

## 4. Phase 3: Native MCP-over-mTLS and Per-Tool Capability Brokering

### 4.1 Runner MCP server and aggregator (`vakhta-runner`)

`vakhta-runner` adds an `mcp` module with two sources:

1. **Built-in host MCP tools** (compact, zero external deps, edge-RAM safe):
   - `host_exec`: Run a shell command with timeout and working directory.
   - `host_fs_read`: Read text lines or binary/image files (returns `blob:sha256:` CAS ref for binary payloads).
   - `host_fs_write`: Write or create a file.
   - `host_fs_edit`: Apply an exact string replacement patch.
   - `host_fs_list`: List directory entries with metadata.
   - `host_fs_search`: Search filenames or file contents recursively.
2. **Configured external host MCP servers** (`--mcp-server <name>=<command>`):
   - `vakhta-runner` launches configured stdio MCP servers on demand, queries `tools/list`, prefixes tool names with `<name>__`, and routes `tools/call` to the matching child server.

### 4.2 Control-plane MCP brokering (`vakhtad`)

- New runner work item `RunnerWorkItem::McpOp { op_id, session_id, epoch, method, params }` dispatched through `RunnerPool` and answered via `POST /v1/runners/mcp-reply` (same RPC pattern as `PtyOp`).
- New control-plane endpoint `POST /v1/sessions/{id}/mcp`:
  - Accepts JSON-RPC 2.0 payload `{ "jsonrpc": "2.0", "id": ..., "method": "tools/list" | "tools/call" | "resources/read", "params": {...} }`.
  - Authorizes the caller with Cedar `authz`.
  - For `tools/call`, evaluates `CapabilityBroker` policy on the specific tool name and typed JSON arguments, enforces trust mode (`strict`, `balanced`, `yolo`) and human approval when required, and writes a structured audit record protected by Cedar `authz`.
  - Forwards approved requests to the session's assigned runner host (claiming an eligible runner on demand if the session is `Pending`).

### 4.3 CLI MCP stdio bridge and locality configuration (`vakhta-cli`)

- `vakhta mcp <session-id>` runs a JSON-RPC 2.0 MCP server on `stdin`/`stdout` backed by `POST /v1/sessions/{id}/mcp`.
- Any MCP-capable harness (`omp`, `claude-code`, `pi`, `agy`, `codex`) attaches to remote host tools through `vakhta mcp <session-id>`.
- Default tool locality is read in order:
  1. Explicit `--tools=remote|local` flag.
  2. `VAKHTA_ATTACH_TOOLS` environment variable.
  3. `~/.config/vakhta/config.toml` key `attach.default_tools` (defaults to `"remote"`).

## 5. Phase 4: `omp` Driver Takeover and `vakhta.johnrinehart.dev`

### 5.1 `omp` extension (`integrations/omp`)

- `/vakhta attach <id> [--tools remote|local] [--force] [--read-only]`:
  - In read-only mode, keeps passive SSE transcript mirroring without taking a driver lease.
  - In write mode, acquires the exclusive driver lease, starts a background lease heartbeat, launches `vakhta llm-shim <id>`, registers session LLM routes via `pi.registerProvider` and `pi.setModel`, hydrates `blob:sha256:` attachments into `~/.omp/agent/blobs/`, opens the hydrated `.jsonl` via `ctx.switchSession`, and enables remote MCP tools when `--tools=remote`.
- `/vakhta tools remote|local`: Toggles active toolset live between remote runner MCP tools and local workstation tools.
- On `agent_end` (every completed turn): Uploads new `~/.omp/agent/blobs/<hash>` blobs to `/v1/cas` and posts the updated checkpoint and turn summary to `/v1/sessions/{id}/driver/checkpoint`.
- On `/vakhta detach` or shutdown: Flushes the final checkpoint, releases the driver lease, stops `vakhta llm-shim` and `vakhta mcp`, restores local tools, and switches back to the original local `omp` session.

### 5.2 `vakhta.johnrinehart.dev` (`tabnet` + `vakhta-vm`)

- Package an `omp` wrapper preloaded with `vakhta-omp-extension` inside `vakhta-vm` and place it on `vakhta-relay`'s sandbox shell `PATH`.
- Upgrade `tabnet/web` terminal rendering from line-append `<pre>` to a full VT100/ANSI screen-grid terminal emulator so full-screen TUI applications (`omp` and `vakhta attach --pty`) render cursor addressing, alternate screen buffers, resize events, and colors cleanly in the browser.
- Add a one-click `omp` launch button in the `tabnet` shell toolbar alongside `sessions`, `runners`, and `clear`.
