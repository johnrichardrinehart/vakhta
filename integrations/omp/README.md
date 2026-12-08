# vakhta omp Extension

This extension connects Oh My Pi (`omp`) to the `vakhta` CLI.
When you attach in write mode, local `omp` acquires the exclusive session driver lease, binds LLM requests through `vakhta llm-shim`, syncs image blobs through `/v1/cas`, and executes remote host tools through `vakhta mcp` over mTLS.
When you attach with `--ro`, `omp` mirrors the remote session read-only over SSE without acquiring a driver lease.

## Load the Extension

Pass the extension directory to `omp`:

```sh
omp --extension /path/to/vakhta-omp-extension
```

The extension reads `VAKHTA_SERVER_URL` and TLS variables from the environment.
If `VAKHTA_SERVER_URL` is unset, the extension loads `~/.local/share/vakhta-vm/client-pki/env.sh`.
Set `VAKHTA_ENV_FILE` to point to a different shell env file.
Set `VAKHTA_BIN` to override the `vakhta` executable path.
Set `VAKHTA_ATTACH_TOOLS=remote|local` or `[attach] default_tools` in `~/.config/vakhta/config.toml` to choose the default tool locality.

## Commands

| Command                                                                  | Action                                                      |
| ------------------------------------------------------------------------ | ----------------------------------------------------------- |
| `/vakhta`                                                                | Open a session picker or list sessions                      |
| `/vakhta sessions`                                                       | List all sessions grouped by classification                 |
| `/vakhta attach [id] [--tools remote\|local] [--force] [--ro]`           | Drive a session natively in `omp` (or observe with `--ro`)  |
| `/vakhta switch [id] [...]`                                              | Switch to another remote session                            |
| `/vakhta detach`                                                         | Checkpoint, release the driver lease, and restore local `omp` |
| `/vakhta tools <remote\|local>`                                          | Switch active tools between remote host MCP and local tools |
| `/vakhta new [--host <h>] [--pin] [--no-attach] [prompt...]`             | Create a session and attach                                 |
| `/vakhta steer [id] <prompt>`                                            | Send one steering prompt without attaching                  |
| `/vakhta status`                                                         | Show server URL, attachment state, and active driver lease  |
| `/vakhta runners`                                                        | List registered runners and heartbeat state                 |
| `/vakhta pin [id] <host> [--force]`                                      | Pin a session to a runner host                              |
| `/vakhta unpin [id]`                                                     | Remove a session host pin                                   |
| `/vakhta rm <id...>`                                                     | Remove one or more sessions                                 |
| `/vakhta watch-url [id]`                                                 | Mint an ephemeral browser watch URL                         |
| `/vakhta tab-requests [...]`                                             | List, approve, deny, or revoke tabnet requests              |

Shorthand commands `/vattach [id]` and `/vdetach` map to `/vakhta attach` and `/vakhta detach`.

## Attached Mode Behavior

1. Run `/vakhta attach <session-id>` or `/vattach`.
2. `omp` acquires the exclusive driver lease, hydrates referenced `blob:sha256:` objects from `/v1/cas` into `~/.omp/agent/blobs/`, and opens the session checkpoint via `ctx.switchSession`.
3. `vakhta llm-shim <session-id>` registers the session's brokered LLM providers and selects the session's preferred model.
4. When `--tools=remote` is active, `vakhta mcp <session-id>` discovers remote host tools (`host_exec`, `host_fs_*`, and aggregated MCP servers) and replaces active local tools with them.
5. Normal prompts, pasted images, and slash commands run natively in local `omp`.
6. After each turn (`agent_end`), `omp` uploads new blobs to `/v1/cas` and checkpoints the JSONL back to `vakhtad`.
7. Run `/vakhta tools local` or `/vakhta tools remote` to toggle tool locality live.
8. Run `/vakhta detach` to flush the final checkpoint, release the driver lease, restore local tools and model, and return to your previous local `omp` session.
