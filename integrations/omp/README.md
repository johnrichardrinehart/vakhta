# vakhta omp Extension

This extension connects Oh My Pi (`omp`) to the `vakhta` CLI.
When you attach to a `vakhta` session, the extension mirrors the full remote session history into a native `omp` session view (native user messages, assistant responses, and tool calls), streams live activity above the editor while a turn runs, and restores your previous local `omp` session when you detach.

## Load the Extension

Pass the extension directory to `omp`:

```sh
omp --extension /path/to/vakhta-omp-extension
```

The extension reads `VAKHTA_SERVER_URL` and TLS variables from the environment.
If `VAKHTA_SERVER_URL` is unset, the extension loads `~/.local/share/vakhta-vm/client-pki/env.sh` automatically.
Set `VAKHTA_ENV_FILE` to point to a different shell env file.
Set `VAKHTA_BIN` to override the `vakhta` executable path.

## Commands

| Command                                                      | Action                                               |
| ------------------------------------------------------------ | ---------------------------------------------------- |
| `/vakhta`                                                    | Open a session picker (interactive) or list sessions |
| `/vakhta sessions`                                           | List all sessions grouped by classification          |
| `/vakhta attach [id] [--ro] [--since <seq>]`                 | Attach `omp` natively to a session                   |
| `/vakhta switch [id] [--ro]`                                 | Switch native view to another remote session         |
| `/vakhta detach`                                             | Detach and restore your previous local `omp` session |
| `/vakhta new [--host <h>] [--pin] [--no-attach] [prompt...]` | Create a session and attach                          |
| `/vakhta steer [id] <prompt>`                                | Send one steering prompt without attaching           |
| `/vakhta status`                                             | Show server URL and current attachment state         |
| `/vakhta runners`                                            | List registered runners and heartbeat state          |
| `/vakhta pin [id] <host> [--force]`                          | Pin a session to a runner host                       |
| `/vakhta unpin [id]`                                         | Remove a session host pin                            |
| `/vakhta rm <id...>`                                         | Remove one or more sessions                          |
| `/vakhta watch-url [id]`                                     | Mint an ephemeral browser watch URL                  |
| `/vakhta tab-requests [...]`                                 | List, approve, deny, or revoke tabnet requests       |

Shorthand commands `/vattach [id]` and `/vdetach` map to `/vakhta attach` and `/vakhta detach`.

## Attached Mode Behavior

1. Run `/vakhta attach <session-id>` or `/vattach`.
2. `omp` remembers your current local session file, writes a native `omp` v3 session mirror from the full `vakhta` session history, and switches into it via `ctx.switchSession`.
3. `vakhta attach --read-only --json` hydrates full CAS turn outputs and streams live thinking, tool calls, tool results, and assistant text in a transient above-editor widget while a turn is active.
4. Completed prompts and responses refresh straight into the native `omp` transcript while preserving any draft text in the editor.
5. Type any normal prompt to forward it to `vakhta steer <session-id>`. Slash commands stay local.
6. Run `/vakhta switch <other-id>` to jump to another session, or `/vakhta detach` to stop the stream and snap back to your previous local `omp` session.
