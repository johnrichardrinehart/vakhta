# vakhta omp Extension

This extension connects Oh My Pi (`omp`) to the `vakhta` CLI.
You can attach to a remote `vakhta` session inside `omp`, drive it from the normal `omp` prompt, detach cleanly, and switch to another session.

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
| `/vakhta attach [id] [--ro] [--all] [--since <seq>]`         | Attach `omp` to a session                            |
| `/vakhta switch [id] [--ro]`                                 | Detach the current session and attach another        |
| `/vakhta detach`                                             | Detach and restore the local `omp` agent prompt      |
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
2. `omp` opens a live `vakhta attach --read-only --json` stream and shows streaming thinking, tool calls, tool results, and assistant text in a live widget above the editor.
3. Durable deltas appear as transcript cards without triggering the local `omp` model.
4. Type any normal prompt to forward it to `vakhta steer <session-id>`.
5. Slash commands (`/vakhta detach`, `/vakhta switch <other-id>`, `/quit`) stay local.
6. Run `/vakhta detach` to stop the stream and resume normal local `omp` conversation.
