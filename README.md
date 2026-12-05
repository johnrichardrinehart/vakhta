# c2-fabric

`c2-fabric` is a distributed control plane for agent sessions, shared CRDT memory, and capability brokering.

## Components

- `crates/c2-core`: Session fencing model, CRDT shared memory with Subjective Logic opinions, OpenBao capability broker policy engine, and sticky classifier overrides.
- `crates/c2-storage`: Authoritative Tiny Postgres schema (`migrations/001_init.sql`), multi-backend SHA-256 content-addressed storage with read failover and scrubbing, and crash-safe state snapshots.
- `crates/c2-control`: HTTP/JSON and Server-Sent Events (SSE) control-plane server (`c2-controld`) with Restate-compatible awakeables and `ntfy` approval notifications.
- `crates/c2-cli`: Operator CLI (`c2ctl`) for sessions, live attachment, steering, overrides, trust modes, approvals, and shared memory.

## Build and verify

Enter the development shell or run Nix checks directly:

```console
nix develop
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
nix fmt
nix flake check --builders ''
```

## Run the control plane

Start `c2-controld`:

```console
C2_BIND_ADDR=127.0.0.1:8080 C2_DATA_DIR=.c2-data cargo run -p c2-control
```

Set `C2_NTFY_URL` to send approval notifications to an `ntfy` HTTP topic.

Use `c2ctl` to inspect and steer sessions:

```console
c2ctl sessions
c2ctl attach <session-id> --read-only
c2ctl steer <session-id> "run integration tests"
c2ctl trust host untrusted --target host-a
c2ctl approve <approval-id>
c2ctl memory query "failover"
```
