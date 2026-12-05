# vakhta

`vakhta` is a distributed control plane for agent sessions, shared CRDT memory, and capability brokering.

## Components

- `crates/vakhta-core`: Session fencing model, CRDT shared memory with Subjective Logic opinions, OpenBao capability broker policy engine, and sticky classifier overrides.
- `crates/vakhta-storage`: Authoritative Tiny Postgres schema (`migrations/001_init.sql`), multi-backend SHA-256 content-addressed storage with read failover and scrubbing, and crash-safe state snapshots.
- `crates/vakhta-control`: HTTP/JSON and Server-Sent Events (SSE) control-plane server (`vakhtad`) with Restate-compatible awakeables and `ntfy` approval notifications.
- `crates/vakhta-cli`: Operator CLI (`vakhta`) for sessions, live attachment, steering, overrides, trust modes, approvals, and shared memory.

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

Start `vakhtad`:

```console
VAKHTA_BIND_ADDR=127.0.0.1:8080 VAKHTA_DATA_DIR=.vakhta-data cargo run -p vakhta-control
```

Set `VAKHTA_NTFY_URL` to send approval notifications to an `ntfy` HTTP topic.

Use `vakhta` to inspect and steer sessions:

```console
vakhta sessions
vakhta attach <session-id> --read-only
vakhta steer <session-id> "run integration tests"
vakhta trust host untrusted --target host-a
vakhta approve <approval-id>
vakhta memory query "failover"
```
