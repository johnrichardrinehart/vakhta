# vakhta

`vakhta` is a distributed control plane for agent sessions, shared CRDT memory, and capability brokering.

## Components

- `crates/vakhta-core`: Session fencing model, CRDT shared memory with Subjective Logic opinions, SPIFFE identity and short-lived TTL policy types, capability broker policy engine, and sticky classifier overrides.
- `crates/vakhta-storage`: PostgreSQL projection store with dual-config `tsvector` and `pgvector` `halfvec(384)` Hybrid Weighted RRF search (`migrations/001_init.sql`, `migrations/002_hybrid_rrf.sql`), pure-Rust AWS SigV4 multi-backend S3 CAS with failover and scrubbing, and crash-safe state snapshots.
- `crates/vakhta-control`: HTTP/JSON and Server-Sent Events (SSE) control-plane server (`vakhtad`) with Restate HTTP ingress awakeable callbacks, OpenBao PKI/SSH CA short-lived certificate minting, SPIFFE identity enforcement, and `ntfy` approval alerts.
- `crates/vakhta-cli`: Operator CLI (`vakhta`) for sessions, live attachment, steering, overrides, trust modes, approvals, shared memory, full-text digest search, and short-lived certificate requests.

## Architecture decisions

- [ADR 0001: Exclusive Driver Takeover and Native MCP-over-mTLS](docs/adr/0001-driver-takeover-and-mcp-over-mtls.md): Session driver handoff, session-bound LLM gateway, canonical CAS blobs, and why `vakhta` selects dynamic MCP `tools/list` over opaque mTLS stream/exec.
- [Specification: Driver Takeover, Session-Bound LLM Shim, and Native MCP-over-mTLS](docs/specs/driver-takeover-and-mcp-over-mtls.md): Wire contracts, control-plane state, runner MCP server, CAS blob syncing, and harness integration phases.

## Build and verify

Enter the development shell (includes PostgreSQL 19 with `pgvector` and OpenBao) or run Nix checks directly:

```console
nix develop
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
nix fmt --builders ''
nix flake check --builders ''
```

To run a local Restate server outside the default free dev shell, use `NIXPKGS_ALLOW_UNFREE=1 nix shell --impure nixpkgs#restate`.

## Run the control plane

Start `vakhtad`:

```console
VAKHTA_BIND_ADDR=127.0.0.1:8080 VAKHTA_DATA_DIR=.vakhta-data cargo run -p vakhta-control
```

Optional environment variables wire live backends:

- `VAKHTA_DATABASE_URL`: PostgreSQL DSN for projections and Hybrid Weighted RRF search.
- `VAKHTA_RESTATE_INGRESS_URL`: Restate HTTP ingress base URL for awakeables and delayed timers.
- `VAKHTA_OPENBAO_ADDR`: OpenBao base URL for short-lived PKI and SSH certificate signing.
- `VAKHTA_REQUIRE_SPIFFE_AUTH`: Set to `true` to require `X-SPIFFE-ID` on capability and certificate requests.
- `VAKHTA_NTFY_URL`: `ntfy` HTTP topic URL for approval notifications.

Use `vakhta` to operate sessions and credentials:

```console
vakhta sessions
vakhta attach <session-id> --read-only
vakhta steer <session-id> "run integration tests"
vakhta search "MultiBackendCas::tombstone_and_scrub"
vakhta trust host untrusted --target host-a
vakhta approve <approval-id>
vakhta cert-sign --spiffe-id spiffe://vakhta.internal/host/host-a/session/sess-1 --ttl-secs 300
vakhta memory query "failover"
```
