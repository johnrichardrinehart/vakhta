mod llm_cli;
mod omp_pty;
mod raw_tty;
mod tpm_auth;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{IsTerminal, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{Args, Parser, Subcommand, ValueEnum};
use reqwest::Method;
use rustls::crypto::aws_lc_rs;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use vakhta_client::{
    CONNECT_TIMEOUT, CliError, ClientConnectionConfig, LlmLoopbackShim, SseLineReader,
    VakhtaClient, build_auth_headers, consume_sse_lines, error_chain, fetch_public_routes,
    get_raw_bytes_with_headers, post_raw_bytes_with_headers, send_json_request_with_headers,
};
use vakhta_core::broker::{TrustMode, TrustScope};
use vakhta_core::classifier::SessionClassification;
use vakhta_core::cloud::{AttestationReport, AttestationTech, CloudProviderKind};
use vakhta_core::compute::ConfidentialityLevel;
use vakhta_core::escalation::EscalationTier;
use vakhta_core::identity::{HardwareKeyKind, SpiffeIdentity};
use vakhta_core::memory::{FeedbackKind, Provenance, Scope};
use vakhta_core::now_ms;
use vakhta_core::pubsub::TopicMessage;
use vakhta_core::session::{
    DeltaKind, HostId, SemanticDelta, SessionId, SessionStreamChunk, StreamChunkKind,
};
use vakhta_core::stepup::{StepUpAction, StepUpVerificationMethod};

const CLI_VERSION: &str = match option_env!("VAKHTA_BUILD_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};

#[derive(Debug, Parser)]
#[command(
    name = "vakhta",
    version = CLI_VERSION,
    about = "Controller CLI for the vakhta control plane"
)]
struct Cli {
    /// Base HTTP or HTTPS URL of the vakhta control plane (falls back to `~/.config/vakhta/config.toml`).
    #[arg(long, global = true, env = "VAKHTA_SERVER_URL")]
    server: Option<String>,

    /// Path to a PEM CA certificate bundle trusted for HTTPS connections.
    #[arg(long, global = true, env = "VAKHTA_TLS_CA")]
    tls_ca: Option<PathBuf>,

    /// Path to a PEM client certificate chain presented for mTLS authentication.
    #[arg(long, global = true, env = "VAKHTA_TLS_CERT")]
    tls_cert: Option<PathBuf>,

    /// Path to a PEM client private key paired with `--tls-cert`.
    #[arg(long, global = true, env = "VAKHTA_TLS_KEY")]
    tls_key: Option<PathBuf>,

    /// Force a fresh TPM 2.0 challenge-response signature instead of reusing a RAM-cached cert.
    #[arg(long, global = true, env = "VAKHTA_FRESH_TPM")]
    fresh_tpm: bool,

    /// Optional SPIFFE identity URI attached via `X-SPIFFE-ID`.
    #[arg(long, global = true, env = "VAKHTA_SPIFFE_ID")]
    spiffe_id: Option<String>,

    /// Optional short-lived step-up grant token attached via `X-Step-Up-Token`.
    #[arg(long, global = true, env = "VAKHTA_STEP_UP_TOKEN")]
    step_up_token: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Create a new host-agnostic or pinned session on the control plane.
    New(NewSessionArgs),

    /// Remove one or more sessions from the control plane and PostgreSQL projection.
    Rm {
        /// Session identifiers to delete.
        #[arg(required = true)]
        ids: Vec<String>,
        /// Output raw JSON responses instead of plain confirmation lines.
        #[arg(long)]
        json: bool,
    },

    /// Pin a session to a specific runner host (with optional forced migration).
    Pin {
        /// Session identifier.
        id: String,
        /// Target runner host identifier.
        host: String,
        /// Force-migrate an active session from its current host onto the target host.
        #[arg(long)]
        force: bool,
        /// Optional audit reason recorded on the pin or forced migration delta.
        #[arg(long)]
        reason: Option<String>,
        /// Output raw JSON response instead of a plain summary line.
        #[arg(long)]
        json: bool,
    },

    /// Remove a host pin so a session may float across eligible runners again.
    Unpin {
        /// Session identifier.
        id: String,
        /// Output raw JSON response instead of a plain summary line.
        #[arg(long)]
        json: bool,
    },

    /// List sessions grouped by classification group and facet.
    Sessions {
        /// Filter sessions by a user-assigned tag.
        #[arg(long)]
        tag: Option<String>,
        /// Output raw JSON instead of grouped human-readable text.
        #[arg(long)]
        json: bool,
    },

    /// Add, remove, or replace arbitrary tags on a session (triggers default tag-share rules).
    Tag {
        /// Session identifier.
        id: String,
        /// Tag(s) to add (repeatable).
        #[arg(long = "add")]
        add: Vec<String>,
        /// Tag(s) to remove (repeatable).
        #[arg(long = "remove")]
        remove: Vec<String>,
        /// Replace all tags on the session with this set (comma-separated or repeatable).
        #[arg(long = "set", value_delimiter = ',')]
        set: Option<Vec<String>>,
        /// Output raw JSON response.
        #[arg(long)]
        json: bool,
    },

    /// Manage session shares and tag-based default sharing rules.
    Share {
        #[command(subcommand)]
        action: ShareCommands,
    },

    /// List registered execution runners and heartbeat status.
    Runners {
        /// Output raw JSON instead of human-readable runner status.
        #[arg(long)]
        json: bool,
    },

    /// Log into an LLM provider plugin (or add an overflow account) and select available models.
    Login(llm_cli::LoginArgs),

    /// Manage dynamic LLM provider plugins, credentials, model selections, and budgets.
    Llm {
        #[command(subcommand)]
        action: llm_cli::LlmCommands,
    },

    /// List brokered LLM routes and available models advertised by vakhtad.
    LlmRoutes {
        /// Output raw JSON instead of human-readable route and model listings.
        #[arg(long)]
        json: bool,
    },

    /// Inspect per-provider and per-model LLM budgets, pricing, and usage totals.
    LlmBudgets {
        /// Output raw JSON instead of human-readable budget tables.
        #[arg(long)]
        json: bool,
    },

    /// Attach to a session SSE event stream or live raw PTY.
    Attach {
        /// Session identifier.
        id: String,
        /// Observe events without sending interactive steering prompts or PTY input.
        #[arg(long)]
        read_only: bool,
        /// Catch up from deltas strictly after this sequence number.
        #[arg(long, default_value_t = 0)]
        since_seq: u64,
        /// Operator name recorded on interactive steering intents.
        #[arg(long, default_value = "operator")]
        by: String,
        /// Attach to a live raw PTY proxied through `vakhtad` and `vakhta-runner`.
        #[arg(long)]
        pty: bool,
        /// Optional shell command executed inside the PTY (`--pty` mode).
        #[arg(long)]
        cmd: Option<String>,
        /// Initial PTY rows (`--pty` mode; auto-detected from terminal or 24).
        #[arg(long)]
        rows: Option<u16>,
        /// Initial PTY columns (`--pty` mode; auto-detected from terminal or 80).
        #[arg(long)]
        cols: Option<u16>,
        /// Show compact single-line turn summaries instead of fetching full CAS turn output.
        #[arg(long)]
        summary_only: bool,
        /// Output structured newline-delimited JSON (NDJSON) events instead of human-readable text.
        #[arg(long)]
        json: bool,
    },

    /// Mint a one-click ephemeral browser monitoring URL (tabnet) via vakhta-relay.
    WatchUrl {
        /// Optional session identifier to scope the ephemeral view-only link to.
        session_id: Option<String>,
        /// Ticket lifetime in seconds (1..=900, default 600).
        #[arg(long, default_value_t = 600)]
        ttl: u64,
        /// Optional guest SPIFFE ID (defaults to `spiffe://vakhta.internal/guest/watch-<ts>`).
        #[arg(long)]
        guest_id: Option<String>,
        /// Base URL of vakhta-relay (env `VAKHTA_RELAY_URL`, default `http://127.0.0.1:8444`).
        #[arg(
            long,
            env = "VAKHTA_RELAY_URL",
            default_value = "http://127.0.0.1:8444"
        )]
        relay: String,
        /// Relay invite secret (env `VAKHTA_RELAY_INVITE_SECRET`).
        #[arg(long, env = "VAKHTA_RELAY_INVITE_SECRET")]
        invite_secret: Option<String>,
        /// Path to a file containing the relay invite secret (env `VAKHTA_RELAY_INVITE_SECRET_FILE`).
        #[arg(long, env = "VAKHTA_RELAY_INVITE_SECRET_FILE")]
        invite_secret_file: Option<PathBuf>,
        /// Output full JSON onboarding response instead of the URL summary.
        #[arg(long)]
        json: bool,
    },

    /// List, approve, deny, or revoke public tabnet browser shell access requests.
    TabRequests {
        #[command(subcommand)]
        action: TabRequestCommands,
    },

    /// Configure and inspect local TPM 2.0 hardware-backed CLI authentication.
    Auth {
        #[command(subcommand)]
        action: AuthCommands,
    },

    /// List, enroll, and revoke hardware-backed authentication devices (TPM 2.0, Android StrongBox/TEE, PIV).
    Devices {
        #[command(subcommand)]
        action: DeviceCommands,
    },

    /// Send an idempotent steering prompt to a session.
    Steer {
        /// Session identifier.
        id: String,
        /// Prompt text.
        prompt: String,
        /// Explicit idempotency key (defaults to generated timestamp key).
        #[arg(long)]
        request_id: Option<String>,
        /// Operator name recorded with the intent.
        #[arg(long, default_value = "operator")]
        by: String,
    },

    /// Apply sticky human classifier overrides to a session.
    Override(OverrideArgs),

    /// Set capability broker trust mode at global, host, or session scope.
    Trust {
        #[arg(value_enum)]
        scope: CliTrustScope,
        #[arg(value_enum)]
        mode: CliTrustMode,
        /// Host ID or session ID required for host/session scopes.
        #[arg(long)]
        target: Option<String>,
    },

    /// Approve a pending capability approval request.
    Approve {
        /// Approval request ID (for example `apr-000001`).
        req_id: String,
        #[arg(long, default_value = "operator")]
        by: String,
    },

    /// Reject a pending capability approval request.
    Reject {
        /// Approval request ID (for example `apr-000001`).
        req_id: String,
        #[arg(long, default_value = "operator")]
        by: String,
        #[arg(long)]
        reason: Option<String>,
    },

    /// Inspect and mutate CRDT shared memory.
    Memory {
        #[command(subcommand)]
        action: MemoryCommands,
    },

    /// Request a short-lived X.509 or SSH certificate from OpenBao via vakhtad.
    CertSign(CertSignArgs),

    /// Search session turn digests via dual-config PostgreSQL full-text search.
    Search(SearchArgs),

    /// Manage guest step-up authentication challenges and grants.
    Stepup {
        #[command(subcommand)]
        action: StepUpCommands,
    },

    /// Inspect compute fabric hosts and schedule workloads.
    Compute {
        #[command(subcommand)]
        action: ComputeCommands,
    },

    /// Submit allowlisted remote Nix builds through the nixbuild.net capability provider.
    Nixbuild {
        #[command(subcommand)]
        action: NixbuildCommands,
    },

    /// Provision, attest, list, and tear down ephemeral multi-cloud instances.
    Cloud {
        #[command(subcommand)]
        action: CloudCommands,
    },

    /// Publish, read, and subscribe to provenance-tagged cross-agent topics.
    Pubsub {
        #[command(subcommand)]
        action: PubSubCommands,
    },

    /// Advance a pending approval along the 3-tier escalation ladder or default-deny timeout.
    Escalate {
        /// Approval request ID (for example `apr-000001`).
        req_id: String,
        /// Target escalation stage (`tier2`, `tier3`, or `timeout`).
        #[arg(long, value_enum)]
        tier: CliEscalationTier,
    },

    /// Acquire, heartbeat, checkpoint, or release an exclusive external session driver lease.
    Driver {
        #[command(subcommand)]
        action: DriverCommands,
    },

    /// Upload or download raw content-addressed blobs (`/v1/cas`).
    Cas {
        #[command(subcommand)]
        action: CasCommands,
    },

    /// Start a local session-bound LLM loopback proxy forwarding to vakhtad's LLM gateway.
    LlmShim {
        /// Session identifier bound to this loopback shim.
        id: String,
        /// Local bind address (defaults to ephemeral `127.0.0.1:0`).
        #[arg(long, default_value = "127.0.0.1:0")]
        bind: String,
        /// Output readiness info as a single JSON line on stdout.
        #[arg(long)]
        json: bool,
    },

    /// Bridge stdio MCP JSON-RPC 2.0 messages to a session's remote host over mTLS.
    Mcp {
        /// Session identifier whose remote runner serves MCP tools.
        id: String,
    },

    /// Internal helper: host a pre-warmed `omp` process on a local PTY Unix socket.
    #[command(name = "_omp-hold", hide = true)]
    OmpHold {
        /// Unix socket path to listen on.
        #[arg(long, default_value = "/run/vakhta-warm/omp.sock")]
        socket: PathBuf,
        /// Optional PID file recording the spawned `omp` child PID.
        #[arg(long)]
        pid_file: Option<PathBuf>,
        /// Initial PTY column count.
        #[arg(long, default_value_t = 100)]
        cols: u16,
        /// Initial PTY row count.
        #[arg(long, default_value_t = 30)]
        rows: u16,
        /// Command and arguments to spawn on the PTY.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },

    /// Internal helper: attach the current terminal to a pre-warmed `_omp-hold` Unix socket.
    #[command(name = "_omp-attach", hide = true)]
    OmpAttach {
        /// Unix socket path created by `_omp-hold`.
        #[arg(long, default_value = "/run/vakhta-warm/omp.sock")]
        socket: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliToolLocality {
    Remote,
    Local,
}

impl CliToolLocality {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Remote => "remote",
            Self::Local => "local",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "remote" => Some(Self::Remote),
            "local" => Some(Self::Local),
            _ => None,
        }
    }
}

fn parse_attach_default_tools_toml(contents: &str) -> Option<CliToolLocality> {
    let mut in_attach_section = false;
    for raw_line in contents.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = line[1..line.len() - 1].trim();
            in_attach_section = section == "attach";
            continue;
        }
        if !in_attach_section {
            continue;
        }
        if let Some((key, val)) = line.split_once('=') {
            if key.trim() == "default_tools" {
                let unquoted = val.trim().trim_matches('"').trim_matches('\'');
                return CliToolLocality::parse(unquoted);
            }
        }
    }
    None
}

fn resolve_default_tool_locality() -> CliToolLocality {
    if let Ok(env_val) = std::env::var("VAKHTA_ATTACH_TOOLS") {
        if let Some(parsed) = CliToolLocality::parse(&env_val) {
            return parsed;
        }
    }
    let config_path = tpm_auth::default_config_path();
    if let Ok(contents) = fs::read_to_string(config_path) {
        if let Some(parsed) = parse_attach_default_tools_toml(&contents) {
            return parsed;
        }
    }
    CliToolLocality::Remote
}

#[derive(Debug, Subcommand)]
enum DriverCommands {
    /// Acquire the exclusive driver lease for a session (drains in-flight remote turn unless --force).
    Acquire {
        /// Session identifier.
        id: String,
        /// Unique driver identifier (defaults to `cli-<hostname>-<pid>`).
        #[arg(long)]
        driver_id: Option<String>,
        /// Tool execution locality (`remote` or `local`). Defaults to `VAKHTA_ATTACH_TOOLS`, `~/.config/vakhta/config.toml` (`attach.default_tools`), or `remote`.
        #[arg(long, value_enum)]
        tools: Option<CliToolLocality>,
        /// Driver lease TTL in seconds.
        #[arg(long, default_value_t = 30)]
        ttl_secs: u64,
        /// Maximum seconds to wait for an in-flight remote turn to drain.
        #[arg(long, default_value_t = 15)]
        drain_timeout_secs: u64,
        /// Immediately interrupt an in-flight remote turn or steal an existing lease.
        #[arg(long)]
        force: bool,
        /// Output raw JSON response.
        #[arg(long)]
        json: bool,
    },
    /// Extend an active driver lease.
    Heartbeat {
        /// Session identifier.
        id: String,
        /// Active driver identifier.
        #[arg(long)]
        driver_id: String,
        /// Active lease fencing epoch.
        #[arg(long)]
        epoch: u64,
        /// Optional updated lease TTL in seconds.
        #[arg(long)]
        ttl_secs: Option<u64>,
        /// Optional updated tool execution locality.
        #[arg(long, value_enum)]
        tools: Option<CliToolLocality>,
        /// Output compact JSON response (always JSON).
        #[arg(long)]
        json: bool,
    },
    /// Sync a session JSONL checkpoint and optional turn summary while holding the driver lease.
    Checkpoint {
        /// Session identifier.
        id: String,
        /// Active driver identifier.
        #[arg(long)]
        driver_id: String,
        /// Active lease fencing epoch.
        #[arg(long)]
        epoch: u64,
        /// Path to the JSONL session file to upload into CAS.
        #[arg(long)]
        checkpoint_file: Option<PathBuf>,
        /// Optional turn summary emitted as a `turn_digest` delta.
        #[arg(long)]
        summary: Option<String>,
        /// Optional active model identifier recorded on the session.
        #[arg(long)]
        model: Option<String>,
        /// Output compact JSON response (always JSON).
        #[arg(long)]
        json: bool,
    },
    /// Release an active driver lease and return control to the assigned runner.
    Release {
        /// Session identifier.
        id: String,
        /// Active driver identifier.
        #[arg(long)]
        driver_id: String,
        /// Active lease fencing epoch.
        #[arg(long)]
        epoch: u64,
        /// Optional final JSONL checkpoint file to upload before releasing.
        #[arg(long)]
        checkpoint_file: Option<PathBuf>,
        /// Optional release summary.
        #[arg(long)]
        summary: Option<String>,
        /// Automatically restack and continue an interrupted turn on an eligible runner host.
        #[arg(long)]
        resume_on_runner: bool,
        /// Optional explicit continuation prompt when `--resume-on-runner` is set.
        #[arg(long)]
        continuation_prompt: Option<String>,
        /// Output compact JSON response (always JSON).
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ShareCommands {
    /// Share a specific session with another SPIFFE principal.
    Add {
        /// Session identifier.
        session_id: String,
        /// Grantee SPIFFE ID (e.g. `spiffe://vakhta.internal/human/alice`).
        grantee_spiffe_id: String,
        /// Share mode (`read_only` or `collaborative`).
        #[arg(long, default_value = "read_only")]
        mode: String,
        /// Billing mode for collaborative shares (`marginal_split`, `entire_session_split`, `per_turn_actor`).
        #[arg(long)]
        billing_mode: Option<String>,
        /// Grantee cost percentage (`0..=100`, collaborative shares).
        #[arg(long, default_value_t = 0)]
        cost_pct: u8,
        /// Output raw JSON response.
        #[arg(long)]
        json: bool,
    },
    /// List active and historical shares on a session.
    List {
        /// Session identifier.
        session_id: String,
        /// Output raw JSON response.
        #[arg(long)]
        json: bool,
    },
    /// Manage default sharing rules triggered automatically by session tags.
    TagRule {
        #[command(subcommand)]
        action: TagShareRuleCommands,
    },
}

#[derive(Debug, Subcommand)]
enum TagShareRuleCommands {
    /// Create or update a default sharing rule for sessions tagged with `<tag>`.
    Add {
        /// Session tag name (e.g. `foo` or `bar`).
        tag: String,
        /// Grantee SPIFFE ID (e.g. `spiffe://vakhta.internal/human/alice`).
        grantee_spiffe_id: String,
        /// Share mode (`read_only` or `collaborative`).
        #[arg(long, default_value = "read_only")]
        mode: String,
        /// Billing mode for collaborative rules (`marginal_split`, `entire_session_split`, `per_turn_actor`).
        #[arg(long)]
        billing_mode: Option<String>,
        /// Grantee cost percentage (`0..=100`; `0` auto-activates collaborative shares).
        #[arg(long, default_value_t = 0)]
        cost_pct: u8,
        /// Do not backfill existing sessions already carrying this tag.
        #[arg(long)]
        no_apply_existing: bool,
        /// Output raw JSON response.
        #[arg(long)]
        json: bool,
    },
    /// List your tag-based default sharing rules.
    List {
        /// Output raw JSON response.
        #[arg(long)]
        json: bool,
    },
    /// Delete a tag-based default sharing rule by rule ID.
    Rm {
        /// Tag share rule identifier.
        rule_id: String,
        /// Output raw JSON response.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum CasCommands {
    /// Upload a file into vakhta CAS and print its SHA-256 digest and `blob:sha256:` ref.
    Put {
        /// Local file path to upload.
        file: PathBuf,
        /// Output raw JSON response.
        #[arg(long)]
        json: bool,
    },
    /// Fetch a CAS blob by 64-hex digest (or `blob:sha256:<hex>`) to stdout or `--out <file>`.
    Get {
        /// 64-hex SHA-256 digest or `blob:sha256:<hex>` reference.
        digest: String,
        /// Optional destination file path (writes to stdout if omitted).
        #[arg(short = 'o', long = "out", alias = "output")]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum TabRequestCommands {
    /// List pending and active tabnet access requests with SAS verification codes.
    List {
        /// Output raw JSON instead of a human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Approve a pending tabnet access request (with optional scope/privilege narrowing).
    Approve {
        /// Request identifier (for example `tab-000001`).
        id: String,
        /// Force read-only privileges regardless of what the visitor requested.
        #[arg(long)]
        read_only: bool,
        /// Explicitly allowlist specific privilege names (repeatable).
        #[arg(long = "allow")]
        narrow_permissions: Vec<String>,
        /// Explicitly withhold specific privilege names (repeatable).
        #[arg(long = "deny-perm")]
        deny_permissions: Vec<String>,
        /// Restrict access to specific session IDs (repeatable).
        #[arg(long = "session")]
        session_ids: Vec<String>,
        /// Override approved lifetime in seconds (60..=3600).
        #[arg(long)]
        ttl: Option<u64>,
        /// Override WebSocket reconnect grace period in seconds (0..=300).
        #[arg(long)]
        grace: Option<u64>,
        /// Also enroll the requester's attached hardware key (for example Android StrongBox/TEE).
        #[arg(long)]
        enroll_device: bool,
        /// Optional custom label for the enrolled hardware device.
        #[arg(long)]
        enroll_label: Option<String>,
        /// Optional max certificate/grant TTL in seconds for the enrolled hardware device.
        #[arg(long)]
        enroll_max_cert_ttl_secs: Option<u64>,
        /// Output raw JSON response.
        #[arg(long)]
        json: bool,
    },
    /// Deny a pending tabnet access request.
    Deny {
        /// Request identifier.
        id: String,
        /// Optional reason shown to the requester.
        #[arg(long)]
        reason: Option<String>,
        /// Output raw JSON response.
        #[arg(long)]
        json: bool,
    },
    /// Immediately revoke an approved tabnet grant and terminate its sandboxed shell.
    Revoke {
        /// Request identifier.
        id: String,
        /// Optional audit reason.
        #[arg(long)]
        reason: Option<String>,
        /// Output raw JSON response.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AuthCommands {
    /// Generate a non-exportable TPM 2.0 ECDSA key, enroll it with vakhtad, and write `~/.config/vakhta/config.toml`.
    InitTpm {
        /// Human-readable device label (defaults to `<hostname>-tpm2`).
        #[arg(long)]
        label: Option<String>,
        /// Lifetime in seconds for ephemeral mTLS certs minted via TPM challenge (default 900).
        #[arg(long, default_value_t = tpm_auth::DEFAULT_TPM_CERT_TTL_SECS)]
        cert_ttl_secs: u64,
        /// RAM cache duration in seconds (`0` forces a live TPM 2.0 signature on every command).
        #[arg(long, default_value_t = tpm_auth::DEFAULT_TPM_CACHE_TTL_SECS)]
        cache_ttl_secs: u64,
        /// Optional explicit TCTI string (defaults to `device:/dev/tpmrm0`).
        #[arg(long)]
        tcti: Option<String>,
        /// Bind the TPM 2.0 signing key to a hardware `PolicyPCR` selection (for example `sha256:7`).
        #[arg(long)]
        pcr_list: Option<String>,
        /// Write system-wide config and wrapped TPM key blobs under `/etc/xdg/vakhta/` so any local user with TPM access can authenticate.
        #[arg(long)]
        system: bool,
        /// Regenerate the local TPM 2.0 sealed key even if one already exists.
        #[arg(long)]
        force: bool,
        /// Output raw JSON response.
        #[arg(long)]
        json: bool,
    },
    /// Force a fresh TPM 2.0 challenge-response and mint a new ephemeral mTLS certificate into RAM.
    Refresh {
        /// Output raw JSON response.
        #[arg(long)]
        json: bool,
    },
    /// Show active CLI config, TPM 2.0 device status, and RAM certificate cache TTL.
    Status {
        /// Output raw JSON response.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum DeviceCommands {
    /// List enrolled hardware authentication devices owned by the caller.
    List {
        /// Output raw JSON response.
        #[arg(long)]
        json: bool,
    },
    /// Enroll a hardware device public key (PEM SubjectPublicKeyInfo) for challenge-response auth.
    Enroll {
        /// Human-readable device label (for example `framie-tpm2` or `pixel-9`).
        #[arg(long)]
        label: String,
        /// Hardware key backing (`tpm2`, `android_strongbox`, `android_tee`, `fido2_piv`).
        #[arg(long)]
        key_kind: String,
        /// Path to a PEM-encoded ECDSA public key (`-----BEGIN PUBLIC KEY-----`).
        #[arg(long)]
        public_key_file: PathBuf,
        /// Default tabnet permissions granted to this device (repeatable).
        #[arg(long = "perm")]
        permissions: Vec<String>,
        /// Maximum short-lived cert/grant TTL in seconds (60..=86400).
        #[arg(long)]
        max_cert_ttl_secs: Option<u64>,
        /// Output raw JSON response.
        #[arg(long)]
        json: bool,
    },
    /// Update an enrolled hardware device's allowed default permissions (ceiling).
    SetPermissions {
        /// Enrolled device identifier (for example `dev-android_strongbox-...`).
        device_id: String,
        /// Replace the device's permission ceiling with these permissions (repeatable).
        #[arg(long = "perm")]
        permissions: Vec<String>,
        /// Merge/add permissions into the existing ceiling instead of replacing it.
        #[arg(long)]
        add: bool,
        /// Clear the static ceiling so the device defers to the owner's live Cedar policy.
        #[arg(long, conflicts_with_all = ["permissions", "add"])]
        unrestricted: bool,
        /// Output raw JSON response.
        #[arg(long)]
        json: bool,
    },
    /// Revoke an enrolled hardware authentication device by its `device_id`.
    Revoke {
        /// Enrolled device identifier (for example `dev-tpm2-...`).
        device_id: String,
        /// Output raw JSON response.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
struct NewSessionArgs {
    /// Optional initial prompt sent to the session.
    prompt: Vec<String>,
    /// Explicit session identifier (auto-generated by vakhtad if omitted).
    #[arg(long)]
    id: Option<String>,
    /// Optional initial runner host (omitted by default so the session floats in the runner pool).
    #[arg(long)]
    host: Option<String>,
    /// Pin the new session to `--host` so it never floats or fails over to another host.
    #[arg(long, requires = "host")]
    pin: bool,
    /// Optional initial classification group.
    #[arg(long)]
    group: Option<String>,
    /// Optional initial classification facet.
    #[arg(long)]
    facet: Option<String>,
    /// Arbitrary session tag(s) to assign on creation (repeatable).
    #[arg(long = "tag")]
    tags: Vec<String>,
    /// Attach to the SSE event stream immediately after creation.
    #[arg(long, conflicts_with = "pty")]
    attach: bool,
    /// Attach to a live raw PTY immediately after creation.
    #[arg(long, conflicts_with = "attach")]
    pty: bool,
    /// Acquire an exclusive driver lease immediately after creation over the same mTLS connection.
    #[arg(long)]
    driver_id: Option<String>,
    /// Tool locality for `--driver-id` (`remote` or `local`).
    #[arg(long, default_value = "remote", requires = "driver_id")]
    driver_tools: String,
    /// Driver lease TTL in seconds for `--driver-id`.
    #[arg(long, default_value_t = 30, requires = "driver_id")]
    driver_ttl_secs: u64,
    /// Output raw JSON instead of a human-readable summary.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliStepUpAction {
    Steer,
    Approve,
    Trust,
    Scrub,
    Archive,
    ProvisionCloud,
    TeardownCloud,
    Any,
}

impl From<CliStepUpAction> for StepUpAction {
    fn from(value: CliStepUpAction) -> Self {
        match value {
            CliStepUpAction::Steer => Self::SteerSession,
            CliStepUpAction::Approve => Self::ResolveApproval,
            CliStepUpAction::Trust => Self::SetTrustMode,
            CliStepUpAction::Scrub => Self::ScrubMemory,
            CliStepUpAction::Archive => Self::ReadDeepArchive,
            CliStepUpAction::ProvisionCloud => Self::ProvisionCloud,
            CliStepUpAction::TeardownCloud => Self::TeardownCloud,
            CliStepUpAction::Any => Self::AnyPrivileged,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliStepUpMethod {
    SecondDevice,
    Fido2,
    Piv,
}

impl From<CliStepUpMethod> for StepUpVerificationMethod {
    fn from(value: CliStepUpMethod) -> Self {
        match value {
            CliStepUpMethod::SecondDevice => Self::SecondDeviceApproval,
            CliStepUpMethod::Fido2 => Self::HardwareFido2Assertion,
            CliStepUpMethod::Piv => Self::HardwarePivSignature,
        }
    }
}

#[derive(Debug, Subcommand)]
enum StepUpCommands {
    /// Request a pending step-up challenge for a guest SPIFFE identity.
    Challenge {
        /// Privileged action requested by the guest.
        #[arg(long, value_enum)]
        action: CliStepUpAction,
        /// Target resource identifier or `*` for wildcard scope.
        #[arg(long, default_value = "*")]
        resource: String,
        /// Optional operator-visible justification for the challenge.
        #[arg(long)]
        justification: Option<String>,
    },
    /// Verify a pending guest step-up challenge as an owned human principal.
    Verify {
        /// Challenge identifier (for example `sup-000001`).
        challenge_id: String,
        /// Owned human SPIFFE URI approving the challenge.
        #[arg(long)]
        approver_spiffe_id: String,
        /// Hardware or second-device verification factor.
        #[arg(long, value_enum, default_value = "second-device")]
        method: CliStepUpMethod,
        /// Optional grant lifetime in seconds (bounded by the 30-minute ceiling).
        #[arg(long)]
        grant_ttl_secs: Option<u64>,
    },
    /// Reject a pending guest step-up challenge as an owned human principal.
    Reject {
        /// Challenge identifier (for example `sup-000001`).
        challenge_id: String,
        /// Owned human SPIFFE URI rejecting the challenge.
        #[arg(long)]
        approver_spiffe_id: String,
    },
    /// List pending and resolved step-up challenges.
    List,
}

#[derive(Debug, Args)]
struct CertSignArgs {
    /// Optional path to a PEM-encoded PKCS#10 CSR (generates an ephemeral in-memory Ed25519 CSR if omitted).
    #[arg(long)]
    csr_file: Option<PathBuf>,
    /// Optional path to an OpenSSH public key to sign as a short-lived SSH user certificate.
    #[arg(long, conflicts_with = "csr_file")]
    ssh_pubkey_file: Option<PathBuf>,
    /// Valid SSH user principals when signing an SSH public key.
    #[arg(long = "principal")]
    principals: Vec<String>,
    /// Requested short-lived certificate lifetime in seconds.
    #[arg(long, default_value_t = 900)]
    ttl_secs: u64,
    /// Hardware or attestation backing for the key material.
    #[arg(long, value_enum, default_value = "spire-attested")]
    key_kind: CliHardwareKeyKind,
    /// Audit justification recorded by the capability broker.
    #[arg(long, default_value = "short-lived workload certificate rotation")]
    justification: String,
    /// Optional SPIFFE JWT-SVID bearer token for OpenBao JWT auth exchange.
    #[arg(long, env = "VAKHTA_SPIFFE_JWT_SVID")]
    jwt_svid: Option<String>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliHardwareKeyKind {
    Fido2Piv,
    Tpm2,
    SevSnpTdx,
    SpireAttested,
}

impl From<CliHardwareKeyKind> for HardwareKeyKind {
    fn from(value: CliHardwareKeyKind) -> Self {
        match value {
            CliHardwareKeyKind::Fido2Piv => Self::Fido2Piv,
            CliHardwareKeyKind::Tpm2 => Self::Tpm2,
            CliHardwareKeyKind::SevSnpTdx => Self::SevSnpTdx,
            CliHardwareKeyKind::SpireAttested => Self::SpireAttested,
        }
    }
}

#[derive(Debug, Args)]
struct SearchArgs {
    /// Full-text search query (supports exact code symbols and websearch syntax).
    query: String,
    /// Optional session identifier filter.
    #[arg(long)]
    session: Option<String>,
    /// Maximum number of digest hits to return.
    #[arg(long, default_value_t = 20)]
    limit: usize,
    /// Inspect full archived CAS transcripts in addition to turn digests.
    #[arg(long)]
    deep: bool,
    /// Output raw JSON response instead of formatted lines.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliConfidentiality {
    Confidential,
    Filtered,
    Public,
}

impl From<CliConfidentiality> for ConfidentialityLevel {
    fn from(value: CliConfidentiality) -> Self {
        match value {
            CliConfidentiality::Confidential => Self::Confidential,
            CliConfidentiality::Filtered => Self::Filtered,
            CliConfidentiality::Public => Self::Public,
        }
    }
}

#[derive(Debug, Subcommand)]
enum ComputeCommands {
    /// List registered compute fabric hosts.
    Hosts,
    /// Show the full compute catalog (targets, golden images, quotas, and providers).
    Catalog,
    /// Inspect per-provider compute quotas and live rolling usage.
    Quotas {
        /// Optional provider filter (mycelium, tailscale, nixbuild, gce, exe_dev, prod_audit).
        #[arg(long)]
        provider: Option<String>,
    },
    /// Dynamically configure per-provider compute quotas on vakhtad (administrator only).
    QuotaSet {
        /// Provider key (mycelium, tailscale, nixbuild, gce, exe_dev, prod_audit).
        provider: String,
        /// Enable or disable this provider (`true` or `false`).
        #[arg(long)]
        enabled: Option<bool>,
        /// Maximum concurrent active leases or instances.
        #[arg(long)]
        max_concurrent: Option<u32>,
        /// Maximum provisions or leases in any rolling 24-hour window.
        #[arg(long)]
        max_daily: Option<u32>,
        /// Maximum allowed lease or VM lifetime in seconds.
        #[arg(long)]
        max_ttl_secs: Option<u64>,
        /// Maximum rolling 24-hour spend in USD cents (0 = uncapped).
        #[arg(long)]
        daily_budget_cents: Option<u64>,
        /// Maximum rolling 30-day spend in USD cents (0 = uncapped).
        #[arg(long)]
        monthly_budget_cents: Option<u64>,
        /// Optional maximum vCPUs per single cloud instance.
        #[arg(long)]
        max_vcpus: Option<u32>,
        /// Restrict cloud provisions to these regions (repeatable).
        #[arg(long = "allowed-region")]
        allowed_regions: Vec<String>,
        /// Restrict cloud provisions to these instance types (repeatable).
        #[arg(long = "allowed-instance-type")]
        allowed_instance_types: Vec<String>,
    },
    /// Reset a provider's quota override back to vakhtad defaults.
    QuotaReset {
        /// Provider key to reset.
        provider: String,
    },
    /// Inspect configured external compute providers and OpenBao hydration status.
    Providers {
        /// Optional single provider key.
        #[arg(long)]
        provider: Option<String>,
    },
    /// Bind a compute provider to an OpenBao KV secret path and reload it live.
    ProviderSet {
        /// Provider key (tailscale, gce, exe_dev, nixbuild).
        provider: String,
        /// OpenBao KV v2 secret path (for example `vakhta/gcp`).
        #[arg(long)]
        openbao_path: String,
        /// OpenBao KV v2 mount name (default `secret`).
        #[arg(long, default_value = "secret")]
        openbao_mount: String,
        /// Enable or disable this provider (`true` or `false`).
        #[arg(long, default_value_t = true)]
        enabled: bool,
        /// Non-secret driver settings as `KEY=VALUE` pairs (repeatable).
        #[arg(long = "setting")]
        settings: Vec<String>,
    },
    /// Reload all compute provider drivers and OpenBao SSH CA key from OpenBao.
    ProviderReload,
    /// Remove a custom compute provider connection from vakhtad.
    ProviderRm {
        /// Provider key to remove.
        provider: String,
    },
    /// Schedule a session workload onto an eligible compute host.
    Schedule {
        #[arg(long)]
        session: String,
        #[arg(long, value_enum)]
        confidentiality: CliConfidentiality,
        #[arg(long)]
        min_ram_mib: u32,
        #[arg(long)]
        arch: Option<String>,
        #[arg(long, default_value = "/workspace")]
        workspace: String,
        #[arg(long)]
        heavy_build: bool,
        #[arg(long)]
        driver_only: bool,
    },
}

#[derive(Debug, Subcommand)]
enum NixbuildCommands {
    /// Request a budgeted, allowlisted remote build grant from nixbuild.net.
    Submit {
        #[arg(long)]
        session: String,
        #[arg(long)]
        host: String,
        #[arg(long)]
        flake_ref: String,
        #[arg(long)]
        attr: String,
        #[arg(long)]
        system: String,
        #[arg(long)]
        cost: u64,
        #[arg(long)]
        justification: String,
        #[arg(long)]
        request_id: Option<String>,
        #[arg(long, default_value = "default")]
        deployment: String,
        #[arg(long = "flag")]
        flags: Vec<String>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliCloudProvider {
    Gce,
    Hetzner,
    FlySprites,
    ExeDev,
    Modal,
}

impl From<CliCloudProvider> for CloudProviderKind {
    fn from(value: CliCloudProvider) -> Self {
        match value {
            CliCloudProvider::Gce => Self::Gce,
            CliCloudProvider::Hetzner => Self::Hetzner,
            CliCloudProvider::FlySprites => Self::FlySprites,
            CliCloudProvider::ExeDev => Self::ExeDev,
            CliCloudProvider::Modal => Self::Modal,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliAttestationTech {
    AmdSevSnp,
    IntelTdx,
    LuksTangNonConfidential,
}

impl From<CliAttestationTech> for AttestationTech {
    fn from(value: CliAttestationTech) -> Self {
        match value {
            CliAttestationTech::AmdSevSnp => Self::AmdSevSnp,
            CliAttestationTech::IntelTdx => Self::IntelTdx,
            CliAttestationTech::LuksTangNonConfidential => Self::LuksTangNonConfidential,
        }
    }
}

#[derive(Debug, Subcommand)]
enum CloudCommands {
    /// Request provisioning of an ephemeral cloud instance (always requires human approval).
    Provision {
        #[arg(long, value_enum)]
        provider: CliCloudProvider,
        #[arg(long)]
        region: String,
        #[arg(long)]
        instance_type: String,
        #[arg(long)]
        session: String,
        #[arg(long, value_enum)]
        confidentiality: CliConfidentiality,
        #[arg(long)]
        cost: u64,
        #[arg(long)]
        justification: String,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        ttl_secs: Option<u64>,
        #[arg(long)]
        request_id: Option<String>,
        #[arg(long, default_value = "default")]
        deployment: String,
    },
    /// List all tracked ephemeral cloud instances.
    Instances,
    /// Submit hardware SEV-SNP/TDX or non-confidential Tang attestation to release keys.
    Attest {
        /// Cloud instance identifier (for example `cld-000001`).
        instance_id: String,
        #[arg(long, value_enum)]
        tech: CliAttestationTech,
        #[arg(long, default_value = "")]
        measurement: String,
        #[arg(long)]
        nonce: String,
        #[arg(long)]
        report_digest: Option<String>,
    },
    /// Terminate a cloud instance and immediately revoke its key release lease.
    Teardown {
        /// Cloud instance identifier (for example `cld-000001`).
        instance_id: String,
        #[arg(long, default_value = "operator")]
        by: String,
        #[arg(long, default_value = "manual_teardown")]
        reason: String,
    },
}

#[derive(Debug, Subcommand)]
enum PubSubCommands {
    /// Publish a provenance-tagged message to a cross-agent topic.
    Publish {
        /// Topic name (for example `build/uz801`).
        topic: String,
        #[arg(long)]
        session: String,
        #[arg(long)]
        host: String,
        #[arg(long)]
        summary: String,
        /// Optional JSON payload string.
        #[arg(long)]
        payload: Option<String>,
        #[arg(long, value_enum, default_value = "agent")]
        provenance: CliProvenance,
    },
    /// Fetch messages published to a topic since a sequence cursor.
    Messages {
        /// Topic name (for example `build/uz801`).
        topic: String,
        #[arg(long, default_value_t = 0)]
        since_seq: u64,
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    /// Subscribe a session to a topic, optionally streaming live SSE messages.
    Subscribe {
        /// Topic name (for example `build/uz801`).
        topic: String,
        #[arg(long)]
        session: String,
        /// Keep connection open and stream live SSE messages after subscribing.
        #[arg(long)]
        stream: bool,
        #[arg(long, default_value_t = 0)]
        since_seq: u64,
    },
    /// List registered topic subscriptions.
    Subscriptions {
        /// Optional topic filter.
        #[arg(long)]
        topic: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliEscalationTier {
    Tier2,
    Tier3,
    Timeout,
}

impl From<CliEscalationTier> for EscalationTier {
    fn from(value: CliEscalationTier) -> Self {
        match value {
            CliEscalationTier::Tier2 => Self::Tier2SmsEmail,
            CliEscalationTier::Tier3 => Self::Tier3Voice,
            CliEscalationTier::Timeout => Self::DefaultDenyTimeout,
        }
    }
}

#[derive(Debug, Args)]
struct OverrideArgs {
    /// Session identifier.
    id: String,
    #[arg(long)]
    group: Option<String>,
    #[arg(long)]
    facet: Option<String>,
    #[arg(long)]
    description: Option<String>,
    #[arg(long)]
    progress: Option<f32>,
    #[arg(long, default_value = "operator")]
    by: String,
    #[arg(long, default_value = "cli override")]
    context: String,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliTrustScope {
    Global,
    Host,
    Session,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliTrustMode {
    Trusted,
    Untrusted,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliProvenance {
    Human,
    Tool,
    Agent,
    Untrusted,
    UntrustedExternal,
}

impl From<CliProvenance> for Provenance {
    fn from(value: CliProvenance) -> Self {
        match value {
            CliProvenance::Human => Self::HumanAuthored,
            CliProvenance::Tool => Self::VerifiedTool,
            CliProvenance::Agent => Self::TrustedAgent,
            CliProvenance::Untrusted => Self::UntrustedSource,
            CliProvenance::UntrustedExternal => Self::UntrustedExternal,
        }
    }
}

#[derive(Debug, Subcommand)]
enum MemoryCommands {
    /// Add a new CRDT shared-memory note.
    Note {
        #[arg(long)]
        session: String,
        #[arg(long)]
        content: String,
        /// Scope (`global`, `project:<name>`, or `task:<name>`).
        #[arg(long, default_value = "global")]
        scope: String,
        #[arg(long, value_enum, default_value = "human")]
        provenance: CliProvenance,
        #[arg(long)]
        summary_block: Option<String>,
    },
    /// Query ranked CRDT shared memory.
    Query {
        text: String,
        #[arg(long, default_value = "cli")]
        session: String,
        #[arg(long, default_value = "global")]
        scope: String,
        #[arg(long, default_value_t = 10)]
        limit: usize,
    },
    /// Record positive utility feedback for a note.
    Useful {
        note_id: String,
        #[arg(long, default_value = "cli")]
        rater: String,
        #[arg(long, default_value_t = 1.0)]
        weight: f64,
    },
    /// Flag a note as dangerous (quarantines immediately and alerts admins).
    Dangerous {
        note_id: String,
        #[arg(long, default_value = "cli")]
        rater: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Confirm a dangerous note as an admin and scrub it across replicas.
    Scrub {
        note_id: String,
        #[arg(long, default_value = "admin")]
        by: String,
        #[arg(long)]
        reason: Option<String>,
    },
}

fn parse_scope(raw: &str) -> Result<Scope, CliError> {
    if raw.eq_ignore_ascii_case("global") {
        return Ok(Scope::Global);
    }
    if let Some(project) = raw.strip_prefix("project:") {
        if !project.is_empty() {
            return Ok(Scope::Project(project.to_string()));
        }
    }
    if let Some(task) = raw.strip_prefix("task:") {
        if !task.is_empty() {
            return Ok(Scope::TaskGroup(task.to_string()));
        }
    }
    Err(CliError::InvalidArg(format!(
        "invalid scope '{raw}'; use global, project:<name>, or task:<name>"
    )))
}

async fn client_from_cli(cli: &Cli) -> Result<VakhtaClient, CliError> {
    let (_cfg_path, cfg) = tpm_auth::load_cli_config();
    let server = cli
        .server
        .clone()
        .or(cfg.server)
        .unwrap_or_else(|| "http://127.0.0.1:8080".to_string());
    let tls_ca = cli.tls_ca.clone().or(cfg.tls_ca);

    let (tls_cert, tls_key) = if cli.tls_cert.is_some() || cli.tls_key.is_some() {
        (cli.tls_cert.clone(), cli.tls_key.clone())
    } else if let Some(ref tpm) = cfg.tpm2 {
        let session_cert =
            tpm_auth::authenticate_with_tpm2(&server, tls_ca.as_deref(), tpm, cli.fresh_tpm)
                .await?;
        (Some(session_cert.cert_path), Some(session_cert.key_path))
    } else {
        (None, None)
    };

    VakhtaClient::connect(&ClientConnectionConfig {
        server,
        tls_ca,
        tls_cert,
        tls_key,
    })
}

fn default_host_label() -> String {
    let host = fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "workstation".to_string());
    format!("{host}-tpm2")
}

fn fallback_local_vm_pki_paths_for(
    home: &Path,
    user: &str,
) -> Option<(String, PathBuf, PathBuf, PathBuf)> {
    let pki_dir = home
        .join(".local")
        .join("share")
        .join("vakhta-vm")
        .join("client-pki");
    let ca = pki_dir.join("ca.pem");
    if !ca.is_file() {
        return None;
    }
    let mut candidates = Vec::new();
    if !user.is_empty() {
        candidates.push((
            pki_dir.join(format!("human-{user}.pem")),
            pki_dir.join(format!("human-{user}.key")),
        ));
    }
    candidates.push((pki_dir.join("operator.pem"), pki_dir.join("operator.key")));
    for (cert, key) in candidates {
        if cert.is_file() && key.is_file() {
            return Some(("https://127.0.0.1:8443".to_string(), ca, cert, key));
        }
    }
    None
}

fn fallback_local_vm_pki_paths() -> Option<(String, PathBuf, PathBuf, PathBuf)> {
    let home = std::env::var("HOME").ok()?;
    let user = std::env::var("USER").unwrap_or_default();
    fallback_local_vm_pki_paths_for(Path::new(&home), &user)
}

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(byte));
            }
            _ => {
                use std::fmt::Write as _;
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

fn generate_ephemeral_csr(identity: &SpiffeIdentity) -> Result<String, CliError> {
    let (csr_pem, _key_pem) =
        tpm_auth::generate_p384_csr_and_key(&identity.common_name(), Some(&identity.to_uri()))?;
    Ok(csr_pem)
}

pub(crate) fn use_color() -> bool {
    std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

fn format_progress_bar(progress: f64) -> String {
    let clamped = progress.clamp(0.0, 1.0);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let filled = (clamped * 10.0).round() as usize;
    let filled = filled.min(10);
    let empty = 10 - filled;
    format!("{}{}", "█".repeat(filled), "░".repeat(empty))
}

fn format_relative_age(updated_at_ms: u64, current_ms: u64) -> Option<String> {
    if updated_at_ms == 0 || current_ms < updated_at_ms {
        return None;
    }
    let secs = (current_ms - updated_at_ms) / 1000;
    let label = if secs < 15 {
        "now".to_string()
    } else if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else if secs < 86_400 {
        format!("{}h ago", secs / 3600)
    } else {
        format!("{}d ago", secs / 86_400)
    };
    Some(label)
}

fn status_symbol(status: &str, color: bool) -> (&'static str, &'static str) {
    match status {
        "active" | "running" => ("●", if color { "\x1b[32m" } else { "" }),
        "pending" => ("◌", if color { "\x1b[33m" } else { "" }),
        "paused" | "waiting" | "migrating" => ("◐", if color { "\x1b[33m" } else { "" }),
        "failed" | "error" | "terminated" => ("✖", if color { "\x1b[31m" } else { "" }),
        _ => ("○", if color { "\x1b[2m" } else { "" }),
    }
}

fn display_host_label(raw_host: &str) -> &str {
    if raw_host == "unassigned" {
        "<pool>"
    } else {
        raw_host
    }
}

fn resolve_relay_invite_secret(
    inline: Option<&str>,
    file: Option<&std::path::Path>,
) -> Result<String, CliError> {
    if let Some(secret) = inline.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(secret.to_string());
    }
    if let Some(path) = file {
        let raw = fs::read_to_string(path).map_err(|err| {
            CliError::InvalidArg(format!(
                "failed to read relay invite secret from {}: {err}",
                path.display()
            ))
        })?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(CliError::InvalidArg(format!(
                "relay invite secret file {} is empty",
                path.display()
            )));
        }
        return Ok(trimmed.to_string());
    }
    if let Ok(home) = std::env::var("HOME") {
        let default_path =
            PathBuf::from(home).join(".local/share/vakhta-vm/client-pki/relay-invite.secret");
        if let Ok(raw) = fs::read_to_string(&default_path) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
    }
    Err(CliError::InvalidArg(
        "missing relay invite secret; pass --invite-secret, --invite-secret-file, or set VAKHTA_RELAY_INVITE_SECRET_FILE".into(),
    ))
}

fn format_watch_url_output(resp: &Value, ttl_secs: u64, is_tty: bool, color: bool) -> String {
    let portal_url = resp["portal_url"].as_str().unwrap_or("");
    if !is_tty {
        return format!("{portal_url}\n");
    }
    let (dim, reset) = if color {
        ("\x1b[2m", "\x1b[0m")
    } else {
        ("", "")
    };
    let scope = resp["scoped_session_id"].as_str().unwrap_or("all sessions");
    let guest = resp["guest_spiffe_id"].as_str().unwrap_or("guest");
    format!(
        "{portal_url}\n{dim}ephemeral read-only · scope: {scope} · guest: {guest} · ttl: {ttl_secs}s (closes on tab exit){reset}\n"
    )
}

async fn run_watch_url(
    session_id: Option<&str>,
    ttl_secs: u64,
    guest_id: Option<&str>,
    relay_url: &str,
    invite_secret: Option<&str>,
    invite_secret_file: Option<&std::path::Path>,
    as_json: bool,
) -> Result<(), CliError> {
    let secret = resolve_relay_invite_secret(invite_secret, invite_secret_file)?;
    let guest_spiffe_id = guest_id.map_or_else(
        || format!("spiffe://vakhta.internal/guest/watch-{}", now_ms()),
        str::to_string,
    );
    let mut body = serde_json::Map::new();
    body.insert("invite_secret".to_string(), json!(secret));
    body.insert("guest_spiffe_id".to_string(), json!(guest_spiffe_id));
    body.insert("ttl_secs".to_string(), json!(ttl_secs));
    if let Some(sid) = session_id.map(str::trim).filter(|s| !s.is_empty()) {
        body.insert("scoped_session_id".to_string(), json!(sid));
    }

    let endpoint = format!("{}/v1/guest/onboard", relay_url.trim_end_matches('/'));
    let http = reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .build()
        .map_err(|err| CliError::Http(format!("build HTTP client: {}", error_chain(&err))))?;
    let resp = http
        .post(&endpoint)
        .json(&Value::Object(body))
        .send()
        .await
        .map_err(|err| {
            CliError::Http(format!(
                "failed to reach vakhta-relay at {endpoint}: {}",
                error_chain(&err)
            ))
        })?;
    let status = resp.status();
    let text = resp.text().await.map_err(|err| {
        CliError::Http(format!(
            "failed to read vakhta-relay response: {}",
            error_chain(&err)
        ))
    })?;
    if !status.is_success() {
        return Err(CliError::Http(format!(
            "vakhta-relay returned HTTP {}: {text}",
            status.as_u16()
        )));
    }
    let val: Value = serde_json::from_str(&text)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&val)?);
    } else {
        let is_tty = std::io::stdout().is_terminal();
        print!(
            "{}",
            format_watch_url_output(&val, ttl_secs, is_tty, use_color())
        );
    }
    Ok(())
}

fn format_tab_requests_styled(requests: &[Value], color: bool) -> String {
    if requests.is_empty() {
        return "No tabnet access requests.\n".to_string();
    }
    let (bold, yellow, green, dim, reset) = if color {
        ("\x1b[1m", "\x1b[33m", "\x1b[32m", "\x1b[2m", "\x1b[0m")
    } else {
        ("", "", "", "", "")
    };
    let mut out = String::new();
    for item in requests {
        let id = item["request_id"].as_str().unwrap_or("?");
        let sas = item["sas_code"].as_str().unwrap_or("?");
        let status = item["status"].as_str().unwrap_or("?");
        let who = item["requester_name"].as_str().unwrap_or("?");
        let ip = item["client_ip"].as_str().unwrap_or("-");
        let reason = item["reason"].as_str().unwrap_or("");
        let perms = item["requested_permissions"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        let st_color = match status {
            "pending" => yellow,
            "approved" => green,
            _ => dim,
        };
        out.push_str(&format!(
            "  {bold}{id}{reset}  SAS:{yellow}{sas}{reset}  {st_color}{status:<8}{reset}  {who} ({ip})\n    {dim}perms:{reset} {perms}\n"
        ));
        if !reason.is_empty() {
            out.push_str(&format!("    {dim}reason:{reset} {reason}\n"));
        }
        if let Some(warn) = item["partial_grant_warning"].as_str() {
            out.push_str(&format!("    {yellow}warning:{reset} {warn}\n"));
        }
    }
    out
}

fn format_new_session_styled(resp: &Value, initial_prompt: Option<&str>, color: bool) -> String {
    let (bold, cyan, dim, reset) = if color {
        ("\x1b[1m", "\x1b[36m", "\x1b[2m", "\x1b[0m")
    } else {
        ("", "", "", "")
    };

    let sid = resp["session"]["session_id"].as_str().unwrap_or("?");
    let raw_host = resp["session"]["host_id"].as_str().unwrap_or("unassigned");
    let pinned_host = resp["session"]["pinned_host_id"].as_str();
    let status = resp["session"]["status"].as_str().unwrap_or("pending");
    let (dot, dot_color) = status_symbol(status, color);
    let host_label = display_host_label(raw_host);
    let host_color = if raw_host == "unassigned" { dim } else { cyan };
    let status_label = if raw_host == "unassigned" && status == "pending" {
        "pending (unassigned)".to_string()
    } else {
        status.to_string()
    };
    let pin_badge = match pinned_host {
        Some(pin) if pin == raw_host => format!("  {dim}[pinned]{reset}"),
        Some(pin) => format!("  {dim}[pinned:{pin}]{reset}"),
        None => String::new(),
    };

    let mut out = format!(
        "{dot_color}{dot}{reset} {bold}{sid}{reset}  {host_color}{host_label}{reset}  {dot_color}{status_label}{reset}{pin_badge}\n"
    );
    if let Some(prompt) = initial_prompt {
        let trimmed = prompt.trim();
        if !trimmed.is_empty() {
            out.push_str(&format!("  {dim}prompt:{reset} {trimmed}\n"));
        }
    }
    out
}

fn format_runners_styled(runners: &[Value], color: bool, current_ms: u64) -> String {
    if runners.is_empty() {
        return "No runners registered.\n".to_string();
    }

    let (bold, green, red, cyan, dim, reset) = if color {
        (
            "\x1b[1m", "\x1b[32m", "\x1b[31m", "\x1b[36m", "\x1b[2m", "\x1b[0m",
        )
    } else {
        ("", "", "", "", "", "")
    };

    let rows: Vec<(&str, bool, String, usize, u64)> = runners
        .iter()
        .map(|item| {
            let host_id = item["host_id"].as_str().unwrap_or("?");
            let alive = item["alive"].as_bool().unwrap_or(false);
            let caps = item["capabilities"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "-".to_string());
            let active_count = item["active_sessions"]
                .as_array()
                .map(Vec::len)
                .or_else(|| {
                    item["active_sessions"]
                        .as_u64()
                        .and_then(|v| usize::try_from(v).ok())
                })
                .unwrap_or(0);
            let last_seen_ms = item["last_seen_ms"].as_u64().unwrap_or(0);
            (host_id, alive, caps, active_count, last_seen_ms)
        })
        .collect();

    let max_host_len = rows.iter().map(|r| r.0.len()).max().unwrap_or(0);
    let max_caps_len = rows.iter().map(|r| r.2.len()).max().unwrap_or(0);

    let mut out = String::new();
    for (host_id, alive, caps, active_count, last_seen_ms) in rows {
        let (dot, dot_color) = if alive { ("●", green) } else { ("○", red) };
        let active_label = if active_count == 1 {
            "1 session".to_string()
        } else {
            format!("{active_count} sessions")
        };
        let age = if current_ms > 0 {
            format_relative_age(last_seen_ms, current_ms)
                .map_or_else(String::new, |a| format!("  {dim}{a}{reset}"))
        } else {
            String::new()
        };
        let stale = if alive {
            String::new()
        } else {
            format!("  {red}stale{reset}")
        };
        out.push_str(&format!(
            "  {dot_color}{dot}{reset} {bold}{host_id:<max_host_len$}{reset}  {cyan}{caps:<max_caps_len$}{reset}  {dim}{active_label:<10}{reset}{age}{stale}\n"
        ));
    }
    out
}

fn format_search_hits_styled(hits: &[Value], color: bool) -> String {
    if hits.is_empty() {
        return "No matching turn digests found.\n".to_string();
    }
    let (bold, cyan, yellow, dim, reset) = if color {
        ("\x1b[1m", "\x1b[36m", "\x1b[33m", "\x1b[2m", "\x1b[0m")
    } else {
        ("", "", "", "", "")
    };

    let mut out = String::new();
    for (idx, hit) in hits.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if let Some(source) = hit.get("source").and_then(Value::as_str) {
            let rank = hit["rank"].as_f64().unwrap_or(0.0);
            let sid = hit["session_id"].as_str().unwrap_or("?");
            let seq = hit["seq"].as_u64().unwrap_or(0);
            let snippet = hit["snippet"].as_str().unwrap_or("");
            let digest_part =
                hit.get("cas_digest")
                    .and_then(Value::as_str)
                    .map_or_else(String::new, |d| {
                        let short: String = d.chars().take(12).collect();
                        format!(" · cas:{short}")
                    });
            out.push_str(&format!(
                "  {yellow}{rank:>5.3}{reset}  {bold}{sid}{reset}  {dim}#{seq} · {source}{digest_part}{reset}\n"
            ));
            if !snippet.is_empty() {
                out.push_str(&format!("         {snippet}\n"));
            }
            continue;
        }
        let rank = hit["rank"].as_f64().unwrap_or(0.0);
        let delta = &hit["delta"];
        let sid = delta["session_id"].as_str().unwrap_or("?");
        let seq = delta["seq"].as_u64().unwrap_or(0);
        let epoch = delta["epoch"].as_u64().unwrap_or(0);
        let kind = delta["kind"].as_str().unwrap_or("?");
        let summary = delta["summary"].as_str().unwrap_or("");
        out.push_str(&format!(
            "  {yellow}{rank:>5.3}{reset}  {bold}{sid}{reset}  {cyan}#{seq}{reset} {dim}(e{epoch} · {kind}){reset}\n"
        ));
        if !summary.is_empty() {
            out.push_str(&format!("         {summary}\n"));
        }
    }
    out
}

fn format_grouped_sessions_styled(sessions: &[Value], color: bool, current_ms: u64) -> String {
    let mut grouped: BTreeMap<(String, String), Vec<&Value>> = BTreeMap::new();
    let mut max_sid_len: usize = 0;
    let mut max_host_len: usize = 0;
    let mut max_status_len: usize = 0;

    for item in sessions {
        let group = item["classification"]["group"]
            .as_str()
            .unwrap_or("ungrouped")
            .to_string();
        let facet = item["classification"]["facet"]
            .as_str()
            .unwrap_or("general")
            .to_string();
        max_sid_len = max_sid_len.max(item["session"]["session_id"].as_str().unwrap_or("?").len());
        let host_label = display_host_label(item["session"]["host_id"].as_str().unwrap_or("?"));
        max_host_len = max_host_len.max(host_label.len());
        max_status_len =
            max_status_len.max(item["session"]["status"].as_str().unwrap_or("?").len());
        grouped.entry((group, facet)).or_default().push(item);
    }

    if grouped.is_empty() {
        return "No sessions found.\n".to_string();
    }

    let (bold, cyan, yellow, dim, reset) = if color {
        ("\x1b[1m", "\x1b[36m", "\x1b[33m", "\x1b[2m", "\x1b[0m")
    } else {
        ("", "", "", "", "")
    };

    let mut out = String::new();
    for (group_idx, ((group, facet), items)) in grouped.into_iter().enumerate() {
        if group_idx > 0 {
            out.push('\n');
        }
        out.push_str(&format!(
            "{bold}{cyan}{group} / {facet}{reset} {dim}({}){reset}\n",
            items.len()
        ));
        for item in items {
            let sid = item["session"]["session_id"].as_str().unwrap_or("?");
            let raw_host = item["session"]["host_id"].as_str().unwrap_or("?");
            let host = display_host_label(raw_host);
            let host_color = if raw_host == "unassigned" { dim } else { cyan };
            let epoch = item["session"]["epoch"].as_u64().unwrap_or(0);
            let status = item["session"]["status"].as_str().unwrap_or("?");
            let progress = item["classification"]["progress"].as_f64().unwrap_or(0.0);
            let pct = (progress.clamp(0.0, 1.0) * 100.0).round();
            let bar = format_progress_bar(progress);
            let (dot, dot_color) = status_symbol(status, color);
            let sticky = if item["has_human_overrides"].as_bool().unwrap_or(false) {
                format!("  {yellow}[sticky]{reset}")
            } else {
                String::new()
            };
            let pin_badge = match item["session"]["pinned_host_id"].as_str() {
                Some(pin) if pin == raw_host => format!("  {cyan}[pinned]{reset}"),
                Some(pin) => format!("  {cyan}[pinned:{pin}]{reset}"),
                None => String::new(),
            };
            let updated_ms = item["session"]["updated_at_ms"].as_u64().unwrap_or(0);
            let age = if current_ms > 0 {
                format_relative_age(updated_ms, current_ms)
                    .map_or_else(String::new, |a| format!("  {dim}{a}{reset}"))
            } else {
                String::new()
            };
            let desc = item["classification"]["description"]
                .as_str()
                .unwrap_or("")
                .trim();

            out.push_str(&format!(
                "  {dot_color}{dot}{reset} {bold}{sid:<max_sid_len$}{reset}  {host_color}{host:<max_host_len$}{reset}  {dim}e{epoch:<2}{reset}  {dot_color}{status:<max_status_len$}{reset}  {bar} {pct:>3.0}%{age}{pin_badge}{sticky}\n"
            ));
            if !desc.is_empty() {
                out.push_str(&format!("    {dim}{desc}{reset}\n"));
            }
        }
    }
    out
}

async fn stream_sse_lines<F>(resp: reqwest::Response, mut on_data: F) -> Result<(), CliError>
where
    F: FnMut(&str),
{
    consume_sse_lines(resp, |line| {
        if let Some(payload) = line.strip_prefix("data:") {
            on_data(payload.trim());
        }
    })
    .await
}

async fn fetch_cas_text(
    client: &VakhtaClient,
    digest: &str,
    auth_headers: &[(&'static str, String)],
) -> Option<String> {
    let bytes = get_raw_bytes_with_headers(client, &format!("/v1/cas/{digest}"), auth_headers)
        .await
        .ok()?;
    String::from_utf8(bytes).ok()
}

fn format_attach_delta(delta: &SemanticDelta, full_text: Option<&str>) -> String {
    let host = delta.payload.get("host_id").and_then(Value::as_str);
    let model = delta.payload.get("model").and_then(Value::as_str);
    let tool = delta.payload.get("tool").and_then(Value::as_str);
    let mut parts = Vec::new();
    if let Some(h) = host {
        parts.push(h);
    }
    if let Some(m) = model {
        parts.push(m);
    }
    if let Some(t) = tool {
        parts.push(t);
    }
    let meta = if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(" · "))
    };

    if let Some(body) = full_text {
        let trimmed = body.trim_matches(|c| c == '\n' || c == '\r');
        if !trimmed.is_empty() {
            return format!(
                "[seq={} epoch={} {:?}{meta}]\n{trimmed}\n",
                delta.seq,
                delta.epoch.value(),
                delta.kind
            );
        }
    }

    format!(
        "[seq={} epoch={} {:?}{meta}] {}\n",
        delta.seq,
        delta.epoch.value(),
        delta.kind,
        delta.summary
    )
}

#[derive(Debug, Default)]
struct AttachStreamRenderState {
    active_line_open: bool,
    in_thinking: bool,
    streamed_requests: BTreeSet<String>,
    color: bool,
}

impl AttachStreamRenderState {
    fn new(color: bool) -> Self {
        Self {
            color,
            ..Self::default()
        }
    }

    fn render_chunk(&mut self, chunk: &SessionStreamChunk) -> String {
        let mut out = String::new();
        let (dim, cyan, reset) = if self.color {
            ("\x1b[2m", "\x1b[36m", "\x1b[0m")
        } else {
            ("", "", "")
        };
        match chunk.kind {
            StreamChunkKind::TurnStart => {
                if self.active_line_open {
                    out.push('\n');
                    self.active_line_open = false;
                }
                self.in_thinking = false;
                let host = chunk
                    .payload
                    .get("host_id")
                    .and_then(Value::as_str)
                    .unwrap_or("runner");
                let model = chunk.payload.get("model").and_then(Value::as_str);
                match model {
                    Some(m) => out.push_str(&format!(
                        "{cyan}▶{reset} {dim}running turn on {host} ({m})…{reset}\n"
                    )),
                    None => out.push_str(&format!(
                        "{cyan}▶{reset} {dim}running turn on {host}…{reset}\n"
                    )),
                }
            }
            StreamChunkKind::ThinkingDelta => {
                if let Some(ref text) = chunk.text {
                    if !text.is_empty() {
                        if !chunk.request_id.is_empty() {
                            self.streamed_requests.insert(chunk.request_id.clone());
                        }
                        if !self.in_thinking {
                            if self.active_line_open {
                                out.push('\n');
                            }
                            out.push_str(&format!("{dim}thinking: {reset}"));
                            self.in_thinking = true;
                        }
                        out.push_str(&format!("{dim}{text}{reset}"));
                        self.active_line_open = !text.ends_with('\n');
                    }
                }
            }
            StreamChunkKind::AssistantTextDelta => {
                if let Some(ref text) = chunk.text {
                    if !text.is_empty() {
                        if !chunk.request_id.is_empty() {
                            self.streamed_requests.insert(chunk.request_id.clone());
                        }
                        if self.in_thinking {
                            if self.active_line_open {
                                out.push('\n');
                            }
                            self.in_thinking = false;
                        }
                        out.push_str(text);
                        self.active_line_open = !text.ends_with('\n');
                    }
                }
            }
            StreamChunkKind::ToolOutputDelta => {
                if let Some(ref text) = chunk.text {
                    if !text.is_empty() {
                        if self.in_thinking {
                            if self.active_line_open {
                                out.push('\n');
                            }
                            self.in_thinking = false;
                        }
                        out.push_str(text);
                        self.active_line_open = !text.ends_with('\n');
                    }
                }
            }
            StreamChunkKind::ToolCallDelta => {}
            StreamChunkKind::TurnEnd => {
                if self.active_line_open {
                    out.push('\n');
                    self.active_line_open = false;
                }
                self.in_thinking = false;
            }
        }
        out
    }

    fn render_delta(&mut self, delta: &SemanticDelta, full_text: Option<&str>) -> String {
        let mut out = String::new();
        if self.active_line_open {
            out.push('\n');
            self.active_line_open = false;
        }
        self.in_thinking = false;

        if delta.kind == DeltaKind::TurnDigest {
            if let Some(req_id) = delta.payload.get("request_id").and_then(Value::as_str) {
                if !req_id.is_empty() && self.streamed_requests.remove(req_id) {
                    let host = delta.payload.get("host_id").and_then(Value::as_str);
                    let model = delta.payload.get("model").and_then(Value::as_str);
                    let meta = match (host, model) {
                        (Some(h), Some(m)) => format!(" ({h} · {m})"),
                        (Some(h), None) => format!(" ({h})"),
                        (None, Some(m)) => format!(" ({m})"),
                        (None, None) => String::new(),
                    };
                    let (dim, reset) = if self.color {
                        ("\x1b[2m", "\x1b[0m")
                    } else {
                        ("", "")
                    };
                    out.push_str(&format!(
                        "{dim}[seq={} epoch={} TurnDigest{meta} · complete]{reset}\n",
                        delta.seq,
                        delta.epoch.value(),
                    ));
                    return out;
                }
            }
        }

        out.push_str(&format_attach_delta(delta, full_text));
        out
    }
}

fn format_attach_json_chunk(chunk: &SessionStreamChunk) -> String {
    serde_json::to_string(&json!({
        "event": "stream_chunk",
        "chunk": chunk,
    }))
    .unwrap_or_default()
}

fn format_attach_json_delta(delta: &SemanticDelta, cas_output: Option<&str>) -> String {
    serde_json::to_string(&json!({
        "event": "delta",
        "delta": delta,
        "cas_output": cas_output,
    }))
    .unwrap_or_default()
}

async fn handle_attach_sse_event(
    client: &VakhtaClient,
    event_name: &str,
    payload: &str,
    summary_only: bool,
    as_json: bool,
    auth_headers: &[(&'static str, String)],
    render: &mut AttachStreamRenderState,
) {
    if event_name == "stream_chunk" {
        if let Ok(chunk) = serde_json::from_str::<SessionStreamChunk>(payload) {
            if as_json {
                let line = format_attach_json_chunk(&chunk);
                if !line.is_empty() {
                    println!("{line}");
                    let _ = std::io::stdout().flush();
                }
            } else {
                let rendered = render.render_chunk(&chunk);
                if !rendered.is_empty() {
                    print!("{rendered}");
                    let _ = std::io::stdout().flush();
                }
            }
        }
        return;
    }

    if let Ok(delta) = serde_json::from_str::<SemanticDelta>(payload) {
        let already_streamed = !as_json
            && delta.kind == DeltaKind::TurnDigest
            && delta
                .payload
                .get("request_id")
                .and_then(Value::as_str)
                .is_some_and(|req| render.streamed_requests.contains(req));
        let full_text = if summary_only || already_streamed {
            None
        } else if let Some(ref digest) = delta.cas_digest {
            fetch_cas_text(client, digest, auth_headers).await
        } else {
            None
        };
        if as_json {
            let line = format_attach_json_delta(&delta, full_text.as_deref());
            if !line.is_empty() {
                println!("{line}");
                let _ = std::io::stdout().flush();
            }
        } else {
            let rendered = render.render_delta(&delta, full_text.as_deref());
            print!("{rendered}");
            let _ = std::io::stdout().flush();
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_attach(
    client: &VakhtaClient,
    id: &str,
    read_only: bool,
    since_seq: u64,
    by: &str,
    summary_only: bool,
    as_json: bool,
    auth_headers: &[(&'static str, String)],
) -> Result<(), CliError> {
    let path = format!("/v1/sessions/{id}/events?since_seq={since_seq}");
    let mut resp = client.open_sse(&path, auth_headers).await?;

    if as_json {
        println!(
            "{}",
            json!({
                "event": "connected",
                "session_id": id,
                "read_only": read_only,
                "since_seq": since_seq,
            })
        );
        let _ = std::io::stdout().flush();
    }

    let stdin_task = if read_only {
        None
    } else {
        // Read stdin on a detached OS thread rather than tokio::io::stdin() so
        // Tokio runtime shutdown does not block waiting on open piped stdin after
        // the SSE stream reaches EOF.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(32);
        std::thread::spawn(move || {
            use std::io::BufRead as _;
            let stdin = std::io::stdin();
            let mut reader = stdin.lock();
            let mut input = String::new();
            loop {
                input.clear();
                match reader.read_line(&mut input) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let prompt = input.trim().to_string();
                        if prompt.is_empty() {
                            continue;
                        }
                        if tx.blocking_send(prompt).is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let client_owned = client.clone();
        let id_owned = id.to_string();
        let by_owned = by.to_string();
        let headers_owned = auth_headers.to_vec();
        Some(tokio::spawn(async move {
            while let Some(prompt) = rx.recv().await {
                let req_id = format!("cli-{}", now_ms());
                let _ = send_json_request_with_headers(
                    &client_owned,
                    Method::POST,
                    &format!("/v1/sessions/{id_owned}/steer"),
                    Some(json!({
                        "request_id": req_id,
                        "prompt": prompt,
                        "requested_by": by_owned,
                    })),
                    &headers_owned,
                )
                .await;
            }
        }))
    };

    let mut reader = SseLineReader::new();
    let mut current_event = "semantic_delta".to_string();
    let mut render = AttachStreamRenderState::new(use_color());

    let stream_res: Result<(), CliError> = async {
        while let Some(chunk) = resp.chunk().await? {
            for line in reader.push_chunk(&chunk) {
                if line.is_empty() {
                    current_event = "semantic_delta".to_string();
                    continue;
                }
                if let Some(ev) = line.strip_prefix("event:") {
                    current_event = ev.trim().to_string();
                    continue;
                }
                if let Some(payload) = line.strip_prefix("data:") {
                    handle_attach_sse_event(
                        client,
                        &current_event,
                        payload.trim(),
                        summary_only,
                        as_json,
                        auth_headers,
                        &mut render,
                    )
                    .await;
                }
            }
        }
        if let Some(tail) = reader.finish() {
            if let Some(payload) = tail.strip_prefix("data:") {
                handle_attach_sse_event(
                    client,
                    &current_event,
                    payload.trim(),
                    summary_only,
                    as_json,
                    auth_headers,
                    &mut render,
                )
                .await;
            }
        }
        Ok(())
    }
    .await;

    if let Some(handle) = stdin_task {
        handle.abort();
    }
    stream_res
}

enum PtyStdinEvent {
    Data(String),
    Detach,
}

async fn run_attach_pty(
    client: &VakhtaClient,
    id: &str,
    read_only: bool,
    cmd: Option<String>,
    rows: Option<u16>,
    cols: Option<u16>,
    auth_headers: &[(&'static str, String)],
) -> Result<(), CliError> {
    let detected = raw_tty::terminal_size();
    let initial_rows = rows.unwrap_or_else(|| detected.map_or(24, |(r, _)| r));
    let initial_cols = cols.unwrap_or_else(|| detected.map_or(80, |(_, c)| c));

    let argv = match cmd {
        Some(command) => vec!["/bin/sh".to_string(), "-c".to_string(), command],
        None => vec!["/bin/sh".to_string()],
    };

    let open_resp = send_json_request_with_headers(
        client,
        Method::POST,
        &format!("/v1/sessions/{id}/pty/open"),
        Some(json!({
            "argv": argv,
            "rows": initial_rows,
            "cols": initial_cols,
        })),
        auth_headers,
    )
    .await?;

    if open_resp["ok"] != json!(true) {
        return Err(CliError::Http(format!("pty_open failed: {open_resp}")));
    }

    let raw_guard = if read_only {
        None
    } else {
        Some(raw_tty::RawTerminalGuard::enter()?)
    };
    let raw_tty_mode = raw_guard
        .as_ref()
        .is_some_and(raw_tty::RawTerminalGuard::is_active);

    let (detach_tx, mut detach_rx) = tokio::sync::watch::channel(false);

    let stdin_task = if read_only {
        None
    } else {
        // Read stdin on a detached OS thread rather than tokio::io::stdin() so
        // Tokio runtime shutdown does not block waiting for a stuck stdin read
        // after the remote PTY exits.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<PtyStdinEvent>(32);
        std::thread::spawn(move || {
            use std::io::Read;
            let mut stdin = std::io::stdin().lock();
            let mut buf = [0u8; 1024];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if raw_tty_mode {
                            let (prefix, detached) = raw_tty::split_at_detach(&buf[..n]);
                            if !prefix.is_empty() {
                                let data = String::from_utf8_lossy(prefix).into_owned();
                                if tx.blocking_send(PtyStdinEvent::Data(data)).is_err() {
                                    break;
                                }
                            }
                            if detached {
                                let _ = tx.blocking_send(PtyStdinEvent::Detach);
                                break;
                            }
                        } else {
                            let data = String::from_utf8_lossy(&buf[..n]).into_owned();
                            if tx.blocking_send(PtyStdinEvent::Data(data)).is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });

        let client_owned = client.clone();
        let id_owned = id.to_string();
        let headers_owned = auth_headers.to_vec();
        let detach_tx_task = detach_tx.clone();
        Some(tokio::spawn(async move {
            while let Some(event) = rx.recv().await {
                match event {
                    PtyStdinEvent::Data(data) => {
                        if send_json_request_with_headers(
                            &client_owned,
                            Method::POST,
                            &format!("/v1/sessions/{id_owned}/pty/write"),
                            Some(json!({ "data": data })),
                            &headers_owned,
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                    PtyStdinEvent::Detach => {
                        let _ = detach_tx_task.send(true);
                        break;
                    }
                }
            }
        }))
    };

    let winch_task = if std::io::stdout().is_terminal() {
        let client_owned = client.clone();
        let id_owned = id.to_string();
        let headers_owned = auth_headers.to_vec();
        Some(tokio::spawn(async move {
            let Ok(mut sig) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())
            else {
                return;
            };
            let mut last_size = (initial_rows, initial_cols);
            while sig.recv().await.is_some() {
                if let Some((r, c)) = raw_tty::terminal_size() {
                    if (r, c) != last_size {
                        last_size = (r, c);
                        let _ = send_json_request_with_headers(
                            &client_owned,
                            Method::POST,
                            &format!("/v1/sessions/{id_owned}/pty/resize"),
                            Some(json!({ "rows": r, "cols": c })),
                            &headers_owned,
                        )
                        .await;
                    }
                }
            }
        }))
    } else {
        None
    };

    let read_path = format!("/v1/sessions/{id}/pty/read");
    let mut detached = false;
    let mut stdout = tokio::io::stdout();
    let loop_result: Result<(), CliError> = loop {
        tokio::select! {
            biased;
            changed = detach_rx.changed() => {
                if changed.is_ok() && *detach_rx.borrow() {
                    detached = true;
                    break Ok(());
                }
            }
            read_resp = send_json_request_with_headers(
                client,
                Method::POST,
                &read_path,
                Some(json!({ "timeout_ms": 150 })),
                auth_headers,
            ) => {
                match read_resp {
                    Ok(chunk) => {
                        if let Some(data) = chunk["data"].as_str() {
                            if !data.is_empty() {
                                if let Err(err) = stdout.write_all(data.as_bytes()).await {
                                    break Err(CliError::Io(err));
                                }
                                if let Err(err) = stdout.flush().await {
                                    break Err(CliError::Io(err));
                                }
                            }
                        }
                        if chunk["ok"] != json!(true)
                            || chunk["exited"] == json!(true)
                            || chunk["eof"] == json!(true)
                        {
                            break Ok(());
                        }
                    }
                    Err(err) => break Err(err),
                }
            }
        }
    };

    // Keep detach_tx alive across the select loop so read-only mode never sees a closed channel.
    drop(detach_tx);

    if let Some(handle) = stdin_task {
        handle.abort();
    }
    if let Some(handle) = winch_task {
        handle.abort();
    }

    let _ = send_json_request_with_headers(
        client,
        Method::POST,
        &format!("/v1/sessions/{id}/pty/close"),
        None,
        auth_headers,
    )
    .await;

    // Restore cooked terminal attributes before printing the detach banner.
    drop(raw_guard);

    if detached {
        let _ = stdout
            .write_all(format!("\r\n[detached from session {id}]\r\n").as_bytes())
            .await;
        let _ = stdout.flush().await;
    }

    loop_result
}

async fn run_pubsub_stream(
    client: &VakhtaClient,
    topic: &str,
    since_seq: u64,
    auth_headers: &[(&'static str, String)],
) -> Result<(), CliError> {
    let path = format!(
        "/v1/pubsub/stream?topic={}&since_seq={since_seq}",
        percent_encode_query(topic)
    );
    let resp = client.open_sse(&path, auth_headers).await?;

    stream_sse_lines(resp, |payload| {
        if let Ok(msg) = serde_json::from_str::<TopicMessage>(payload) {
            let tag = if msg.untrusted_publisher {
                "UNTRUSTED"
            } else {
                "TRUSTED"
            };
            println!(
                "[topic={} seq={} {tag} {:?}] {}",
                msg.topic, msg.seq, msg.provenance, msg.summary
            );
        }
    })
    .await
}

async fn run_auth_command(cli: &Cli, action: &AuthCommands) -> Result<(), CliError> {
    let (cfg_path, cfg) = tpm_auth::load_cli_config();
    match action {
        AuthCommands::Status { json: as_json } => {
            let server = cli
                .server
                .clone()
                .or(cfg.server.clone())
                .unwrap_or_else(|| "http://127.0.0.1:8080".to_string());
            let tls_ca = cli.tls_ca.clone().or(cfg.tls_ca.clone());
            let tcti = tpm_auth::resolve_tcti(cfg.tpm2.as_ref().and_then(|t| t.tcti.as_deref()));
            let tpm_access = tpm_auth::check_tpm2_device_access(&tcti);
            let cached = cfg
                .tpm2
                .as_ref()
                .and_then(|t| tpm_auth::read_cached_tpm_status(&server, &t.device_id));
            let val = json!({
                "config_path": cfg_path.display().to_string(),
                "config_exists": cfg_path.is_file(),
                "server": server,
                "tls_ca": tls_ca.as_ref().map(|p| p.display().to_string()),
                "tcti": tcti,
                "tpm2_device_accessible": tpm_access.is_ok(),
                "tpm2_device_error": tpm_access.as_ref().err().map(ToString::to_string),
                "tpm2": cfg.tpm2.as_ref().map(|t| json!({
                    "device_id": t.device_id,
                    "label": t.label,
                    "algorithm": t.algorithm,
                    "key_pub": t.key_pub.display().to_string(),
                    "key_priv": t.key_priv.display().to_string(),
                    "cert_ttl_secs": t.cert_ttl_secs,
                    "cache_ttl_secs": t.cache_ttl_secs,
                    "pcr_list": t.pcr_list,
                })),
                "cached_cert": cached.as_ref().map(|(c, rem)| json!({
                    "spiffe_id": c.spiffe_id,
                    "not_after_unix": c.not_after_unix,
                    "cache_remaining_secs": rem,
                })),
            });
            if *as_json {
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                println!("Config:     {}", cfg_path.display());
                println!("Server:     {server}");
                if let Some(ref ca) = tls_ca {
                    println!("TLS CA:     {}", ca.display());
                }
                match tpm_access {
                    Ok(()) => println!("TPM 2.0:    accessible ({tcti})"),
                    Err(ref err) => println!("TPM 2.0:    UNAVAILABLE ({err})"),
                }
                if let Some(ref t) = cfg.tpm2 {
                    println!(
                        "Device:     {} (label={}, alg={}, pcr={}, cert_ttl={}s, cache_ttl={}s)",
                        t.device_id,
                        t.label.as_deref().unwrap_or("-"),
                        t.algorithm,
                        t.pcr_list.as_deref().unwrap_or("none"),
                        t.cert_ttl_secs,
                        t.cache_ttl_secs
                    );
                    if let Some((c, rem)) = cached {
                        println!("RAM cert:   {} (valid for {}s remaining)", c.spiffe_id, rem);
                    } else {
                        println!(
                            "RAM cert:   not cached (next command will sign TPM 2.0 challenge)"
                        );
                    }
                } else {
                    println!("Device:     not enrolled (run `vakhta auth init-tpm`)");
                }
            }
            Ok(())
        }
        AuthCommands::Refresh { json: as_json } => {
            let tpm = cfg.tpm2.as_ref().ok_or_else(|| {
                CliError::InvalidArg(
                    "TPM 2.0 auth is not configured in `~/.config/vakhta/config.toml`; run `vakhta auth init-tpm` first".into(),
                )
            })?;
            let server = cli
                .server
                .clone()
                .or(cfg.server.clone())
                .unwrap_or_else(|| "https://127.0.0.1:8443".to_string());
            let tls_ca = cli.tls_ca.clone().or(cfg.tls_ca.clone());
            let cert =
                tpm_auth::authenticate_with_tpm2(&server, tls_ca.as_deref(), tpm, true).await?;
            if *as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "device_id": cert.device_id,
                        "spiffe_id": cert.spiffe_id,
                        "not_after_unix": cert.not_after_unix,
                        "cert_path": cert.cert_path.display().to_string(),
                    }))?
                );
            } else {
                println!(
                    "TPM 2.0 challenge verified for {} -> minted {} (expires unix {})",
                    cert.device_id, cert.spiffe_id, cert.not_after_unix
                );
            }
            Ok(())
        }
        AuthCommands::InitTpm {
            label,
            cert_ttl_secs,
            cache_ttl_secs,
            tcti,
            pcr_list,
            system,
            force,
            json: as_json,
        } => {
            let target_cfg_path = if *system {
                tpm_auth::system_config_path()
            } else if std::env::var("VAKHTA_CONFIG")
                .ok()
                .is_some_and(|s| !s.trim().is_empty())
            {
                cfg_path.clone()
            } else {
                tpm_auth::user_config_path()
            };
            let fallback = fallback_local_vm_pki_paths();
            let server = cli
                .server
                .clone()
                .or(cfg.server.clone())
                .or_else(|| fallback.as_ref().map(|(s, _, _, _)| s.clone()))
                .unwrap_or_else(|| "https://127.0.0.1:8443".to_string());
            let source_ca = cli
                .tls_ca
                .clone()
                .or(cfg.tls_ca.clone())
                .or_else(|| fallback.as_ref().map(|(_, ca, _, _)| ca.clone()));

            let (boot_cert, boot_key) = if cli.tls_cert.is_some() || cli.tls_key.is_some() {
                (cli.tls_cert.clone(), cli.tls_key.clone())
            } else if let Some(ref existing_tpm) = cfg.tpm2 {
                let c = tpm_auth::authenticate_with_tpm2(
                    &server,
                    source_ca.as_deref(),
                    existing_tpm,
                    false,
                )
                .await?;
                (Some(c.cert_path), Some(c.key_path))
            } else if let Some((_, _, cert, key)) = fallback {
                (Some(cert), Some(key))
            } else {
                (None, None)
            };

            let bootstrap_client = VakhtaClient::connect(&ClientConnectionConfig {
                server: server.clone(),
                tls_ca: source_ca.clone(),
                tls_cert: boot_cert,
                tls_key: boot_key,
            })?;
            let auth_headers =
                build_auth_headers(cli.spiffe_id.as_deref(), cli.step_up_token.as_deref());

            let cfg_dir = target_cfg_path
                .parent()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            let key_dir = cfg_dir.join("tpm2");
            let existing_pub = key_dir.join("device.pub");
            let existing_priv = key_dir.join("device.priv");
            let existing_pem = key_dir.join("device.pub.pem");
            let clean_pcr = pcr_list.as_deref().map(str::trim).filter(|s| !s.is_empty());

            let generated = if !*force
                && clean_pcr.is_none()
                && existing_pub.is_file()
                && existing_priv.is_file()
                && existing_pem.is_file()
            {
                let public_key_pem = fs::read_to_string(&existing_pem)?;
                let attestation = tpm_auth::certify_tpm2_key(
                    &existing_pub,
                    &existing_priv,
                    tcti.as_deref(),
                    None,
                )
                .ok();
                tpm_auth::GeneratedTpmKey {
                    key_pub: existing_pub,
                    key_priv: existing_priv,
                    public_key_pem_path: existing_pem,
                    public_key_pem,
                    attestation,
                }
            } else {
                tpm_auth::generate_tpm2_signing_key(&key_dir, tcti.as_deref(), clean_pcr, *system)?
            };

            let resolved_tcti = tpm_auth::resolve_tcti(tcti.as_deref());
            let attestation_json = match generated.attestation {
                Some(ref bundle) => bundle.to_json(&resolved_tcti),
                None => json!({
                    "source": "tpm2_createprimary_owner_ecc256",
                    "tcti": resolved_tcti,
                    "pcr_list": clean_pcr,
                }),
            };

            let dev_label = label.clone().unwrap_or_else(default_host_label);
            let enrolled = send_json_request_with_headers(
                &bootstrap_client,
                Method::POST,
                "/v1/auth/devices",
                Some(json!({
                    "label": dev_label,
                    "key_kind": "tpm2",
                    "algorithm": "ecdsa_p256_sha256",
                    "public_key_pem": generated.public_key_pem,
                    "attestation": attestation_json,
                    "max_cert_ttl_secs": (*cert_ttl_secs).max(3600),
                })),
                &auth_headers,
            )
            .await?;

            let device_id = enrolled["device_id"]
                .as_str()
                .ok_or_else(|| CliError::Http("enroll response missing device_id".into()))?
                .to_string();

            let final_ca = if let Some(ref src_ca) = source_ca {
                fs::create_dir_all(&cfg_dir)?;
                let dst_ca = cfg_dir.join("ca.pem");
                if src_ca != &dst_ca {
                    fs::copy(src_ca, &dst_ca)?;
                }
                if *system {
                    use std::os::unix::fs::PermissionsExt as _;
                    let _ = fs::set_permissions(&dst_ca, fs::Permissions::from_mode(0o644));
                }
                Some(dst_ca)
            } else {
                None
            };

            let tpm_cfg = tpm_auth::Tpm2AuthConfig {
                device_id: device_id.clone(),
                label: Some(dev_label.clone()),
                key_pub: generated.key_pub,
                key_priv: generated.key_priv,
                public_key_pem: Some(generated.public_key_pem_path),
                algorithm: "ecdsa_p256_sha256".to_string(),
                cert_ttl_secs: *cert_ttl_secs,
                cache_ttl_secs: *cache_ttl_secs,
                tcti: tcti.clone(),
                pcr_list: clean_pcr.map(ToString::to_string),
            };
            tpm_auth::write_cli_config_with_tpm2(
                &target_cfg_path,
                &server,
                final_ca.as_deref(),
                &tpm_cfg,
                *system,
            )?;

            let verified =
                tpm_auth::authenticate_with_tpm2(&server, final_ca.as_deref(), &tpm_cfg, true)
                    .await?;

            if *as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "enrolled": enrolled,
                        "config_path": target_cfg_path.display().to_string(),
                        "verified_spiffe_id": verified.spiffe_id,
                        "not_after_unix": verified.not_after_unix,
                    }))?
                );
            } else {
                let att_ok = enrolled["attestation"]["verification"]["verified"]
                    .as_bool()
                    .unwrap_or(false);
                let pcr_ok = enrolled["attestation"]["verification"]["pcr_policy_bound"]
                    .as_bool()
                    .unwrap_or(false);
                println!("Enrolled TPM 2.0 device: {device_id} (label={dev_label})");
                println!(
                    "Hardware attestation:    verified={att_ok}, pcr_policy_bound={pcr_ok}, pcr_list={}",
                    clean_pcr.unwrap_or("none")
                );
                println!("Wrote CLI config:        {}", target_cfg_path.display());
                println!(
                    "Verified TPM challenge:  {} (ephemeral P-384 cert cached in RAM)",
                    verified.spiffe_id
                );
            }
            Ok(())
        }
    }
}

async fn run(cli: Cli) -> Result<(), CliError> {
    // Handle local-first commands and flag validation before opening an authenticated control-plane client.
    match &cli.command {
        Commands::Auth { action } => return run_auth_command(&cli, action).await,
        Commands::WatchUrl {
            session_id,
            ttl,
            guest_id,
            relay,
            invite_secret,
            invite_secret_file,
            json: as_json,
        } => {
            return run_watch_url(
                session_id.as_deref(),
                *ttl,
                guest_id.as_deref(),
                relay,
                invite_secret.as_deref(),
                invite_secret_file.as_deref(),
                *as_json,
            )
            .await;
        }
        Commands::OmpHold {
            socket,
            pid_file,
            cols,
            rows,
            command,
        } => {
            let code = omp_pty::run_hold(socket, pid_file.as_deref(), *cols, *rows, command)
                .await
                .map_err(CliError::Io)?;
            std::process::exit(code);
        }
        Commands::OmpAttach { socket } => {
            let code = omp_pty::run_attach(socket).await.map_err(CliError::Io)?;
            std::process::exit(code);
        }
        Commands::Attach {
            pty: true,
            json: true,
            ..
        } => {
            return Err(CliError::Http(
                "--json is not supported with --pty attach mode".into(),
            ));
        }
        _ => {}
    }

    let client = client_from_cli(&cli).await?;
    let auth_headers = build_auth_headers(cli.spiffe_id.as_deref(), cli.step_up_token.as_deref());
    match cli.command {
        Commands::New(args) => {
            let joined_prompt = args.prompt.join(" ");
            let initial_prompt = if joined_prompt.trim().is_empty() {
                None
            } else {
                Some(joined_prompt)
            };
            let classification = if args.group.is_some() || args.facet.is_some() {
                Some(SessionClassification {
                    group: args.group.unwrap_or_else(|| "ungrouped".to_string()),
                    facet: args.facet.unwrap_or_else(|| "general".to_string()),
                    description: String::new(),
                    progress: 0.0,
                    related_sessions: Vec::new(),
                    updated_at_ms: now_ms(),
                })
            } else {
                None
            };

            let mut body = serde_json::Map::new();
            if let Some(id) = args.id {
                body.insert("session_id".to_string(), json!(id));
            }
            if let Some(host) = args.host {
                body.insert("host_id".to_string(), json!(host));
            }
            if args.pin {
                body.insert("pin_host".to_string(), json!(true));
            }
            if let Some(ref prompt) = initial_prompt {
                body.insert("initial_prompt".to_string(), json!(prompt));
            }
            if let Some(cls) = classification {
                body.insert("classification".to_string(), serde_json::to_value(cls)?);
            }
            if !args.tags.is_empty() {
                body.insert("tags".to_string(), json!(args.tags));
            }

            let mut resp = send_json_request_with_headers(
                &client,
                Method::POST,
                "/v1/sessions",
                Some(Value::Object(body)),
                &auth_headers,
            )
            .await?;

            let created_id = resp["session"]["session_id"]
                .as_str()
                .ok_or_else(|| CliError::Http("server response missing session_id".into()))?
                .to_string();

            if let Some(driver_id) = args
                .driver_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let tools_norm = args.driver_tools.trim().to_ascii_lowercase();
                if tools_norm != "remote" && tools_norm != "local" {
                    return Err(CliError::Http(format!(
                        "invalid --driver-tools value '{tools_norm}'; expected 'remote' or 'local'"
                    )));
                }
                let acq_resp = send_json_request_with_headers(
                    &client,
                    Method::POST,
                    &format!("/v1/sessions/{created_id}/driver/acquire"),
                    Some(json!({
                        "driver_id": driver_id,
                        "tool_locality": tools_norm,
                        "lease_ttl_ms": args.driver_ttl_secs.max(5) * 1000,
                        "drain_timeout_ms": 5000,
                        "force": false,
                    })),
                    &auth_headers,
                )
                .await?;
                resp = acq_resp;
            }

            if args.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                print!(
                    "{}",
                    format_new_session_styled(&resp, initial_prompt.as_deref(), use_color())
                );
            }
            if args.pty {
                run_attach_pty(&client, &created_id, false, None, None, None, &auth_headers)
                    .await?;
            } else if args.attach {
                run_attach(
                    &client,
                    &created_id,
                    false,
                    0,
                    "operator",
                    false,
                    args.json,
                    &auth_headers,
                )
                .await?;
            }
        }
        Commands::Rm { ids, json: as_json } => {
            let mut results = Vec::with_capacity(ids.len());
            for id in ids {
                let val = send_json_request_with_headers(
                    &client,
                    Method::DELETE,
                    &format!("/v1/sessions/{id}"),
                    None,
                    &auth_headers,
                )
                .await?;
                if as_json {
                    results.push(val);
                } else {
                    let deleted_id = val["session_id"].as_str().unwrap_or(&id);
                    println!("Removed {deleted_id}");
                }
            }
            if as_json {
                println!("{}", serde_json::to_string_pretty(&results)?);
            }
        }
        Commands::Pin {
            id,
            host,
            force,
            reason,
            json: as_json,
        } => {
            let mut body = serde_json::Map::new();
            body.insert("host_id".to_string(), json!(host));
            body.insert("force_migrate".to_string(), json!(force));
            if let Some(r) = reason {
                body.insert("reason".to_string(), json!(r));
            }
            let val = send_json_request_with_headers(
                &client,
                Method::POST,
                &format!("/v1/sessions/{id}/pin"),
                Some(Value::Object(body)),
                &auth_headers,
            )
            .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                let sid = val["session"]["session_id"].as_str().unwrap_or(&id);
                let pinned = val["session"]["pinned_host_id"].as_str().unwrap_or(&host);
                let epoch = val["session"]["epoch"].as_u64().unwrap_or(0);
                if val["migrated"].as_bool().unwrap_or(false) {
                    println!("Pinned {sid} to {pinned} (forced migration, epoch {epoch})");
                } else {
                    println!("Pinned {sid} to {pinned} (epoch {epoch})");
                }
            }
        }
        Commands::Unpin { id, json: as_json } => {
            let val = send_json_request_with_headers(
                &client,
                Method::DELETE,
                &format!("/v1/sessions/{id}/pin"),
                None,
                &auth_headers,
            )
            .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                let sid = val["session"]["session_id"].as_str().unwrap_or(&id);
                println!("Unpinned {sid}");
            }
        }
        Commands::Sessions { tag, json: as_json } => {
            let path = match tag.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(t) => format!("/v1/sessions?tag={}", percent_encode_query(t)),
                None => "/v1/sessions".to_string(),
            };
            let val =
                send_json_request_with_headers(&client, Method::GET, &path, None, &auth_headers)
                    .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                let list = val.as_array().cloned().unwrap_or_default();
                print!(
                    "{}",
                    format_grouped_sessions_styled(&list, use_color(), now_ms())
                );
            }
        }
        Commands::Tag {
            id,
            add,
            remove,
            set,
            json: as_json,
        } => {
            let mut body = serde_json::Map::new();
            if !add.is_empty() {
                body.insert("add".to_string(), json!(add));
            }
            if !remove.is_empty() {
                body.insert("remove".to_string(), json!(remove));
            }
            if let Some(replace) = set {
                body.insert("replace".to_string(), json!(replace));
            }
            let val = send_json_request_with_headers(
                &client,
                Method::POST,
                &format!("/v1/sessions/{id}/tags"),
                Some(Value::Object(body)),
                &auth_headers,
            )
            .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                let tags: Vec<&str> = val["session"]["tags"]
                    .as_array()
                    .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                let applied = val["applied_tag_shares"]
                    .as_array()
                    .map(Vec::len)
                    .unwrap_or(0);
                println!(
                    "Updated tags for {id}: [{}] ({applied} default share(s) active)",
                    tags.join(", ")
                );
            }
        }
        Commands::Share { action } => match action {
            ShareCommands::Add {
                session_id,
                grantee_spiffe_id,
                mode,
                billing_mode,
                cost_pct,
                json: as_json,
            } => {
                let mut body = serde_json::Map::new();
                body.insert("grantee_spiffe_id".to_string(), json!(grantee_spiffe_id));
                body.insert("mode".to_string(), json!(mode));
                body.insert("grantee_cost_pct".to_string(), json!(cost_pct));
                if let Some(bm) = billing_mode {
                    body.insert("billing_mode".to_string(), json!(bm));
                }
                let val = send_json_request_with_headers(
                    &client,
                    Method::POST,
                    &format!("/v1/sessions/{session_id}/shares"),
                    Some(Value::Object(body)),
                    &auth_headers,
                )
                .await?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&val)?);
                } else {
                    println!(
                        "Shared {session_id} with {} (share_id={}, mode={}, status={})",
                        val["grantee_spiffe_id"]
                            .as_str()
                            .unwrap_or(&grantee_spiffe_id),
                        val["share_id"].as_str().unwrap_or("-"),
                        val["mode"].as_str().unwrap_or(&mode),
                        val["status"].as_str().unwrap_or("-")
                    );
                }
            }
            ShareCommands::List {
                session_id,
                json: as_json,
            } => {
                let val = send_json_request_with_headers(
                    &client,
                    Method::GET,
                    &format!("/v1/sessions/{session_id}/shares"),
                    None,
                    &auth_headers,
                )
                .await?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&val)?);
                } else {
                    let list = val.as_array().cloned().unwrap_or_default();
                    if list.is_empty() {
                        println!("No shares for {session_id}.");
                    } else {
                        for s in list {
                            println!(
                                "{}  {}  mode={}  status={}",
                                s["share_id"].as_str().unwrap_or("-"),
                                s["grantee_spiffe_id"].as_str().unwrap_or("-"),
                                s["mode"].as_str().unwrap_or("-"),
                                s["status"].as_str().unwrap_or("-")
                            );
                        }
                    }
                }
            }
            ShareCommands::TagRule { action } => match action {
                TagShareRuleCommands::Add {
                    tag,
                    grantee_spiffe_id,
                    mode,
                    billing_mode,
                    cost_pct,
                    no_apply_existing,
                    json: as_json,
                } => {
                    let mut body = serde_json::Map::new();
                    body.insert("tag".to_string(), json!(tag));
                    body.insert("grantee_spiffe_id".to_string(), json!(grantee_spiffe_id));
                    body.insert("mode".to_string(), json!(mode));
                    body.insert("grantee_cost_pct".to_string(), json!(cost_pct));
                    body.insert("apply_existing".to_string(), json!(!no_apply_existing));
                    if let Some(bm) = billing_mode {
                        body.insert("billing_mode".to_string(), json!(bm));
                    }
                    let val = send_json_request_with_headers(
                        &client,
                        Method::POST,
                        "/v1/shares/tag-rules",
                        Some(Value::Object(body)),
                        &auth_headers,
                    )
                    .await?;
                    if as_json {
                        println!("{}", serde_json::to_string_pretty(&val)?);
                    } else {
                        let applied = val["applied_sessions"]
                            .as_array()
                            .map(Vec::len)
                            .unwrap_or(0);
                        println!(
                            "Saved tag share rule {} (tag={}, grantee={}, mode={}, applied to {applied} existing session(s))",
                            val["rule"]["rule_id"].as_str().unwrap_or("-"),
                            val["rule"]["tag"].as_str().unwrap_or(&tag),
                            val["rule"]["grantee_spiffe_id"]
                                .as_str()
                                .unwrap_or(&grantee_spiffe_id),
                            val["rule"]["mode"].as_str().unwrap_or(&mode)
                        );
                    }
                }
                TagShareRuleCommands::List { json: as_json } => {
                    let val = send_json_request_with_headers(
                        &client,
                        Method::GET,
                        "/v1/shares/tag-rules",
                        None,
                        &auth_headers,
                    )
                    .await?;
                    if as_json {
                        println!("{}", serde_json::to_string_pretty(&val)?);
                    } else {
                        let list = val.as_array().cloned().unwrap_or_default();
                        if list.is_empty() {
                            println!("No default tag share rules configured.");
                        } else {
                            for r in list {
                                println!(
                                    "{}  tag={}  grantee={}  mode={}",
                                    r["rule_id"].as_str().unwrap_or("-"),
                                    r["tag"].as_str().unwrap_or("-"),
                                    r["grantee_spiffe_id"].as_str().unwrap_or("-"),
                                    r["mode"].as_str().unwrap_or("-")
                                );
                            }
                        }
                    }
                }
                TagShareRuleCommands::Rm {
                    rule_id,
                    json: as_json,
                } => {
                    let val = send_json_request_with_headers(
                        &client,
                        Method::DELETE,
                        &format!("/v1/shares/tag-rules/{rule_id}"),
                        None,
                        &auth_headers,
                    )
                    .await?;
                    if as_json {
                        println!("{}", serde_json::to_string_pretty(&val)?);
                    } else {
                        println!("Deleted tag share rule {rule_id}");
                    }
                }
            },
        },
        Commands::Runners { json: as_json } => {
            let val = send_json_request_with_headers(
                &client,
                Method::GET,
                "/v1/runners",
                None,
                &auth_headers,
            )
            .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                let list = val.as_array().cloned().unwrap_or_default();
                print!("{}", format_runners_styled(&list, use_color(), now_ms()));
            }
        }
        Commands::Login(args) => {
            llm_cli::run_login(&client, args, &auth_headers).await?;
        }
        Commands::Llm { action } => {
            llm_cli::run_llm_command(&client, action, &auth_headers).await?;
        }
        Commands::LlmRoutes { json } => {
            llm_cli::run_llm_command(
                &client,
                llm_cli::LlmCommands::Routes { json },
                &auth_headers,
            )
            .await?;
        }
        Commands::LlmBudgets { json } => {
            llm_cli::run_llm_command(
                &client,
                llm_cli::LlmCommands::Budgets { json },
                &auth_headers,
            )
            .await?;
        }
        Commands::Attach {
            id,
            read_only,
            since_seq,
            by,
            pty,
            cmd,
            rows,
            cols,
            summary_only,
            json: as_json,
        } => {
            if pty {
                run_attach_pty(&client, &id, read_only, cmd, rows, cols, &auth_headers).await?;
            } else {
                run_attach(
                    &client,
                    &id,
                    read_only,
                    since_seq,
                    &by,
                    summary_only,
                    as_json,
                    &auth_headers,
                )
                .await?;
            }
        }
        Commands::Auth { .. }
        | Commands::WatchUrl { .. }
        | Commands::OmpHold { .. }
        | Commands::OmpAttach { .. } => {
            unreachable!("handled before client setup")
        }
        Commands::Devices { action } => match action {
            DeviceCommands::List { json: as_json } => {
                let val = send_json_request_with_headers(
                    &client,
                    Method::GET,
                    "/v1/auth/devices",
                    None,
                    &auth_headers,
                )
                .await?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&val)?);
                } else {
                    let list = val.as_array().cloned().unwrap_or_default();
                    if list.is_empty() {
                        println!("No hardware devices enrolled.");
                    } else {
                        for dev in list {
                            let id = dev["device_id"].as_str().unwrap_or("?");
                            let label = dev["label"].as_str().unwrap_or("?");
                            let kind = dev["key_kind"].as_str().unwrap_or("?");
                            let alg = dev["algorithm"].as_str().unwrap_or("?");
                            let fp = dev["public_key_fingerprint"].as_str().unwrap_or("?");
                            let short_fp: String = fp.chars().take(24).collect();
                            let ttl = dev["max_cert_ttl_secs"].as_u64().unwrap_or(0);
                            println!(
                                "{id}  [{kind} · {alg}]  label={label}  max_ttl={ttl}s  fp={short_fp}..."
                            );
                        }
                    }
                }
            }
            DeviceCommands::Enroll {
                label,
                key_kind,
                public_key_file,
                permissions,
                max_cert_ttl_secs,
                json: as_json,
            } => {
                let public_key_pem = fs::read_to_string(&public_key_file)?;
                let mut body = serde_json::Map::new();
                body.insert("label".to_string(), json!(label));
                body.insert("key_kind".to_string(), json!(key_kind));
                body.insert("public_key_pem".to_string(), json!(public_key_pem));
                if !permissions.is_empty() {
                    body.insert("default_permissions".to_string(), json!(permissions));
                }
                if let Some(ttl) = max_cert_ttl_secs {
                    body.insert("max_cert_ttl_secs".to_string(), json!(ttl));
                }
                let val = send_json_request_with_headers(
                    &client,
                    Method::POST,
                    "/v1/auth/devices",
                    Some(Value::Object(body)),
                    &auth_headers,
                )
                .await?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&val)?);
                } else {
                    println!(
                        "Enrolled {} ({}) fp={}",
                        val["device_id"].as_str().unwrap_or("?"),
                        val["key_kind"].as_str().unwrap_or("?"),
                        val["public_key_fingerprint"].as_str().unwrap_or("?")
                    );
                }
            }
            DeviceCommands::SetPermissions {
                device_id,
                permissions,
                add,
                unrestricted,
                json: as_json,
            } => {
                if !unrestricted && permissions.is_empty() {
                    return Err(CliError::InvalidArg(
                        "pass at least one --perm <PERM>, or --unrestricted".into(),
                    ));
                }
                let effective_perms = if unrestricted {
                    Vec::new()
                } else {
                    permissions
                };
                let val = send_json_request_with_headers(
                    &client,
                    Method::PATCH,
                    &format!("/v1/auth/devices/{device_id}/permissions"),
                    Some(json!({
                        "permissions": effective_perms,
                        "merge": add,
                    })),
                    &auth_headers,
                )
                .await?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&val)?);
                } else {
                    let perms: Vec<&str> = val["default_permissions"]
                        .as_array()
                        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                        .unwrap_or_default();
                    let desc = if perms.is_empty() {
                        "(unrestricted — owner Cedar policy)".to_string()
                    } else {
                        perms.join(", ")
                    };
                    println!(
                        "Updated permissions for {} ({}): {}",
                        val["device_id"].as_str().unwrap_or(&device_id),
                        val["label"].as_str().unwrap_or("?"),
                        desc
                    );
                }
            }
            DeviceCommands::Revoke {
                device_id,
                json: as_json,
            } => {
                let val = send_json_request_with_headers(
                    &client,
                    Method::DELETE,
                    &format!("/v1/auth/devices/{}", percent_encode_query(&device_id)),
                    None,
                    &auth_headers,
                )
                .await?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&val)?);
                } else {
                    println!("Revoked hardware device {device_id}");
                }
            }
        },
        Commands::Steer {
            id,
            prompt,
            request_id,
            by,
        } => {
            let req_id = request_id.unwrap_or_else(|| format!("steer-{}", now_ms()));
            let resp = send_json_request_with_headers(
                &client,
                Method::POST,
                &format!("/v1/sessions/{id}/steer"),
                Some(json!({
                    "request_id": req_id,
                    "prompt": prompt,
                    "requested_by": by,
                })),
                &auth_headers,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::Override(args) => {
            let resp = send_json_request_with_headers(
                &client,
                Method::POST,
                &format!("/v1/sessions/{}/override", args.id),
                Some(json!({
                    "group": args.group,
                    "facet": args.facet,
                    "description": args.description,
                    "progress": args.progress,
                    "overridden_by": args.by,
                    "context_snippet": args.context,
                })),
                &auth_headers,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::Trust {
            scope,
            mode,
            target,
        } => {
            let trust_scope = match scope {
                CliTrustScope::Global => TrustScope::Global,
                CliTrustScope::Host => {
                    let h = target.ok_or_else(|| {
                        CliError::InvalidArg("--target <host-id> is required for host scope".into())
                    })?;
                    TrustScope::Host(HostId::new(h))
                }
                CliTrustScope::Session => {
                    let s = target.ok_or_else(|| {
                        CliError::InvalidArg(
                            "--target <session-id> is required for session scope".into(),
                        )
                    })?;
                    TrustScope::Session(SessionId::new(s))
                }
            };
            let trust_mode = match mode {
                CliTrustMode::Trusted => TrustMode::Trusted,
                CliTrustMode::Untrusted => TrustMode::Untrusted,
            };
            let resp = send_json_request_with_headers(
                &client,
                Method::POST,
                "/v1/trust-mode",
                Some(json!({
                    "scope": trust_scope,
                    "mode": trust_mode,
                })),
                &auth_headers,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::Approve { req_id, by } => {
            let resp = send_json_request_with_headers(
                &client,
                Method::POST,
                &format!("/v1/approvals/{req_id}/resolve"),
                Some(json!({
                    "approved": true,
                    "actor": by,
                })),
                &auth_headers,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::Reject { req_id, by, reason } => {
            let resp = send_json_request_with_headers(
                &client,
                Method::POST,
                &format!("/v1/approvals/{req_id}/resolve"),
                Some(json!({
                    "approved": false,
                    "actor": by,
                    "reason": reason,
                })),
                &auth_headers,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::Memory { action } => match action {
            MemoryCommands::Note {
                session,
                content,
                scope,
                provenance,
                summary_block,
            } => {
                let parsed_scope = parse_scope(&scope)?;
                let prov: Provenance = provenance.into();
                let resp = send_json_request_with_headers(
                    &client,
                    Method::POST,
                    "/v1/memory/notes",
                    Some(json!({
                        "session_id": session,
                        "scope": parsed_scope,
                        "provenance": prov,
                        "content": content,
                        "summary_block_id": summary_block,
                    })),
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
            MemoryCommands::Query {
                text,
                session,
                scope,
                limit,
            } => {
                let parsed_scope = parse_scope(&scope)?;
                let resp = send_json_request_with_headers(
                    &client,
                    Method::POST,
                    "/v1/memory/query",
                    Some(json!({
                        "requesting_session": session,
                        "scope": parsed_scope,
                        "query_text": text,
                        "limit": limit,
                    })),
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
            MemoryCommands::Useful {
                note_id,
                rater,
                weight,
            } => {
                let resp = send_json_request_with_headers(
                    &client,
                    Method::POST,
                    "/v1/memory/feedback",
                    Some(json!({
                        "note_id": note_id,
                        "rater_session": rater,
                        "kind": FeedbackKind::Useful,
                        "weight": weight,
                    })),
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
            MemoryCommands::Dangerous {
                note_id,
                rater,
                reason,
            } => {
                let resp = send_json_request_with_headers(
                    &client,
                    Method::POST,
                    "/v1/memory/feedback",
                    Some(json!({
                        "note_id": note_id,
                        "rater_session": rater,
                        "kind": FeedbackKind::Dangerous,
                        "weight": 1.0,
                        "reason": reason,
                    })),
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
            MemoryCommands::Scrub {
                note_id,
                by,
                reason,
            } => {
                let resp = send_json_request_with_headers(
                    &client,
                    Method::POST,
                    &format!("/v1/memory/scrub/{note_id}"),
                    Some(json!({
                        "actor": by,
                        "reason": reason,
                    })),
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
        },
        Commands::CertSign(args) => {
            let raw_spiffe = cli.spiffe_id.as_deref().ok_or_else(|| {
                CliError::InvalidArg("--spiffe-id is required for cert-sign".into())
            })?;
            let identity = SpiffeIdentity::parse(raw_spiffe)
                .map_err(|err| CliError::InvalidArg(err.to_string()))?;
            let key_kind: HardwareKeyKind = args.key_kind.into();
            let mut headers = vec![("x-spiffe-id", identity.to_uri())];
            if let Some(jwt) = args.jwt_svid {
                if !jwt.trim().is_empty() {
                    headers.push(("authorization", format!("Bearer {}", jwt.trim())));
                }
            }

            let resp = if let Some(pubkey_path) = args.ssh_pubkey_file {
                let public_key = fs::read_to_string(&pubkey_path)?;
                send_json_request_with_headers(
                    &client,
                    Method::POST,
                    "/v1/certs/sign-ssh",
                    Some(json!({
                        "public_key": public_key.trim(),
                        "metadata": {
                            "key_kind": key_kind,
                            "spiffe_id": identity.to_uri(),
                            "requested_ttl_secs": args.ttl_secs,
                        },
                        "valid_principals": args.principals,
                        "justification": args.justification,
                    })),
                    &headers,
                )
                .await?
            } else {
                let csr_pem = match args.csr_file {
                    Some(path) => fs::read_to_string(&path)?,
                    None => generate_ephemeral_csr(&identity)?,
                };
                send_json_request_with_headers(
                    &client,
                    Method::POST,
                    "/v1/certs/sign-csr",
                    Some(json!({
                        "csr_pem": csr_pem,
                        "metadata": {
                            "key_kind": key_kind,
                            "spiffe_id": identity.to_uri(),
                            "requested_ttl_secs": args.ttl_secs,
                        },
                        "justification": args.justification,
                    })),
                    &headers,
                )
                .await?
            };
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::Search(args) => {
            let mut path = format!(
                "/v1/search?q={}&limit={}",
                percent_encode_query(&args.query),
                args.limit
            );
            if let Some(ref sid) = args.session {
                path.push_str(&format!("&session_id={}", percent_encode_query(sid)));
            }
            if args.deep {
                path.push_str("&deep=true");
            }
            let val =
                send_json_request_with_headers(&client, Method::GET, &path, None, &auth_headers)
                    .await?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                let list = val.as_array().cloned().unwrap_or_default();
                print!("{}", format_search_hits_styled(&list, use_color()));
            }
        }
        Commands::Stepup { action } => match action {
            StepUpCommands::Challenge {
                action,
                resource,
                justification,
            } => {
                let raw_spiffe = cli.spiffe_id.as_deref().ok_or_else(|| {
                    CliError::InvalidArg("--spiffe-id is required for stepup challenge".into())
                })?;
                let guest_id = SpiffeIdentity::parse(raw_spiffe)
                    .map_err(|err| CliError::InvalidArg(err.to_string()))?;
                let stepup_action: StepUpAction = action.into();
                let headers = vec![("x-spiffe-id", guest_id.to_uri())];
                let resp = send_json_request_with_headers(
                    &client,
                    Method::POST,
                    "/v1/stepup/challenge",
                    Some(json!({
                        "guest_spiffe_id": guest_id.to_uri(),
                        "action": stepup_action,
                        "resource": resource,
                        "justification": justification,
                    })),
                    &headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
            StepUpCommands::Verify {
                challenge_id,
                approver_spiffe_id,
                method,
                grant_ttl_secs,
            } => {
                let approver = SpiffeIdentity::parse(&approver_spiffe_id)
                    .map_err(|err| CliError::InvalidArg(err.to_string()))?;
                let verification_method: StepUpVerificationMethod = method.into();
                let headers = vec![("x-spiffe-id", approver.to_uri())];
                let resp = send_json_request_with_headers(
                    &client,
                    Method::POST,
                    &format!("/v1/stepup/{challenge_id}/verify"),
                    Some(json!({
                        "approver_spiffe_id": approver.to_uri(),
                        "method": verification_method,
                        "grant_ttl_secs": grant_ttl_secs,
                    })),
                    &headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
            StepUpCommands::Reject {
                challenge_id,
                approver_spiffe_id,
            } => {
                let approver = SpiffeIdentity::parse(&approver_spiffe_id)
                    .map_err(|err| CliError::InvalidArg(err.to_string()))?;
                let headers = vec![("x-spiffe-id", approver.to_uri())];
                let resp = send_json_request_with_headers(
                    &client,
                    Method::POST,
                    &format!("/v1/stepup/{challenge_id}/reject"),
                    Some(json!({
                        "approver_spiffe_id": approver.to_uri(),
                    })),
                    &headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
            StepUpCommands::List => {
                let resp = send_json_request_with_headers(
                    &client,
                    Method::GET,
                    "/v1/stepup/challenges",
                    None,
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
        },
        Commands::TabRequests { action } => match action {
            TabRequestCommands::List { json: as_json } => {
                let val = send_json_request_with_headers(
                    &client,
                    Method::GET,
                    "/v1/tab-requests",
                    None,
                    &auth_headers,
                )
                .await?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&val)?);
                } else {
                    let list = val.as_array().cloned().unwrap_or_default();
                    print!("{}", format_tab_requests_styled(&list, use_color()));
                }
            }
            TabRequestCommands::Approve {
                id,
                read_only,
                narrow_permissions,
                deny_permissions,
                session_ids,
                ttl,
                grace,
                enroll_device,
                enroll_label,
                enroll_max_cert_ttl_secs,
                json: as_json,
            } => {
                let mut body = serde_json::Map::new();
                body.insert("read_only".to_string(), json!(read_only));
                if !narrow_permissions.is_empty() {
                    body.insert("narrow_permissions".to_string(), json!(narrow_permissions));
                }
                if !deny_permissions.is_empty() {
                    body.insert("deny_permissions".to_string(), json!(deny_permissions));
                }
                if !session_ids.is_empty() {
                    body.insert("session_ids".to_string(), json!(session_ids));
                }
                if let Some(secs) = ttl {
                    body.insert("ttl_secs".to_string(), json!(secs));
                }
                if let Some(g) = grace {
                    body.insert("reconnect_grace_secs".to_string(), json!(g));
                }
                if enroll_device {
                    body.insert("enroll_device".to_string(), json!(true));
                }
                if let Some(lbl) = enroll_label {
                    body.insert("enroll_label".to_string(), json!(lbl));
                }
                if let Some(max_ttl) = enroll_max_cert_ttl_secs {
                    body.insert("enroll_max_cert_ttl_secs".to_string(), json!(max_ttl));
                }
                let val = send_json_request_with_headers(
                    &client,
                    Method::POST,
                    &format!("/v1/tab-requests/{id}/approve"),
                    Some(Value::Object(body)),
                    &auth_headers,
                )
                .await?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&val)?);
                } else {
                    let req = &val["request"];
                    let sas = req["sas_code"].as_str().unwrap_or("?");
                    let who = req["requester_name"].as_str().unwrap_or("?");
                    let granted = req["granted_permissions"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .collect::<Vec<_>>()
                                .join(", ")
                        })
                        .unwrap_or_default();
                    let grace_s = req["reconnect_grace_secs"].as_u64().unwrap_or(30);
                    println!("Approved {id} for {who} (SAS {sas}, grace {grace_s}s)");
                    println!("  granted: {granted}");
                    if let Some(dev) = val["enrolled_device"].as_object() {
                        let dev_id = dev.get("device_id").and_then(Value::as_str).unwrap_or("?");
                        let kind = dev.get("key_kind").and_then(Value::as_str).unwrap_or("?");
                        println!("  enrolled hardware device: {dev_id} ({kind})");
                    }
                    if let Some(warn) = val["partial_grant_warning"].as_str() {
                        let (yellow, reset) = if use_color() {
                            ("\x1b[1;33m", "\x1b[0m")
                        } else {
                            ("", "")
                        };
                        eprintln!("{yellow}WARNING: {warn}{reset}");
                    }
                }
            }
            TabRequestCommands::Deny {
                id,
                reason,
                json: as_json,
            } => {
                let val = send_json_request_with_headers(
                    &client,
                    Method::POST,
                    &format!("/v1/tab-requests/{id}/deny"),
                    Some(json!({ "reason": reason })),
                    &auth_headers,
                )
                .await?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&val)?);
                } else {
                    println!("Denied {id}");
                }
            }
            TabRequestCommands::Revoke {
                id,
                reason,
                json: as_json,
            } => {
                let val = send_json_request_with_headers(
                    &client,
                    Method::POST,
                    &format!("/v1/tab-requests/{id}/revoke"),
                    Some(json!({ "reason": reason })),
                    &auth_headers,
                )
                .await?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&val)?);
                } else {
                    println!("Revoked {id}");
                }
            }
        },
        Commands::Compute { action } => match action {
            ComputeCommands::Hosts => {
                let val = send_json_request_with_headers(
                    &client,
                    Method::GET,
                    "/v1/compute/hosts",
                    None,
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
            ComputeCommands::Catalog => {
                let val = send_json_request_with_headers(
                    &client,
                    Method::GET,
                    "/v1/compute/catalog",
                    None,
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
            ComputeCommands::Quotas { provider } => {
                let path = match provider {
                    Some(p) => format!("/v1/compute/quotas/{}", p.trim()),
                    None => "/v1/compute/quotas".to_string(),
                };
                let val = send_json_request_with_headers(
                    &client,
                    Method::GET,
                    &path,
                    None,
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
            ComputeCommands::QuotaSet {
                provider,
                enabled,
                max_concurrent,
                max_daily,
                max_ttl_secs,
                daily_budget_cents,
                monthly_budget_cents,
                max_vcpus,
                allowed_regions,
                allowed_instance_types,
            } => {
                let path = format!("/v1/compute/quotas/{}", provider.trim());
                // Fetch current effective quota so partial flag updates preserve unspecified fields.
                let current = send_json_request_with_headers(
                    &client,
                    Method::GET,
                    &path,
                    None,
                    &auth_headers,
                )
                .await?;
                let mut cfg = current
                    .get("config")
                    .cloned()
                    .unwrap_or_else(|| json!({ "provider": provider.trim() }));
                if let Some(obj) = cfg.as_object_mut() {
                    obj.insert("provider".to_string(), json!(provider.trim()));
                    if let Some(v) = enabled {
                        obj.insert("enabled".to_string(), json!(v));
                    }
                    if let Some(v) = max_concurrent {
                        obj.insert("max_concurrent_leases".to_string(), json!(v));
                    }
                    if let Some(v) = max_daily {
                        obj.insert("max_daily_provisions".to_string(), json!(v));
                    }
                    if let Some(v) = max_ttl_secs {
                        obj.insert("max_ttl_secs".to_string(), json!(v));
                    }
                    if let Some(v) = daily_budget_cents {
                        obj.insert("daily_budget_usd_cents".to_string(), json!(v));
                    }
                    if let Some(v) = monthly_budget_cents {
                        obj.insert("monthly_budget_usd_cents".to_string(), json!(v));
                    }
                    if let Some(v) = max_vcpus {
                        obj.insert("max_vcpus_per_instance".to_string(), json!(v));
                    }
                    if !allowed_regions.is_empty() {
                        obj.insert("allowed_regions".to_string(), json!(allowed_regions));
                    }
                    if !allowed_instance_types.is_empty() {
                        obj.insert(
                            "allowed_instance_types".to_string(),
                            json!(allowed_instance_types),
                        );
                    }
                }
                let val = send_json_request_with_headers(
                    &client,
                    Method::PUT,
                    &path,
                    Some(cfg),
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
            ComputeCommands::QuotaReset { provider } => {
                let path = format!("/v1/compute/quotas/{}", provider.trim());
                let val = send_json_request_with_headers(
                    &client,
                    Method::DELETE,
                    &path,
                    None,
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
            ComputeCommands::Providers { provider } => {
                let path = match provider {
                    Some(p) => format!("/v1/compute/providers/{}", p.trim()),
                    None => "/v1/compute/providers".to_string(),
                };
                let val = send_json_request_with_headers(
                    &client,
                    Method::GET,
                    &path,
                    None,
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
            ComputeCommands::ProviderSet {
                provider,
                openbao_path,
                openbao_mount,
                enabled,
                settings,
            } => {
                let mut setting_map = serde_json::Map::new();
                for pair in settings {
                    let Some((k, v)) = pair.split_once('=') else {
                        return Err(CliError::InvalidArg(format!(
                            "invalid --setting '{pair}': expected KEY=VALUE"
                        )));
                    };
                    setting_map.insert(k.trim().to_string(), json!(v.trim()));
                }
                let path = format!("/v1/compute/providers/{}", provider.trim());
                let val = send_json_request_with_headers(
                    &client,
                    Method::PUT,
                    &path,
                    Some(json!({
                        "provider": provider.trim(),
                        "enabled": enabled,
                        "openbao_kv_mount": openbao_mount,
                        "openbao_kv_path": openbao_path,
                        "settings": setting_map,
                    })),
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
            ComputeCommands::ProviderReload => {
                let val = send_json_request_with_headers(
                    &client,
                    Method::POST,
                    "/v1/compute/providers/reload",
                    None,
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
            ComputeCommands::ProviderRm { provider } => {
                let path = format!("/v1/compute/providers/{}", provider.trim());
                let val = send_json_request_with_headers(
                    &client,
                    Method::DELETE,
                    &path,
                    None,
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
            ComputeCommands::Schedule {
                session,
                confidentiality,
                min_ram_mib,
                arch,
                workspace,
                heavy_build,
                driver_only,
            } => {
                let level: ConfidentialityLevel = confidentiality.into();
                let resp = send_json_request_with_headers(
                    &client,
                    Method::POST,
                    "/v1/compute/schedule",
                    Some(json!({
                        "session_id": session,
                        "confidentiality": level,
                        "required_arch": arch,
                        "min_ram_mib": min_ram_mib,
                        "needs_heavy_build": heavy_build,
                        "driver_only": driver_only,
                        "workspace_path": workspace,
                    })),
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
        },
        Commands::Nixbuild { action } => match action {
            NixbuildCommands::Submit {
                session,
                host,
                flake_ref,
                attr,
                system,
                cost,
                justification,
                request_id,
                deployment,
                flags,
            } => {
                let req_id = request_id.unwrap_or_else(|| format!("nixbuild-{}", now_ms()));
                let resp = send_json_request_with_headers(
                    &client,
                    Method::POST,
                    "/v1/providers/nixbuild/submit",
                    Some(json!({
                        "request_id": req_id,
                        "deployment": deployment,
                        "host_id": host,
                        "session_id": session,
                        "flake_ref": flake_ref,
                        "attr": attr,
                        "target_system": system,
                        "extra_flags": flags,
                        "justification": justification,
                        "estimated_cost_units": cost,
                    })),
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
        },
        Commands::Cloud { action } => match action {
            CloudCommands::Provision {
                provider,
                region,
                instance_type,
                session,
                confidentiality,
                cost,
                justification,
                host,
                ttl_secs,
                request_id,
                deployment,
            } => {
                let req_id = request_id.unwrap_or_else(|| format!("cloud-{}", now_ms()));
                let prov: CloudProviderKind = provider.into();
                let level: ConfidentialityLevel = confidentiality.into();
                let ttl_ms = ttl_secs.map(|s| s.saturating_mul(1_000));
                let resp = send_json_request_with_headers(
                    &client,
                    Method::POST,
                    "/v1/cloud/provision",
                    Some(json!({
                        "request_id": req_id,
                        "deployment": deployment,
                        "provider": prov,
                        "region": region,
                        "instance_type": instance_type,
                        "session_id": session,
                        "host_id": host,
                        "confidentiality": level,
                        "ttl_ms": ttl_ms,
                        "justification": justification,
                        "estimated_cost_units": cost,
                    })),
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
            CloudCommands::Instances => {
                let resp = send_json_request_with_headers(
                    &client,
                    Method::GET,
                    "/v1/cloud/instances",
                    None,
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
            CloudCommands::Attest {
                instance_id,
                tech,
                measurement,
                nonce,
                report_digest,
            } => {
                let technology: AttestationTech = tech.into();
                let digest = report_digest.unwrap_or_else(|| {
                    AttestationReport::compute_digest(technology, &measurement, &nonce)
                });
                let resp = send_json_request_with_headers(
                    &client,
                    Method::POST,
                    &format!("/v1/cloud/{instance_id}/attest"),
                    Some(json!({
                        "technology": technology,
                        "measurement_hex": measurement,
                        "nonce": nonce,
                        "report_digest_sha256": digest,
                    })),
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
            CloudCommands::Teardown {
                instance_id,
                by,
                reason,
            } => {
                let resp = send_json_request_with_headers(
                    &client,
                    Method::POST,
                    &format!("/v1/cloud/{instance_id}/teardown"),
                    Some(json!({
                        "actor": by,
                        "reason": reason,
                    })),
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
        },
        Commands::Pubsub { action } => match action {
            PubSubCommands::Publish {
                topic,
                session,
                host,
                summary,
                payload,
                provenance,
            } => {
                let payload_val = match payload {
                    Some(raw) => serde_json::from_str::<Value>(&raw)?,
                    None => json!({}),
                };
                let prov: Provenance = provenance.into();
                let resp = send_json_request_with_headers(
                    &client,
                    Method::POST,
                    "/v1/pubsub/publish",
                    Some(json!({
                        "topic": topic,
                        "publisher_session": session,
                        "publisher_host": host,
                        "summary": summary,
                        "payload": payload_val,
                        "provenance": prov,
                    })),
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
            PubSubCommands::Messages {
                topic,
                since_seq,
                limit,
            } => {
                let path = format!(
                    "/v1/pubsub/messages?topic={}&since_seq={since_seq}&limit={limit}",
                    percent_encode_query(&topic)
                );
                let resp = send_json_request_with_headers(
                    &client,
                    Method::GET,
                    &path,
                    None,
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
            PubSubCommands::Subscribe {
                topic,
                session,
                stream,
                since_seq,
            } => {
                let resp = send_json_request_with_headers(
                    &client,
                    Method::POST,
                    "/v1/pubsub/subscriptions",
                    Some(json!({
                        "session_id": session,
                        "topic": topic,
                    })),
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
                if stream {
                    run_pubsub_stream(&client, &topic, since_seq, &auth_headers).await?;
                }
            }
            PubSubCommands::Subscriptions { topic } => {
                let path = match topic {
                    Some(ref t) if !t.trim().is_empty() => {
                        format!("/v1/pubsub/subscriptions?topic={}", percent_encode_query(t))
                    }
                    _ => "/v1/pubsub/subscriptions".to_string(),
                };
                let resp = send_json_request_with_headers(
                    &client,
                    Method::GET,
                    &path,
                    None,
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
        },
        Commands::Escalate { req_id, tier } => {
            let target_tier: EscalationTier = tier.into();
            let resp = send_json_request_with_headers(
                &client,
                Method::POST,
                &format!("/v1/approvals/{req_id}/escalate"),
                Some(json!({
                    "tier": target_tier,
                })),
                &auth_headers,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        Commands::Driver { action } => match action {
            DriverCommands::Acquire {
                id,
                driver_id,
                tools,
                ttl_secs,
                drain_timeout_secs,
                force,
                json: as_json,
            } => {
                let drv_id = driver_id.unwrap_or_else(|| format!("cli-{}", std::process::id()));
                let effective_tools = tools.unwrap_or_else(resolve_default_tool_locality);
                let resp = send_json_request_with_headers(
                    &client,
                    Method::POST,
                    &format!("/v1/sessions/{id}/driver/acquire"),
                    Some(json!({
                        "driver_id": drv_id,
                        "tool_locality": effective_tools.as_str(),
                        "lease_ttl_ms": ttl_secs.saturating_mul(1_000),
                        "drain_timeout_ms": drain_timeout_secs.saturating_mul(1_000),
                        "force": force,
                    })),
                    &auth_headers,
                )
                .await?;
                if as_json {
                    println!("{}", serde_json::to_string(&resp)?);
                } else {
                    println!("{}", serde_json::to_string_pretty(&resp)?);
                }
            }
            DriverCommands::Heartbeat {
                id,
                driver_id,
                epoch,
                ttl_secs,
                tools,
                json: _,
            } => {
                let resp = send_json_request_with_headers(
                    &client,
                    Method::POST,
                    &format!("/v1/sessions/{id}/driver/heartbeat"),
                    Some(json!({
                        "driver_id": driver_id,
                        "epoch": epoch,
                        "lease_ttl_ms": ttl_secs.map(|s| s.saturating_mul(1_000)),
                        "tool_locality": tools.map(CliToolLocality::as_str),
                    })),
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string(&resp)?);
            }
            DriverCommands::Checkpoint {
                id,
                driver_id,
                epoch,
                checkpoint_file,
                summary,
                model,
                json: _,
            } => {
                let checkpoint_text = match checkpoint_file {
                    Some(path) => Some(fs::read_to_string(&path).map_err(|e| {
                        CliError::InvalidArg(format!("read checkpoint {}: {e}", path.display()))
                    })?),
                    None => None,
                };
                let resp = send_json_request_with_headers(
                    &client,
                    Method::POST,
                    &format!("/v1/sessions/{id}/driver/checkpoint"),
                    Some(json!({
                        "driver_id": driver_id,
                        "epoch": epoch,
                        "checkpoint_text": checkpoint_text,
                        "summary": summary,
                        "model": model,
                    })),
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string(&resp)?);
            }
            DriverCommands::Release {
                id,
                driver_id,
                epoch,
                checkpoint_file,
                summary,
                resume_on_runner,
                continuation_prompt,
                json: _,
            } => {
                let checkpoint_text = match checkpoint_file {
                    Some(path) => Some(fs::read_to_string(&path).map_err(|e| {
                        CliError::InvalidArg(format!("read checkpoint {}: {e}", path.display()))
                    })?),
                    None => None,
                };
                let resp = send_json_request_with_headers(
                    &client,
                    Method::POST,
                    &format!("/v1/sessions/{id}/driver/release"),
                    Some(json!({
                        "driver_id": driver_id,
                        "epoch": epoch,
                        "checkpoint_text": checkpoint_text,
                        "summary": summary,
                        "resume_on_runner": resume_on_runner,
                        "continuation_prompt": continuation_prompt,
                    })),
                    &auth_headers,
                )
                .await?;
                println!("{}", serde_json::to_string(&resp)?);
            }
        },
        Commands::Cas { action } => match action {
            CasCommands::Put {
                file,
                json: as_json,
            } => {
                let raw = fs::read(&file).map_err(|e| {
                    CliError::InvalidArg(format!("read file {}: {e}", file.display()))
                })?;
                let resp = post_raw_bytes_with_headers(
                    &client,
                    "/v1/cas",
                    "application/octet-stream",
                    raw,
                    &auth_headers,
                )
                .await?;
                if as_json {
                    println!("{}", serde_json::to_string(&resp)?);
                } else {
                    println!(
                        "{} ({} bytes)",
                        resp["blob_ref"].as_str().unwrap_or(""),
                        resp["bytes"].as_u64().unwrap_or(0)
                    );
                }
            }
            CasCommands::Get { digest, out } => {
                let hex = digest.strip_prefix("blob:sha256:").unwrap_or(&digest);
                let bytes =
                    get_raw_bytes_with_headers(&client, &format!("/v1/cas/{hex}"), &auth_headers)
                        .await?;
                if let Some(out_path) = out {
                    if let Some(parent) = out_path.parent() {
                        if !parent.as_os_str().is_empty() {
                            fs::create_dir_all(parent).map_err(|e| {
                                CliError::InvalidArg(format!(
                                    "create parent dir {}: {e}",
                                    parent.display()
                                ))
                            })?;
                        }
                    }
                    fs::write(&out_path, &bytes).map_err(|e| {
                        CliError::InvalidArg(format!("write {}: {e}", out_path.display()))
                    })?;
                } else {
                    let mut stdout = std::io::stdout();
                    stdout.write_all(&bytes)?;
                }
            }
        },
        Commands::LlmShim {
            id,
            bind,
            json: as_json,
        } => {
            let routes = fetch_public_routes(&client, &auth_headers)
                .await?
                .unwrap_or_default();
            let shim =
                LlmLoopbackShim::start_on(&bind, client.clone(), auth_headers.clone(), routes)
                    .await?;
            let route_views: Vec<Value> = shim
                .routes()
                .into_iter()
                .map(|r| {
                    let base_url = shim.route_base_url(&id, &r.name);
                    json!({
                        "name": r.name,
                        "protocol": r.protocol,
                        "base_url": base_url,
                        "base_url_env": r.base_url_env,
                        "api_key_env": r.api_key_env,
                        "model_env": r.model_env,
                        "models": r.models,
                    })
                })
                .collect();
            let ready = json!({
                "bind_addr": format!("127.0.0.1:{}", shim.port()),
                "port": shim.port(),
                "local_token": shim.local_token(),
                "session_id": id,
                "routes": route_views,
                "rpc": as_json,
            });
            if as_json {
                println!("{}", serde_json::to_string(&ready)?);
            } else {
                println!("{}", serde_json::to_string_pretty(&ready)?);
            }
            let _ = std::io::stdout().flush();

            // Periodically refresh routes, serve concurrent warm-mTLS NDJSON
            // control-plane RPC requests on stdin (when `--json` is enabled),
            // and exit cleanly on SIGINT/SIGTERM or stdin EOF.
            let refresh_period = std::time::Duration::from_secs(60);
            let mut refresh_tick = tokio::time::interval_at(
                tokio::time::Instant::now() + refresh_period,
                refresh_period,
            );
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            let mut stdin_reader = BufReader::new(tokio::io::stdin());
            let stdout_lock = Arc::new(tokio::sync::Mutex::new(tokio::io::stdout()));
            let mut stdin_line = String::new();
            loop {
                stdin_line.clear();
                tokio::select! {
                    _ = refresh_tick.tick() => {
                        let _ = shim.refresh_routes().await;
                    }
                    _ = tokio::signal::ctrl_c() => break,
                    _ = async {
                        if let Some(ref mut sig) = sigterm {
                            sig.recv().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => break,
                    res = stdin_reader.read_line(&mut stdin_line) => {
                        match res {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                if !as_json {
                                    continue;
                                }
                                let trimmed = stdin_line.trim();
                                if trimmed.is_empty() {
                                    continue;
                                }
                                let req: Value = match serde_json::from_str(trimmed) {
                                    Ok(v) => v,
                                    Err(err) => {
                                        let reply = json!({
                                            "id": Value::Null,
                                            "ok": false,
                                            "error": format!("invalid RPC JSON: {err}"),
                                        });
                                        if let Ok(encoded) = serde_json::to_string(&reply) {
                                            let mut out = stdout_lock.lock().await;
                                            let _ = out.write_all(encoded.as_bytes()).await;
                                            let _ = out.write_all(b"\n").await;
                                            let _ = out.flush().await;
                                        }
                                        continue;
                                    }
                                };
                                let req_id = req.get("id").cloned().unwrap_or(Value::Null);
                                let method_str = req
                                    .get("method")
                                    .and_then(Value::as_str)
                                    .unwrap_or("GET")
                                    .to_ascii_uppercase();
                                let http_method = match method_str.as_str() {
                                    "GET" => Some(Method::GET),
                                    "POST" => Some(Method::POST),
                                    "PUT" => Some(Method::PUT),
                                    "PATCH" => Some(Method::PATCH),
                                    "DELETE" => Some(Method::DELETE),
                                    _ => None,
                                };
                                let path = req
                                    .get("path")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string();
                                let body = req.get("body").cloned().filter(|v| !v.is_null());
                                let rpc_client = client.clone();
                                let rpc_headers = auth_headers.clone();
                                let rpc_stdout = Arc::clone(&stdout_lock);
                                tokio::spawn(async move {
                                    let reply = match (http_method, path.starts_with("/v1/")) {
                                        (Some(method), true) => {
                                            match send_json_request_with_headers(
                                                &rpc_client,
                                                method,
                                                &path,
                                                body,
                                                &rpc_headers,
                                            )
                                            .await
                                            {
                                                Ok(result) => json!({
                                                    "id": req_id,
                                                    "ok": true,
                                                    "result": result,
                                                }),
                                                Err(err) => json!({
                                                    "id": req_id,
                                                    "ok": false,
                                                    "error": err.to_string(),
                                                }),
                                            }
                                        }
                                        (None, _) => json!({
                                            "id": req_id,
                                            "ok": false,
                                            "error": format!("unsupported RPC method '{method_str}'"),
                                        }),
                                        (_, false) => json!({
                                            "id": req_id,
                                            "ok": false,
                                            "error": format!("invalid RPC path '{path}'"),
                                        }),
                                    };
                                    if let Ok(encoded) = serde_json::to_string(&reply) {
                                        let mut out = rpc_stdout.lock().await;
                                        let _ = out.write_all(encoded.as_bytes()).await;
                                        let _ = out.write_all(b"\n").await;
                                        let _ = out.flush().await;
                                    }
                                });
                            }
                        }
                    }
                }
            }
        }
        Commands::Mcp { id } => {
            let mut reader = BufReader::new(tokio::io::stdin());
            let mut stdout = tokio::io::stdout();
            let mut line = String::new();
            let path = format!("/v1/sessions/{id}/mcp");
            loop {
                line.clear();
                let n = reader.read_line(&mut line).await?;
                if n == 0 {
                    break;
                }
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let req: Value = match serde_json::from_str(trimmed) {
                    Ok(v) => v,
                    Err(err) => {
                        let out = serde_json::to_string(&json!({
                            "jsonrpc": "2.0",
                            "id": Value::Null,
                            "error": {
                                "code": -32700,
                                "message": format!("parse error: {err}")
                            }
                        }))?;
                        stdout.write_all(out.as_bytes()).await?;
                        stdout.write_all(b"\n").await?;
                        stdout.flush().await?;
                        continue;
                    }
                };
                let has_id = req.get("id").is_some();
                let req_id = req.get("id").cloned().unwrap_or(Value::Null);
                let reply = match send_json_request_with_headers(
                    &client,
                    Method::POST,
                    &path,
                    Some(req),
                    &auth_headers,
                )
                .await
                {
                    Ok(resp) => resp,
                    Err(err) => json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32000,
                            "message": format!("vakhta mcp bridge error: {err}")
                        }
                    }),
                };
                if has_id {
                    let out = serde_json::to_string(&reply)?;
                    stdout.write_all(out.as_bytes()).await?;
                    stdout.write_all(b"\n").await?;
                    stdout.flush().await?;
                }
            }
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    let _ = aws_lc_rs::default_provider().install_default();
    let cli = Cli::parse();
    if let Err(err) = run(cli).await {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_required_subcommands() {
        let cli = Cli::try_parse_from(["vakhta", "sessions"]).expect("sessions");
        assert!(matches!(
            cli.command,
            Commands::Sessions {
                tag: None,
                json: false
            }
        ));

        let cli = Cli::try_parse_from([
            "vakhta",
            "--server",
            "https://127.0.0.1:8443",
            "--tls-ca",
            "/etc/vakhta/ca.pem",
            "--tls-cert",
            "/etc/vakhta/client.pem",
            "--tls-key",
            "/etc/vakhta/client.key",
            "sessions",
            "--json",
        ])
        .expect("sessions https mtls json");
        assert_eq!(cli.server.as_deref(), Some("https://127.0.0.1:8443"));
        assert!(cli.tls_ca.is_some());
        assert!(cli.tls_cert.is_some());
        assert!(cli.tls_key.is_some());
        assert!(matches!(
            cli.command,
            Commands::Sessions {
                tag: None,
                json: true
            }
        ));

        let cli = Cli::try_parse_from([
            "vakhta", "attach", "sess-1", "--pty", "--cmd", "echo hi", "--rows", "40", "--cols",
            "120",
        ])
        .expect("attach pty");
        assert!(matches!(
            cli.command,
            Commands::Attach {
                pty: true,
                rows: Some(40),
                cols: Some(120),
                ..
            }
        ));

        let cli = Cli::try_parse_from(["vakhta", "attach", "sess-1", "--pty"])
            .expect("attach pty auto-size");
        assert!(matches!(
            cli.command,
            Commands::Attach {
                pty: true,
                rows: None,
                cols: None,
                ..
            }
        ));

        let cli = Cli::try_parse_from(["vakhta", "rm", "sess-a", "sess-b", "--json"])
            .expect("rm multiple");
        match cli.command {
            Commands::Rm { ids, json } => {
                assert_eq!(ids, vec!["sess-a".to_string(), "sess-b".to_string()]);
                assert!(json);
            }
            other => panic!("expected Rm, got {other:?}"),
        }

        let cli = Cli::try_parse_from(["vakhta", "new"]).expect("new bare");
        assert!(matches!(
            cli.command,
            Commands::New(NewSessionArgs {
                id: None,
                host: None,
                attach: false,
                pty: false,
                json: false,
                ..
            })
        ));

        let cli = Cli::try_parse_from([
            "vakhta", "new", "--id", "sess-pg", "--host", "uz801-0", "--pin", "--group", "infra",
            "--facet", "postgres", "--pty", "Audit", "PG", "19", "indexes",
        ])
        .expect("new full");
        match cli.command {
            Commands::New(args) => {
                assert_eq!(args.id.as_deref(), Some("sess-pg"));
                assert_eq!(args.host.as_deref(), Some("uz801-0"));
                assert!(args.pin);
                assert_eq!(args.group.as_deref(), Some("infra"));
                assert_eq!(args.facet.as_deref(), Some("postgres"));
                assert!(args.pty);
                assert!(!args.attach);
                assert_eq!(args.prompt, vec!["Audit", "PG", "19", "indexes"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli = Cli::try_parse_from([
            "vakhta",
            "pin",
            "sess-pg",
            "uz801-1",
            "--force",
            "--reason",
            "rebalance",
        ])
        .expect("pin force");
        assert!(matches!(
            cli.command,
            Commands::Pin {
                ref id,
                ref host,
                force: true,
                ref reason,
                json: false,
            } if id == "sess-pg" && host == "uz801-1" && reason.as_deref() == Some("rebalance")
        ));

        let cli = Cli::try_parse_from(["vakhta", "unpin", "sess-pg"]).expect("unpin");
        assert!(matches!(
            cli.command,
            Commands::Unpin { ref id, json: false } if id == "sess-pg"
        ));

        let cli = Cli::try_parse_from(["vakhta", "runners"]).expect("runners");
        assert!(matches!(cli.command, Commands::Runners { json: false }));

        let cli = Cli::try_parse_from(["vakhta", "runners", "--json"]).expect("runners json");
        assert!(matches!(cli.command, Commands::Runners { json: true }));

        // `vakhta runner` must NOT exist on the controller CLI (lives in `vakhta-runner`).
        assert!(
            Cli::try_parse_from(["vakhta", "runner"]).is_err(),
            "controller CLI must not expose runner subcommand"
        );

        let cli = Cli::try_parse_from(["vakhta", "llm-routes"]).expect("llm-routes");
        assert!(matches!(cli.command, Commands::LlmRoutes { json: false }));

        let cli = Cli::try_parse_from(["vakhta", "llm-routes", "--json"]).expect("llm-routes json");
        assert!(matches!(cli.command, Commands::LlmRoutes { json: true }));

        let cli =
            Cli::try_parse_from(["vakhta", "attach", "sess-1", "--read-only"]).expect("attach");
        assert!(matches!(
            cli.command,
            Commands::Attach {
                read_only: true,
                ..
            }
        ));

        let cli = Cli::try_parse_from(["vakhta", "steer", "sess-1", "run tests"]).expect("steer");
        assert!(matches!(cli.command, Commands::Steer { .. }));

        let cli = Cli::try_parse_from(["vakhta", "trust", "host", "untrusted", "--target", "h1"])
            .expect("trust");
        assert!(matches!(cli.command, Commands::Trust { .. }));

        let cli = Cli::try_parse_from(["vakhta", "approve", "apr-000001"]).expect("approve");
        assert!(matches!(cli.command, Commands::Approve { .. }));

        let cli = Cli::try_parse_from(["vakhta", "reject", "apr-000001", "--reason", "nope"])
            .expect("reject");
        assert!(matches!(cli.command, Commands::Reject { .. }));

        let cli = Cli::try_parse_from([
            "vakhta",
            "memory",
            "dangerous",
            "100:sess-1:1",
            "--reason",
            "unsafe",
        ])
        .expect("memory dangerous");
        assert!(matches!(
            cli.command,
            Commands::Memory {
                action: MemoryCommands::Dangerous { .. }
            }
        ));

        let cli = Cli::try_parse_from([
            "vakhta",
            "cert-sign",
            "--spiffe-id",
            "spiffe://vakhta.internal/host/h1/session/s1",
            "--ttl-secs",
            "300",
            "--key-kind",
            "tpm2",
        ])
        .expect("cert-sign");
        assert!(matches!(cli.command, Commands::CertSign(_)));

        let cli = Cli::try_parse_from([
            "vakhta",
            "search",
            "MultiBackendCas::tombstone_and_scrub",
            "--session",
            "sess-1",
            "--limit",
            "5",
            "--deep",
        ])
        .expect("search");
        assert!(matches!(
            cli.command,
            Commands::Search(SearchArgs { deep: true, .. })
        ));

        let cli = Cli::try_parse_from([
            "vakhta",
            "stepup",
            "challenge",
            "--spiffe-id",
            "spiffe://vakhta.internal/guest/reviewer-1",
            "--action",
            "steer",
            "--resource",
            "sess-1",
        ])
        .expect("stepup challenge");
        assert_eq!(
            cli.spiffe_id.as_deref(),
            Some("spiffe://vakhta.internal/guest/reviewer-1")
        );
        assert!(matches!(
            cli.command,
            Commands::Stepup {
                action: StepUpCommands::Challenge { .. }
            }
        ));

        let cli = Cli::try_parse_from([
            "vakhta",
            "stepup",
            "verify",
            "sup-000001",
            "--approver-spiffe-id",
            "spiffe://vakhta.internal/human/john",
            "--method",
            "fido2",
        ])
        .expect("stepup verify");
        assert!(matches!(
            cli.command,
            Commands::Stepup {
                action: StepUpCommands::Verify { .. }
            }
        ));

        let cli = Cli::try_parse_from(["vakhta", "stepup", "list"]).expect("stepup list");
        assert!(matches!(
            cli.command,
            Commands::Stepup {
                action: StepUpCommands::List
            }
        ));

        let cli = Cli::try_parse_from([
            "vakhta",
            "--spiffe-id",
            "spiffe://vakhta.internal/guest/reviewer-1",
            "--step-up-token",
            "vkt-stepup-000002-abc",
            "steer",
            "sess-1",
            "run tests",
        ])
        .expect("guest steer with global auth flags");
        assert_eq!(
            cli.spiffe_id.as_deref(),
            Some("spiffe://vakhta.internal/guest/reviewer-1")
        );
        assert_eq!(cli.step_up_token.as_deref(), Some("vkt-stepup-000002-abc"));
        assert!(matches!(cli.command, Commands::Steer { .. }));

        let cli = Cli::try_parse_from(["vakhta", "compute", "hosts"]).expect("compute hosts");
        assert!(matches!(
            cli.command,
            Commands::Compute {
                action: ComputeCommands::Hosts
            }
        ));

        let cli = Cli::try_parse_from([
            "vakhta",
            "compute",
            "schedule",
            "--session",
            "sess-1",
            "--confidentiality",
            "confidential",
            "--min-ram-mib",
            "4096",
            "--heavy-build",
        ])
        .expect("compute schedule");
        assert!(matches!(
            cli.command,
            Commands::Compute {
                action: ComputeCommands::Schedule {
                    heavy_build: true,
                    driver_only: false,
                    ..
                }
            }
        ));

        let cli = Cli::try_parse_from([
            "vakhta",
            "nixbuild",
            "submit",
            "--session",
            "sess-1",
            "--host",
            "host-a",
            "--flake-ref",
            "github:johnrichardrinehart/vakhta",
            "--attr",
            ".#packages.x86_64-linux.vakhta-driver",
            "--system",
            "x86_64-linux",
            "--cost",
            "150",
            "--justification",
            "build edge driver",
        ])
        .expect("nixbuild submit");
        assert!(matches!(
            cli.command,
            Commands::Nixbuild {
                action: NixbuildCommands::Submit { cost: 150, .. }
            }
        ));

        let cli = Cli::try_parse_from([
            "vakhta",
            "cloud",
            "provision",
            "--provider",
            "hetzner",
            "--region",
            "fsn1",
            "--instance-type",
            "ccx23-sev",
            "--session",
            "sess-cvm",
            "--confidentiality",
            "confidential",
            "--cost",
            "300",
            "--justification",
            "spin up CVM",
            "--ttl-secs",
            "1800",
        ])
        .expect("cloud provision");
        assert!(matches!(
            cli.command,
            Commands::Cloud {
                action: CloudCommands::Provision {
                    provider: CliCloudProvider::Hetzner,
                    cost: 300,
                    ttl_secs: Some(1800),
                    ..
                }
            }
        ));

        let cli = Cli::try_parse_from(["vakhta", "cloud", "instances"]).expect("cloud instances");
        assert!(matches!(
            cli.command,
            Commands::Cloud {
                action: CloudCommands::Instances
            }
        ));

        let cli = Cli::try_parse_from([
            "vakhta",
            "cloud",
            "attest",
            "cld-000001",
            "--tech",
            "amd-sev-snp",
            "--measurement",
            "a1b2c3",
            "--nonce",
            "nonce123",
        ])
        .expect("cloud attest");
        assert!(matches!(
            cli.command,
            Commands::Cloud {
                action: CloudCommands::Attest {
                    tech: CliAttestationTech::AmdSevSnp,
                    ..
                }
            }
        ));

        let cli = Cli::try_parse_from([
            "vakhta",
            "cloud",
            "teardown",
            "cld-000001",
            "--by",
            "john",
            "--reason",
            "done",
        ])
        .expect("cloud teardown");
        assert!(matches!(
            cli.command,
            Commands::Cloud {
                action: CloudCommands::Teardown { .. }
            }
        ));

        let cli = Cli::try_parse_from([
            "vakhta",
            "pubsub",
            "publish",
            "build/uz801",
            "--session",
            "sess-a",
            "--host",
            "framie",
            "--summary",
            "image built",
            "--payload",
            "{\"ok\":true}",
        ])
        .expect("pubsub publish");
        assert!(matches!(
            cli.command,
            Commands::Pubsub {
                action: PubSubCommands::Publish { .. }
            }
        ));

        let cli = Cli::try_parse_from([
            "vakhta",
            "pubsub",
            "messages",
            "build/uz801",
            "--since-seq",
            "2",
            "--limit",
            "25",
        ])
        .expect("pubsub messages");
        assert!(matches!(
            cli.command,
            Commands::Pubsub {
                action: PubSubCommands::Messages {
                    since_seq: 2,
                    limit: 25,
                    ..
                }
            }
        ));

        let cli = Cli::try_parse_from([
            "vakhta",
            "pubsub",
            "subscribe",
            "build/uz801",
            "--session",
            "sess-b",
            "--stream",
        ])
        .expect("pubsub subscribe");
        assert!(matches!(
            cli.command,
            Commands::Pubsub {
                action: PubSubCommands::Subscribe { stream: true, .. }
            }
        ));

        let cli = Cli::try_parse_from([
            "vakhta",
            "pubsub",
            "subscriptions",
            "--topic",
            "build/uz801",
        ])
        .expect("pubsub subscriptions");
        assert!(matches!(
            cli.command,
            Commands::Pubsub {
                action: PubSubCommands::Subscriptions { topic: Some(_) }
            }
        ));

        let cli = Cli::try_parse_from(["vakhta", "escalate", "apr-000001", "--tier", "tier2"])
            .expect("escalate tier2");
        assert!(matches!(
            cli.command,
            Commands::Escalate {
                tier: CliEscalationTier::Tier2,
                ..
            }
        ));

        let cli = Cli::try_parse_from(["vakhta", "escalate", "apr-000001", "--tier", "timeout"])
            .expect("escalate timeout");
        assert!(matches!(
            cli.command,
            Commands::Escalate {
                tier: CliEscalationTier::Timeout,
                ..
            }
        ));
    }

    #[test]
    fn percent_encodes_query_and_formats_search_hits() {
        assert_eq!(
            percent_encode_query("MultiBackendCas::scrub a+b"),
            "MultiBackendCas%3A%3Ascrub%20a%2Bb"
        );
        let formatted = format_search_hits_styled(
            &[json!({
                "rank": 0.875,
                "delta": {
                    "session_id": "sess-1",
                    "seq": 3,
                    "epoch": 2,
                    "kind": "turn_digest",
                    "summary": "Fixed E_EPOCH_STALE_409"
                }
            })],
            false,
        );
        assert!(formatted.contains("0.875"));
        assert!(formatted.contains("sess-1"));
        assert!(formatted.contains("Fixed E_EPOCH_STALE_409"));
    }

    #[test]
    fn grouped_session_formatter_renders_groups_and_sticky_marker() {
        let formatted = format_grouped_sessions_styled(
            &[json!({
                "session": {
                    "session_id": "sess-1",
                    "host_id": "host-a",
                    "pinned_host_id": "host-a",
                    "epoch": 2,
                    "status": "active"
                },
                "classification": {
                    "group": "platform",
                    "facet": "storage",
                    "description": "CAS failover",
                    "progress": 0.5
                },
                "has_human_overrides": true
            })],
            false,
            0,
        );
        assert!(formatted.contains("platform / storage (1)"));
        assert!(formatted.contains("sess-1"));
        assert!(formatted.contains("█████░░░░░  50%"));
        assert!(formatted.contains("CAS failover"));
        assert!(formatted.contains("[pinned]"));
        assert!(formatted.contains("[sticky]"));
    }

    #[test]
    fn grouped_session_formatter_renders_pending_unassigned_pool() {
        let formatted = format_grouped_sessions_styled(
            &[json!({
                "session": {
                    "session_id": "sess-pool-1",
                    "host_id": "unassigned",
                    "epoch": 1,
                    "status": "pending"
                },
                "classification": {
                    "group": "ungrouped",
                    "facet": "general",
                    "description": "Waiting for runner",
                    "progress": 0.0
                },
                "has_human_overrides": false
            })],
            false,
            0,
        );
        assert!(formatted.contains("◌ sess-pool-1"));
        assert!(formatted.contains("<pool>"));
        assert!(formatted.contains("pending"));
        assert!(!formatted.contains("unassigned"));

        let colored = format_grouped_sessions_styled(
            &[json!({
                "session": {
                    "session_id": "sess-pool-1",
                    "host_id": "unassigned",
                    "epoch": 1,
                    "status": "pending"
                },
                "classification": {
                    "group": "ungrouped",
                    "facet": "general",
                    "description": "",
                    "progress": 0.0
                },
                "has_human_overrides": false
            })],
            true,
            0,
        );
        assert!(colored.contains("\x1b[33m◌\x1b[0m"));
        assert!(colored.contains("\x1b[2m<pool>"));
    }

    #[test]
    fn new_session_and_runners_formatters_render_clean_status() {
        let new_out = format_new_session_styled(
            &json!({
                "session": {
                    "session_id": "sess-42",
                    "host_id": "unassigned",
                    "status": "pending"
                }
            }),
            Some("Audit PG 19 indexes"),
            false,
        );
        assert!(new_out.contains("◌ sess-42"));
        assert!(new_out.contains("<pool>"));
        assert!(new_out.contains("pending (unassigned)"));
        assert!(new_out.contains("prompt: Audit PG 19 indexes"));

        let runners_out = format_runners_styled(
            &[
                json!({
                    "host_id": "uz801-0",
                    "capabilities": ["pty", "psi", "shell"],
                    "lease_ttl_ms": 15000,
                    "last_seen_ms": 100_000,
                    "alive": true,
                    "active_sessions": ["sess-1"]
                }),
                json!({
                    "host_id": "desktop",
                    "capabilities": ["shell"],
                    "lease_ttl_ms": 15000,
                    "last_seen_ms": 40_000,
                    "alive": false,
                    "active_sessions": []
                }),
            ],
            false,
            105_000,
        );
        assert!(runners_out.contains("● uz801-0"));
        assert!(runners_out.contains("pty,psi,shell"));
        assert!(runners_out.contains("1 session"));
        assert!(runners_out.contains("now"));
        assert!(runners_out.contains("○ desktop"));
        assert!(runners_out.contains("0 sessions"));
        assert!(runners_out.contains("1m ago"));
        assert!(runners_out.contains("stale"));

        assert_eq!(
            format_runners_styled(&[], false, 0),
            "No runners registered.\n"
        );
    }

    #[test]
    fn attach_delta_formatter_renders_full_cas_output_without_truncation() {
        let delta = SemanticDelta {
            session_id: SessionId::new("sess-1"),
            epoch: vakhta_core::session::Epoch(1),
            seq: 2,
            timestamp_ms: 1_000,
            kind: vakhta_core::session::DeltaKind::TurnDigest,
            summary: "truncated…".to_string(),
            cas_digest: Some("abc123".to_string()),
            payload: json!({ "host_id": "uz801-0", "model": "claude-sonnet-5-5" }),
        };

        let full = format_attach_delta(&delta, Some("\nLine 1\nLine 2\nFull ending.\n"));
        assert!(full.contains("[seq=2 epoch=1 TurnDigest (uz801-0 · claude-sonnet-5-5)]"));
        assert!(full.contains("Line 1\nLine 2\nFull ending."));
        assert!(!full.contains("truncated…"));

        let fallback = format_attach_delta(&delta, None);
        assert!(fallback.contains("truncated…"));
    }

    #[test]
    fn watch_url_cli_parses_and_formats_output() {
        let cli = Cli::try_parse_from([
            "vakhta",
            "watch-url",
            "sess-1a252e41017-1",
            "--ttl",
            "300",
            "--relay",
            "http://127.0.0.1:8444",
            "--invite-secret",
            "sec-123",
        ])
        .expect("watch-url");
        assert!(matches!(
            cli.command,
            Commands::WatchUrl {
                session_id: Some(ref sid),
                ttl: 300,
                ..
            } if sid == "sess-1a252e41017-1"
        ));

        let resp = json!({
            "portal_url": "http://127.0.0.1:8444/portal?session=sess-1#ticket=abc.def",
            "scoped_session_id": "sess-1",
            "guest_spiffe_id": "spiffe://vakhta.internal/guest/watch-1"
        });
        assert_eq!(
            format_watch_url_output(&resp, 300, false, false),
            "http://127.0.0.1:8444/portal?session=sess-1#ticket=abc.def\n"
        );
        let tty_out = format_watch_url_output(&resp, 300, true, false);
        assert!(tty_out.contains("http://127.0.0.1:8444/portal?session=sess-1#ticket=abc.def"));
        assert!(tty_out.contains("scope: sess-1"));
        assert!(tty_out.contains("ttl: 300s"));
    }

    #[test]
    fn attach_stream_renderer_streams_tokens_and_deduplicates_final_turn_digest() {
        let mut render = AttachStreamRenderState::new(false);
        let start = SessionStreamChunk {
            session_id: SessionId::new("sess-1"),
            epoch: vakhta_core::session::Epoch(1),
            request_id: "req-1".to_string(),
            timestamp_ms: 1_000,
            kind: StreamChunkKind::TurnStart,
            text: None,
            tool_call_id: None,
            tool_name: None,
            payload: json!({ "host_id": "uz801-0", "model": "claude-sonnet-5-5" }),
        };
        assert!(
            render
                .render_chunk(&start)
                .contains("running turn on uz801-0")
        );

        let think = SessionStreamChunk {
            kind: StreamChunkKind::ThinkingDelta,
            text: Some("checking date".to_string()),
            ..start.clone()
        };
        assert_eq!(render.render_chunk(&think), "thinking: checking date");

        let tok = SessionStreamChunk {
            kind: StreamChunkKind::AssistantTextDelta,
            text: Some("Done!".to_string()),
            ..start.clone()
        };
        assert_eq!(render.render_chunk(&tok), "\nDone!");

        let end = SessionStreamChunk {
            kind: StreamChunkKind::TurnEnd,
            text: None,
            ..start
        };
        assert_eq!(render.render_chunk(&end), "\n");

        let digest = SemanticDelta {
            session_id: SessionId::new("sess-1"),
            epoch: vakhta_core::session::Epoch(1),
            seq: 5,
            timestamp_ms: 2_000,
            kind: DeltaKind::TurnDigest,
            summary: "Done!".to_string(),
            cas_digest: Some("abc".to_string()),
            payload: json!({ "host_id": "uz801-0", "model": "claude-sonnet-5-5", "request_id": "req-1" }),
        };
        let rendered_digest = render.render_delta(&digest, Some("Done!"));
        assert!(rendered_digest.contains("TurnDigest (uz801-0 · claude-sonnet-5-5) · complete"));
    }

    #[test]
    fn tab_requests_cli_subcommands_parse() {
        let cli = Cli::try_parse_from(["vakhta", "tab-requests", "list"]).expect("list");
        assert!(matches!(
            cli.command,
            Commands::TabRequests {
                action: TabRequestCommands::List { json: false }
            }
        ));

        let cli = Cli::try_parse_from([
            "vakhta",
            "tab-requests",
            "approve",
            "tab-000001",
            "--read-only",
            "--ttl",
            "600",
            "--grace",
            "45",
        ])
        .expect("approve");
        assert!(matches!(
            cli.command,
            Commands::TabRequests {
                action: TabRequestCommands::Approve {
                    read_only: true,
                    ttl: Some(600),
                    grace: Some(45),
                    ..
                }
            }
        ));
    }

    #[test]
    fn attach_json_flag_and_ndjson_formatters() {
        let cli = Cli::try_parse_from(["vakhta", "attach", "sess-1", "--read-only", "--json"])
            .expect("attach json");
        assert!(matches!(
            cli.command,
            Commands::Attach {
                read_only: true,
                json: true,
                ..
            }
        ));

        let chunk = SessionStreamChunk {
            session_id: SessionId::new("sess-1"),
            epoch: vakhta_core::session::Epoch(2),
            request_id: "req-1".into(),
            kind: StreamChunkKind::AssistantTextDelta,
            text: Some("hello".into()),
            tool_call_id: None,
            tool_name: None,
            payload: Value::Null,
            timestamp_ms: 1_700_000_000_000,
        };
        let chunk_val: Value =
            serde_json::from_str(&format_attach_json_chunk(&chunk)).expect("valid chunk json");
        assert_eq!(chunk_val["event"], "stream_chunk");
        assert_eq!(chunk_val["chunk"]["kind"], "assistant_text_delta");
        assert_eq!(chunk_val["chunk"]["text"], "hello");

        let delta = SemanticDelta {
            session_id: SessionId::new("sess-1"),
            epoch: vakhta_core::session::Epoch(2),
            seq: 5,
            timestamp_ms: 1_700_000_000_100,
            kind: DeltaKind::TurnDigest,
            summary: "short summary".into(),
            payload: json!({"exit_code": 0}),
            cas_digest: Some("deadbeef".into()),
        };
        let delta_val: Value =
            serde_json::from_str(&format_attach_json_delta(&delta, Some("full output")))
                .expect("valid delta json");
        assert_eq!(delta_val["event"], "delta");
        assert_eq!(delta_val["delta"]["seq"], 5);
        assert_eq!(delta_val["cas_output"], "full output");
    }

    #[test]
    fn mcp_command_and_attach_config_parsing() {
        let cli = Cli::try_parse_from(["vakhta", "mcp", "sess-42"]).expect("mcp cmd");
        assert!(matches!(cli.command, Commands::Mcp { ref id } if id == "sess-42"));

        let toml = r#"
[other]
default_tools = "local"

[attach]
# preferred tool execution locality
default_tools = "local"
"#;
        assert_eq!(
            parse_attach_default_tools_toml(toml),
            Some(CliToolLocality::Local)
        );
        assert_eq!(
            parse_attach_default_tools_toml("[attach]\ndefault_tools = 'remote'\n"),
            Some(CliToolLocality::Remote)
        );
        assert_eq!(
            parse_attach_default_tools_toml("[other]\ndefault_tools = \"local\"\n"),
            None
        );
    }

    #[test]
    fn cli_version_cas_driver_and_attach_flags_parse() {
        let ver_err = Cli::try_parse_from(["vakhta", "--version"]).expect_err("--version");
        assert_eq!(ver_err.kind(), clap::error::ErrorKind::DisplayVersion);

        let cli = Cli::try_parse_from(["vakhta", "cas", "put", "/tmp/blob.bin", "--json"])
            .expect("cas put");
        assert!(matches!(
            cli.command,
            Commands::Cas {
                action: CasCommands::Put { ref file, json: true }
            } if file == Path::new("/tmp/blob.bin")
        ));

        for flag in ["-o", "--out", "--output"] {
            let cli =
                Cli::try_parse_from(["vakhta", "cas", "get", "deadbeef", flag, "/tmp/out.bin"])
                    .expect("cas get");
            assert!(matches!(
                cli.command,
                Commands::Cas {
                    action: CasCommands::Get { ref digest, out: Some(ref p) }
                } if digest == "deadbeef" && p == Path::new("/tmp/out.bin")
            ));
        }

        let cli = Cli::try_parse_from(["vakhta", "driver", "acquire", "sess-1", "--json"])
            .expect("driver acquire");
        assert!(matches!(
            cli.command,
            Commands::Driver {
                action: DriverCommands::Acquire { ref id, json: true, .. }
            } if id == "sess-1"
        ));

        let cli = Cli::try_parse_from([
            "vakhta",
            "driver",
            "heartbeat",
            "sess-1",
            "--driver-id",
            "drv-1",
            "--epoch",
            "3",
            "--json",
        ])
        .expect("driver heartbeat");
        assert!(matches!(
            cli.command,
            Commands::Driver {
                action: DriverCommands::Heartbeat { ref id, epoch: 3, json: true, .. }
            } if id == "sess-1"
        ));

        let cli = Cli::try_parse_from([
            "vakhta",
            "driver",
            "checkpoint",
            "sess-1",
            "--driver-id",
            "drv-1",
            "--epoch",
            "3",
            "--json",
        ])
        .expect("driver checkpoint");
        assert!(matches!(
            cli.command,
            Commands::Driver {
                action: DriverCommands::Checkpoint { ref id, epoch: 3, json: true, .. }
            } if id == "sess-1"
        ));

        let cli = Cli::try_parse_from([
            "vakhta",
            "driver",
            "release",
            "sess-1",
            "--driver-id",
            "drv-1",
            "--epoch",
            "3",
            "--json",
        ])
        .expect("driver release");
        assert!(matches!(
            cli.command,
            Commands::Driver {
                action: DriverCommands::Release { ref id, epoch: 3, json: true, .. }
            } if id == "sess-1"
        ));

        let cli = Cli::try_parse_from(["vakhta", "attach", "sess-1", "--summary-only"])
            .expect("attach summary-only");
        assert!(matches!(
            cli.command,
            Commands::Attach {
                ref id,
                summary_only: true,
                ..
            } if id == "sess-1"
        ));
    }

    #[tokio::test]
    async fn attach_pty_and_json_combination_is_rejected() {
        let cli = Cli::try_parse_from(["vakhta", "attach", "sess-1", "--pty", "--json"])
            .expect("parse attach --pty --json");
        let err = run(cli).await.expect_err("expected --pty --json rejection");
        assert!(
            err.to_string()
                .contains("--json is not supported with --pty attach mode"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn fallback_local_vm_pki_prefers_human_over_operator_and_requires_ca() {
        let home = tempfile::tempdir().expect("tempdir");
        let pki_dir = home
            .path()
            .join(".local")
            .join("share")
            .join("vakhta-vm")
            .join("client-pki");
        fs::create_dir_all(&pki_dir).unwrap();

        // Missing ca.pem -> None even when certs exist.
        fs::write(pki_dir.join("operator.pem"), "op-cert").unwrap();
        fs::write(pki_dir.join("operator.key"), "op-key").unwrap();
        assert!(fallback_local_vm_pki_paths_for(home.path(), "alice").is_none());

        // With ca.pem and operator.{pem,key} only -> falls back to operator.
        fs::write(pki_dir.join("ca.pem"), "ca-cert").unwrap();
        let (server, ca, cert, key) =
            fallback_local_vm_pki_paths_for(home.path(), "alice").expect("operator fallback");
        assert_eq!(server, "https://127.0.0.1:8443");
        assert_eq!(ca, pki_dir.join("ca.pem"));
        assert_eq!(cert, pki_dir.join("operator.pem"));
        assert_eq!(key, pki_dir.join("operator.key"));

        // With human-alice.{pem,key} present -> takes precedence over operator.
        fs::write(pki_dir.join("human-alice.pem"), "alice-cert").unwrap();
        fs::write(pki_dir.join("human-alice.key"), "alice-key").unwrap();
        let (_, _, cert, key) =
            fallback_local_vm_pki_paths_for(home.path(), "alice").expect("human precedence");
        assert_eq!(cert, pki_dir.join("human-alice.pem"));
        assert_eq!(key, pki_dir.join("human-alice.key"));
    }

    #[test]
    fn generate_ephemeral_csr_emits_p384_pem_with_spiffe_uri_san() {
        use base64::Engine as _;

        let spiffe_uri = "spiffe://vakhta.internal/human/alice";
        let identity = SpiffeIdentity::parse(spiffe_uri).expect("parse spiffe");
        let pem = generate_ephemeral_csr(&identity).expect("generate csr");
        assert!(pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----"));
        assert!(
            pem.trim_end()
                .ends_with("-----END CERTIFICATE REQUEST-----")
        );

        let b64: String = pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .expect("valid base64 CSR DER");
        // OID 1.3.132.0.34 (secp384r1 / P-384) DER encoding: 06 05 2b 81 04 00 22
        let p384_oid = [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
        assert!(
            der.windows(p384_oid.len()).any(|w| w == p384_oid),
            "expected secp384r1 (P-384) OID in CSR DER"
        );
        assert!(
            der.windows(spiffe_uri.len())
                .any(|w| w == spiffe_uri.as_bytes()),
            "expected SPIFFE URI SAN in CSR DER"
        );
    }
}
