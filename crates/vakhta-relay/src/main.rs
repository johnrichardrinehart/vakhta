use std::net::{SocketAddr, SocketAddrV4};
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use vakhta_client::ClientConnectionConfig;
use vakhta_relay::relay::{
    DEFAULT_MAX_BYTES, DEFAULT_TICKET_TTL_SECS, MAX_BYTES_CEILING, MAX_TICKET_TTL_SECS,
    RelayConfig, RelayError, RelayServer, start_guest_tunnel,
};

#[derive(Debug, Parser)]
#[command(
    name = "vakhta-relay",
    about = "Blind WebSocket-to-UDP edge relay and zero-root guest tunnel for vakhta"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Subcommand)]
enum Commands {
    /// Serve the blind WebSocket-to-UDP relay and tabnet onboarding portal.
    Serve {
        /// TCP listen address (for example `127.0.0.1:8443`).
        #[arg(long, env = "VAKHTA_RELAY_LISTEN", default_value = "127.0.0.1:8443")]
        listen: SocketAddr,
        /// Explicit allowlisted Nebula UDP peer address (`ip:port`). Repeatable.
        #[arg(long = "allow-peer", required = true)]
        allow_peers: Vec<SocketAddr>,
        /// Shared invite secret validated by `POST /v1/guest/onboard`.
        #[arg(
            long,
            env = "VAKHTA_GUEST_INVITE_SECRET",
            default_value = "vakhta-dev-invite"
        )]
        invite_secret: String,
        /// HMAC-SHA256 secret used to sign short-lived relay tickets.
        #[arg(
            long,
            env = "VAKHTA_RELAY_SIGNING_SECRET",
            default_value = "vakhta-dev-relay-signing-key"
        )]
        signing_secret: String,
        /// Default relay ticket TTL in seconds (maximum 900s).
        #[arg(long, default_value_t = DEFAULT_TICKET_TTL_SECS)]
        default_ttl_secs: u64,
        /// Default per-session byte quota.
        #[arg(long, default_value_t = DEFAULT_MAX_BYTES)]
        default_max_bytes: u64,
        /// Optional public WebSocket base URL advertised in onboarding responses.
        #[arg(long)]
        public_ws_base: Option<String>,
        /// Optional directory containing compiled tabnet WASM assets (`tabnet.wasm`, `wasm_exec.js`).
        #[arg(long, env = "VAKHTA_TABNET_DIR")]
        tabnet_dir: Option<PathBuf>,
        /// Optional upstream `vakhtad` control-plane URL for the read-only guest tabnet viewer bridge.
        #[arg(long, env = "VAKHTA_CONTROL_PLANE_URL")]
        control_plane_url: Option<String>,
        /// CA bundle for verifying the upstream `vakhtad` HTTPS server.
        #[arg(long, env = "VAKHTA_RELAY_TLS_CA")]
        tls_ca: Option<PathBuf>,
        /// Read-only guest mTLS client certificate presented to `vakhtad`.
        #[arg(long, env = "VAKHTA_RELAY_TLS_CERT")]
        tls_cert: Option<PathBuf>,
        /// Private key paired with `--tls-cert`.
        #[arg(long, env = "VAKHTA_RELAY_TLS_KEY")]
        tls_key: Option<PathBuf>,
        /// Optional doorbell code required to submit public knock requests.
        #[arg(long, env = "VAKHTA_RELAY_DOORBELL_CODE")]
        doorbell_code: Option<String>,
        /// Shell binary spawned inside approved in-VM tabnet sandboxes.
        #[arg(long, env = "VAKHTA_TABNET_SHELL_BIN")]
        shell_bin: Option<PathBuf>,
        /// Restricted `PATH` exported inside approved in-VM tabnet sandboxes.
        #[arg(long, env = "VAKHTA_TABNET_SHELL_PATH")]
        shell_path: Option<String>,
        /// Ephemeral RAM work directory for per-tab sandbox homes and certs.
        #[arg(long, env = "VAKHTA_TABNET_SHELL_WORK_ROOT")]
        shell_work_root: Option<PathBuf>,
    },

    /// Bind a local zero-root UDP socket and tunnel opaque Nebula packets over WebSocket.
    GuestTunnel {
        /// Base HTTP or WebSocket URL of `vakhta-relay` (for example `http://127.0.0.1:8443`).
        #[arg(long, env = "VAKHTA_RELAY_URL")]
        relay: String,
        /// Signed short-lived relay ticket returned by `/v1/guest/onboard`.
        #[arg(long, env = "VAKHTA_RELAY_TICKET")]
        ticket: String,
        /// Local non-root UDP bind address (use `127.0.0.1:0` for an ephemeral port).
        #[arg(long, default_value = "127.0.0.1:0")]
        local_udp: SocketAddr,
        /// Allowlisted remote Nebula lighthouse or gateway IPv4 UDP endpoint (`ip:port`).
        #[arg(long)]
        remote_peer: SocketAddrV4,
    },
}

async fn run(cli: Cli) -> Result<(), RelayError> {
    match cli.command {
        Commands::Serve {
            listen,
            allow_peers,
            invite_secret,
            signing_secret,
            default_ttl_secs,
            default_max_bytes,
            public_ws_base,
            tabnet_dir,
            control_plane_url,
            tls_ca,
            tls_cert,
            tls_key,
            doorbell_code,
            shell_bin,
            shell_path,
            shell_work_root,
        } => {
            let mut config = RelayConfig::new(allow_peers, signing_secret, invite_secret);
            config.default_ttl_secs = default_ttl_secs.min(MAX_TICKET_TTL_SECS);
            config.default_max_bytes = default_max_bytes.min(MAX_BYTES_CEILING);
            config.public_ws_base = public_ws_base;
            config.tabnet_dir = tabnet_dir;
            config.doorbell_code = doorbell_code;
            config.shell_bin = shell_bin;
            config.shell_path = shell_path;
            config.shell_work_root = shell_work_root;
            config.control_plane = control_plane_url.map(|server| ClientConnectionConfig {
                server,
                tls_ca,
                tls_cert,
                tls_key,
            });

            let server = RelayServer::bind(listen, config).await?;
            let bound = server.local_addr();
            eprintln!("vakhta-relay listening on http://{bound} (portal: http://{bound}/portal)");
            server.serve().await
        }
        Commands::GuestTunnel {
            relay,
            ticket,
            local_udp,
            remote_peer,
        } => {
            let handle = start_guest_tunnel(&relay, &ticket, local_udp, remote_peer).await?;
            println!(
                "vakhta-relay guest-tunnel listening on udp://{} -> {remote_peer}",
                handle.local_addr
            );
            handle
                .task
                .await
                .map_err(|err| RelayError::InvalidFrame(format!("tunnel task failed: {err}")))?
        }
    }
}

#[tokio::main]
async fn main() {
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
    fn parses_serve_and_guest_tunnel_cli_commands() {
        let cli = Cli::try_parse_from([
            "vakhta-relay",
            "serve",
            "--listen",
            "127.0.0.1:8443",
            "--allow-peer",
            "10.77.0.1:4242",
            "--invite-secret",
            "s3cr3t",
        ])
        .expect("serve parses");
        assert!(matches!(cli.command, Commands::Serve { .. }));

        let cli = Cli::try_parse_from([
            "vakhta-relay",
            "guest-tunnel",
            "--relay",
            "http://127.0.0.1:8443",
            "--ticket",
            "payload.sig",
            "--local-udp",
            "127.0.0.1:0",
            "--remote-peer",
            "10.77.0.1:4242",
        ])
        .expect("guest-tunnel parses");
        assert!(matches!(cli.command, Commands::GuestTunnel { .. }));
    }
}
