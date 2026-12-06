use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::net::TcpListener;
use vakhta_control::{
    ApprovalNotifier, ControlPlane, ControlPlaneOptions, HttpNtfyNotifier, OpenBaoClient,
    OpenBaoConfig, RecordingNotifier, RestateClient, RestateWireConfig, build_router,
};
use vakhta_storage::cas::{FsObjectStore, MultiBackendCas, ObjectStore};
use vakhta_storage::pg::PgProjectionStore;
use vakhta_storage::snapshot::JsonFileSnapshotStore;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bind_addr: SocketAddr = env::var("VAKHTA_BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_string())
        .parse()?;
    let data_dir =
        PathBuf::from(env::var("VAKHTA_DATA_DIR").unwrap_or_else(|_| ".vakhta-data".to_string()));

    let snapshot_store = Arc::new(JsonFileSnapshotStore::new(data_dir.join("state.json")));
    let cas_backend =
        Arc::new(FsObjectStore::new("local-fs", data_dir.join("cas"))?) as Arc<dyn ObjectStore>;
    let cas = Arc::new(MultiBackendCas::new(vec![cas_backend], 1));

    let notifier: Arc<dyn ApprovalNotifier> = match env::var("VAKHTA_NTFY_URL") {
        Ok(url) if !url.trim().is_empty() => Arc::new(HttpNtfyNotifier::new(url)),
        _ => Arc::new(RecordingNotifier::new()),
    };

    let mut options = ControlPlaneOptions::default();

    if let Ok(dsn) = env::var("VAKHTA_DATABASE_URL") {
        if !dsn.trim().is_empty() {
            let pg = PgProjectionStore::connect(&dsn).await?;
            pg.migrate().await?;
            options.pg = Some(pg);
        }
    }

    if let Ok(ingress) = env::var("VAKHTA_RESTATE_INGRESS_URL") {
        if !ingress.trim().is_empty() {
            options.restate_client = Some(RestateClient::new(RestateWireConfig::new(ingress))?);
        }
    }

    if let Ok(bao_addr) = env::var("VAKHTA_OPENBAO_ADDR") {
        if !bao_addr.trim().is_empty() {
            options.openbao = Some(OpenBaoClient::new(OpenBaoConfig::new(bao_addr))?);
        }
    }

    if let Ok(flag) = env::var("VAKHTA_REQUIRE_SPIFFE_AUTH") {
        options.require_spiffe_auth = matches!(flag.as_str(), "1" | "true" | "TRUE");
    }

    let cp = ControlPlane::open_with_options(snapshot_store, cas, notifier, options)?;
    let router = build_router(cp);

    let listener = TcpListener::bind(bind_addr).await?;
    eprintln!("vakhtad listening on http://{bind_addr}");
    axum::serve(listener, router).await?;
    Ok(())
}
