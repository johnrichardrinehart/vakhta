use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use c2_control::{
    ApprovalNotifier, ControlPlane, HttpNtfyNotifier, RecordingNotifier, build_router,
};
use c2_storage::cas::{FsObjectStore, MultiBackendCas, ObjectStore};
use c2_storage::snapshot::JsonFileSnapshotStore;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bind_addr: SocketAddr = env::var("C2_BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_string())
        .parse()?;
    let data_dir =
        PathBuf::from(env::var("C2_DATA_DIR").unwrap_or_else(|_| ".c2-data".to_string()));

    let snapshot_store = Arc::new(JsonFileSnapshotStore::new(data_dir.join("state.json")));
    let cas_backend =
        Arc::new(FsObjectStore::new("local-fs", data_dir.join("cas"))?) as Arc<dyn ObjectStore>;
    let cas = Arc::new(MultiBackendCas::new(vec![cas_backend], 1));

    let notifier: Arc<dyn ApprovalNotifier> = match env::var("C2_NTFY_URL") {
        Ok(url) if !url.trim().is_empty() => Arc::new(HttpNtfyNotifier::new(url)),
        _ => Arc::new(RecordingNotifier::new()),
    };

    let cp = ControlPlane::open(snapshot_store, cas, notifier)?;
    let router = build_router(cp);

    let listener = TcpListener::bind(bind_addr).await?;
    eprintln!("c2-controld listening on http://{bind_addr}");
    axum::serve(listener, router).await?;
    Ok(())
}
