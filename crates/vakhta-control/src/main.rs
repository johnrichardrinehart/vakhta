use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use serde::Deserialize;
use tokio::net::TcpListener;
use vakhta_control::{
    ApprovalNotifier, ControlPlane, ControlPlaneOptions, DEFAULT_MODEL_REFRESH_TTL_MS,
    DEFAULT_OPENBAO_KV_MOUNT, HttpNtfyNotifier, HttpTieredNotifier, MtlsServerConfig, NtfyAuth,
    OpenBaoClient, OpenBaoConfig, OpenBaoNtfySource, RecordingNotifier, RestateClient,
    RestateWireConfig, VakhtaNebulaNetworkCa, VakhtaNebulaNetworkConfig, build_router, serve_mtls,
};
use vakhta_storage::cas::{FsObjectStore, MultiBackendCas, ObjectStore, S3BackendConfig};
use vakhta_storage::pg::PgProjectionStore;
use vakhta_storage::s3::{S3Credentials, S3ObjectStore};
use vakhta_storage::snapshot::JsonFileSnapshotStore;

#[derive(Debug, Deserialize)]
struct S3BackendEnvSpec {
    #[serde(default)]
    name: Option<String>,
    endpoint: String,
    bucket: String,
    #[serde(default = "default_s3_region")]
    region: String,
    #[serde(default)]
    key_prefix: String,
    access_key_id: String,
    #[serde(default)]
    secret_access_key: Option<String>,
    #[serde(default)]
    secret_access_key_file: Option<String>,
    #[serde(default)]
    session_token: Option<String>,
}

fn default_s3_region() -> String {
    "us-east-1".to_string()
}

fn non_empty_env(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|val| val.trim().to_string())
        .filter(|val| !val.is_empty())
}

fn read_secret_file(path: &str) -> Result<String, Box<dyn std::error::Error>> {
    let raw = fs::read_to_string(path)?;
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        return Err(format!("secret file {path} is empty").into());
    }
    Ok(trimmed)
}

fn parse_s3_backends_from_json(
    raw_json: &str,
) -> Result<Vec<(S3BackendConfig, S3Credentials)>, Box<dyn std::error::Error>> {
    let specs: Vec<S3BackendEnvSpec> = serde_json::from_str(raw_json)?;
    let mut resolved = Vec::with_capacity(specs.len());
    for (idx, spec) in specs.into_iter().enumerate() {
        let secret_access_key = match (spec.secret_access_key_file, spec.secret_access_key) {
            (Some(path), _) if !path.trim().is_empty() => read_secret_file(path.trim())?,
            (_, Some(secret)) if !secret.trim().is_empty() => secret.trim().to_string(),
            _ => {
                return Err(format!(
                    "VAKHTA_S3_BACKENDS_JSON entry {idx} requires secret_access_key or secret_access_key_file"
                )
                .into());
            }
        };
        let name = spec
            .name
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| format!("s3-{idx}"));
        let cfg = S3BackendConfig {
            name,
            endpoint: spec.endpoint,
            bucket: spec.bucket,
            region: spec.region,
            key_prefix: spec.key_prefix,
        };
        let creds = S3Credentials {
            access_key_id: spec.access_key_id,
            secret_access_key,
            session_token: spec.session_token,
        };
        resolved.push((cfg, creds));
    }
    Ok(resolved)
}

fn load_s3_backends_from_env() -> Result<Vec<Arc<dyn ObjectStore>>, Box<dyn std::error::Error>> {
    let mut stores: Vec<Arc<dyn ObjectStore>> = Vec::new();

    if let Some(raw_json) = non_empty_env("VAKHTA_S3_BACKENDS_JSON") {
        for (cfg, creds) in parse_s3_backends_from_json(&raw_json)? {
            stores.push(Arc::new(S3ObjectStore::new(cfg, creds)?) as Arc<dyn ObjectStore>);
        }
        return Ok(stores);
    }

    if let Some(endpoint) = non_empty_env("VAKHTA_S3_ENDPOINT") {
        let bucket = non_empty_env("VAKHTA_S3_BUCKET")
            .ok_or("VAKHTA_S3_BUCKET is required when VAKHTA_S3_ENDPOINT is set")?;
        let access_key_id = non_empty_env("VAKHTA_S3_ACCESS_KEY_ID")
            .ok_or("VAKHTA_S3_ACCESS_KEY_ID is required when VAKHTA_S3_ENDPOINT is set")?;
        let secret_access_key = if let Some(path) =
            non_empty_env("VAKHTA_S3_SECRET_ACCESS_KEY_FILE")
        {
            read_secret_file(&path)?
        } else if let Some(secret) = non_empty_env("VAKHTA_S3_SECRET_ACCESS_KEY") {
            secret
        } else {
            return Err(
                "VAKHTA_S3_SECRET_ACCESS_KEY_FILE or VAKHTA_S3_SECRET_ACCESS_KEY is required when VAKHTA_S3_ENDPOINT is set"
                    .into(),
            );
        };

        let cfg = S3BackendConfig {
            name: non_empty_env("VAKHTA_S3_NAME").unwrap_or_else(|| "s3-primary".to_string()),
            endpoint,
            bucket,
            region: non_empty_env("VAKHTA_S3_REGION").unwrap_or_else(default_s3_region),
            key_prefix: non_empty_env("VAKHTA_S3_KEY_PREFIX").unwrap_or_default(),
        };
        let creds = S3Credentials {
            access_key_id,
            secret_access_key,
            session_token: non_empty_env("VAKHTA_S3_SESSION_TOKEN"),
        };
        stores.push(Arc::new(S3ObjectStore::new(cfg, creds)?) as Arc<dyn ObjectStore>);
    }

    Ok(stores)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let bind_addr: SocketAddr = env::var("VAKHTA_BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_string())
        .parse()?;
    let data_dir =
        PathBuf::from(env::var("VAKHTA_DATA_DIR").unwrap_or_else(|_| ".vakhta-data".to_string()));

    let snapshot_store = Arc::new(JsonFileSnapshotStore::new(data_dir.join("state.json")));
    let mut cas_backends: Vec<Arc<dyn ObjectStore>> =
        vec![
            Arc::new(FsObjectStore::new("local-fs", data_dir.join("cas"))?) as Arc<dyn ObjectStore>,
        ];
    cas_backends.extend(load_s3_backends_from_env()?);

    let cas_min_writes = match non_empty_env("VAKHTA_CAS_MIN_WRITES") {
        Some(raw) => {
            let parsed = raw.parse::<usize>()?;
            if parsed == 0 {
                return Err("VAKHTA_CAS_MIN_WRITES must be at least 1".into());
            }
            parsed
        }
        None => 1,
    };
    let cas = Arc::new(MultiBackendCas::new(cas_backends, cas_min_writes));

    let mut options = ControlPlaneOptions::default();

    if let Some(bao_addr) = non_empty_env("VAKHTA_OPENBAO_ADDR") {
        options.openbao = Some(OpenBaoClient::new(OpenBaoConfig::new(bao_addr))?);
    }
    if let Some(token_file) = non_empty_env("VAKHTA_OPENBAO_TOKEN_FILE") {
        options.openbao_ephemeral_token = Some(read_secret_file(&token_file)?);
    }

    let ntfy_url = non_empty_env("VAKHTA_NTFY_URL");
    let ntfy_openbao_path =
        non_empty_env("VAKHTA_NTFY_OPENBAO_PATH").or_else(|| Some("ntfy/vakhtad".to_string()));
    let ntfy_kv_mount = non_empty_env("VAKHTA_OPENBAO_KV_MOUNT")
        .unwrap_or_else(|| DEFAULT_OPENBAO_KV_MOUNT.to_string());
    let ntfy_openbao_source = match (
        options.openbao.as_ref(),
        options.openbao_ephemeral_token.as_ref(),
        ntfy_openbao_path,
    ) {
        (Some(client), Some(token), Some(path)) => Some(OpenBaoNtfySource {
            client: client.clone(),
            token: token.clone(),
            mount: ntfy_kv_mount,
            path,
        }),
        _ => None,
    };
    let static_ntfy_auth = if let Some(tok) = non_empty_env("VAKHTA_NTFY_TOKEN") {
        Some(NtfyAuth::Bearer(tok))
    } else if let (Some(u), Some(p)) = (
        non_empty_env("VAKHTA_NTFY_USERNAME"),
        non_empty_env("VAKHTA_NTFY_PASSWORD"),
    ) {
        Some(NtfyAuth::Basic {
            username: u,
            password: p,
        })
    } else {
        None
    };
    let sms_email_url = non_empty_env("VAKHTA_SMS_EMAIL_WEBHOOK_URL");
    let voice_url = non_empty_env("VAKHTA_VOICE_WEBHOOK_URL");

    let notifier: Arc<dyn ApprovalNotifier> = match ntfy_url.as_ref() {
        Some(url) => {
            let mut n = HttpNtfyNotifier::new(url.clone());
            if let Some(ref auth) = static_ntfy_auth {
                n = n.with_auth(auth.clone());
            }
            if let Some(ref src) = ntfy_openbao_source {
                n = n.with_openbao_source(src.clone());
            }
            if let Some(click) = non_empty_env("VAKHTA_NTFY_CLICK_URL") {
                n = n.with_click_url(click);
            }
            Arc::new(n)
        }
        None => Arc::new(RecordingNotifier::new()),
    };

    if ntfy_url.is_some() || sms_email_url.is_some() || voice_url.is_some() {
        let mut tiered = HttpTieredNotifier::new();
        if let Some(url) = ntfy_url {
            tiered = tiered.with_ntfy_url(url);
            if let Some(auth) = static_ntfy_auth {
                tiered = tiered.with_ntfy_auth(auth);
            }
            if let Some(src) = ntfy_openbao_source {
                tiered = tiered.with_ntfy_openbao_source(src);
            }
        }
        if let Some(url) = sms_email_url {
            tiered = tiered.with_sms_email_webhook(url);
        }
        if let Some(url) = voice_url {
            tiered = tiered.with_voice_webhook(url);
        }
        options.tiered_notifier = Some(Arc::new(tiered));
    }

    if let Some(dsn) = non_empty_env("VAKHTA_DATABASE_URL") {
        let pg = PgProjectionStore::connect(&dsn).await?;
        pg.migrate().await?;
        options.pg = Some(pg);
    }

    if let Some(ingress) = non_empty_env("VAKHTA_RESTATE_INGRESS_URL") {
        options.restate_client = Some(RestateClient::new(RestateWireConfig::new(ingress))?);
    }

    if let Ok(flag) = env::var("VAKHTA_REQUIRE_SPIFFE_AUTH") {
        options.require_spiffe_auth = matches!(flag.as_str(), "1" | "true" | "TRUE");
    }

    let tls_cert_file = non_empty_env("VAKHTA_TLS_CERT_FILE");
    let tls_key_file = non_empty_env("VAKHTA_TLS_KEY_FILE");
    let client_ca_file = non_empty_env("VAKHTA_MTLS_CLIENT_CA_FILE");
    if let Some(ref ca_path) = client_ca_file {
        options.mtls_client_ca_pem = Some(read_secret_file(ca_path)?);
    }

    if let (Some(neb_ca_crt), Some(neb_ca_key)) = (
        non_empty_env("VAKHTA_NEBULA_CA_CERT_FILE"),
        non_empty_env("VAKHTA_NEBULA_CA_KEY_FILE"),
    ) {
        let network_cidr =
            non_empty_env("VAKHTA_NEBULA_CIDR").unwrap_or_else(|| "10.78.0.0/16".to_string());
        let lighthouse_overlay_ip =
            non_empty_env("VAKHTA_NEBULA_LIGHTHOUSE_IP").unwrap_or_else(|| "10.78.0.1".to_string());
        let lighthouse_endpoint = non_empty_env("VAKHTA_NEBULA_LIGHTHOUSE_ENDPOINT")
            .unwrap_or_else(|| "159.89.35.215:4243".to_string());
        let control_plane_url = non_empty_env("VAKHTA_NEBULA_CONTROL_URL")
            .unwrap_or_else(|| format!("https://{lighthouse_overlay_ip}:8443"));
        let nebula_cert_bin = PathBuf::from(
            non_empty_env("VAKHTA_NEBULA_CERT_BIN").unwrap_or_else(|| "nebula-cert".to_string()),
        );
        eprintln!(
            "vakhtad vakhta-nebula CA enabled (cidr={network_cidr}, lighthouse={lighthouse_overlay_ip} @ {lighthouse_endpoint})"
        );
        options.vakhta_nebula_ca = Some(VakhtaNebulaNetworkCa::new(VakhtaNebulaNetworkConfig {
            ca_crt_path: PathBuf::from(neb_ca_crt),
            ca_key_path: PathBuf::from(neb_ca_key),
            network_cidr,
            lighthouse_overlay_ip,
            lighthouse_endpoint,
            control_plane_url,
            nebula_cert_bin,
        }));
    }

    let mtls_cfg = match (tls_cert_file, tls_key_file) {
        (Some(cert), Some(key)) => {
            if client_ca_file.is_some() {
                options.mtls_enforced = true;
            }
            Some(MtlsServerConfig {
                cert_path: PathBuf::from(cert),
                key_path: PathBuf::from(key),
                client_ca_path: client_ca_file.map(PathBuf::from),
            })
        }
        (None, None) => None,
        _ => {
            return Err(
                "VAKHTA_TLS_CERT_FILE and VAKHTA_TLS_KEY_FILE must both be set to enable TLS"
                    .into(),
            );
        }
    };

    if let Some(raw_grace) = non_empty_env("VAKHTA_TAB_RECONNECT_GRACE_SECS") {
        if let Ok(secs) = raw_grace.parse::<u64>() {
            options.tab_reconnect_grace_secs = Some(secs);
        }
    }

    if let Some(raw_hosts) = non_empty_env("VAKHTA_AUTO_RENEW_HOSTS") {
        options.auto_renew_hosts = raw_hosts
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
    }
    if let Some(raw_ttl) = non_empty_env("VAKHTA_RUNNER_CERT_TTL_SECS") {
        if let Ok(secs) = raw_ttl.parse::<u64>() {
            options.runner_cert_ttl_secs = Some(secs);
        }
    }
    if !options.auto_renew_hosts.is_empty() {
        eprintln!(
            "vakhtad runner cert auto-renewal enabled for patterns: {:?}",
            options.auto_renew_hosts
        );
    }

    let cp = ControlPlane::open_with_options(snapshot_store, cas, notifier, options)?;
    cp.load_authz_from_pg().await?;
    let provider_reload = vakhta_control::reload_compute_providers_from_openbao(&cp).await;
    if provider_reload.openbao_ssh_ca_loaded || !provider_reload.active_providers.is_empty() {
        eprintln!(
            "vakhtad hydrated compute providers from OpenBao (ssh_ca={}, active={:?})",
            provider_reload.openbao_ssh_ca_loaded, provider_reload.active_providers
        );
    }
    {
        let gateway = Arc::clone(cp.llm_gateway());
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(60));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                let refreshed = gateway
                    .refresh_stale_provider_models(DEFAULT_MODEL_REFRESH_TTL_MS)
                    .await;
                if !refreshed.is_empty() {
                    eprintln!(
                        "vakhtad refreshed LLM provider models (30m TTL): {}",
                        refreshed.join(", ")
                    );
                }
            }
        });
    }
    {
        let reaper_cp = Arc::clone(&cp);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(30));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                let rep = vakhta_control::reap_expired_compute(&reaper_cp).await;
                if !rep.reaped_cloud_instances.is_empty() || !rep.reaped_leases.is_empty() {
                    eprintln!(
                        "vakhtad compute TTL reaper: destroyed cloud={:?}, revoked leases={:?}",
                        rep.reaped_cloud_instances, rep.reaped_leases
                    );
                }
            }
        });
    }
    let router = build_router(cp);

    let listener = TcpListener::bind(bind_addr).await?;
    if let Some(cfg) = mtls_cfg {
        let mtls_enabled = cfg.client_ca_path.is_some();
        eprintln!("vakhtad listening on https://{bind_addr} (mtls={mtls_enabled})");
        serve_mtls(listener, router, cfg).await?;
    } else {
        eprintln!("vakhtad listening on http://{bind_addr}");
        axum::serve(listener, router).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_s3_backends_json_with_secret_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let secret_path = dir.path().join("s3-secret");
        fs::write(&secret_path, "top-secret-key\n").expect("write secret");
        let raw = serde_json::json!([
            {
                "name": "r2-hot",
                "endpoint": "https://r2.example.internal",
                "bucket": "vakhta-cas",
                "region": "auto",
                "key_prefix": "prod",
                "access_key_id": "ak-1",
                "secret_access_key_file": secret_path.to_str().expect("utf8 path")
            }
        ])
        .to_string();

        let parsed = parse_s3_backends_from_json(&raw).expect("parse s3 backends");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0.name, "r2-hot");
        assert_eq!(parsed[0].0.bucket, "vakhta-cas");
        assert_eq!(parsed[0].0.key_prefix, "prod");
        assert_eq!(parsed[0].1.access_key_id, "ak-1");
        assert_eq!(parsed[0].1.secret_access_key, "top-secret-key");
    }
}
