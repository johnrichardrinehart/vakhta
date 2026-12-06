use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use vakhta_core::identity::SpiffeIdentity;
use x509_parser::extensions::GeneralName;
use x509_parser::parse_x509_certificate;

/// Verified peer SPIFFE identity extracted from an mTLS client certificate URI SAN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtlsPeerIdentity(pub Option<SpiffeIdentity>);

/// TLS 1.3 and optional mTLS server certificate paths for `vakhtad`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtlsServerConfig {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub client_ca_path: Option<PathBuf>,
}

/// Errors returned while loading TLS credentials or serving HTTPS/mTLS connections.
#[derive(Debug, Error)]
pub enum MtlsError {
    #[error("failed to load PEM file {path}: {message}")]
    Pem { path: PathBuf, message: String },
    #[error("certificate file {0} contains no X.509 certificates")]
    EmptyCertificateFile(PathBuf),
    #[error("TLS configuration failed: {0}")]
    TlsConfig(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

fn load_cert_chain(path: &Path) -> Result<Vec<CertificateDer<'static>>, MtlsError> {
    let iter = CertificateDer::pem_file_iter(path).map_err(|err| MtlsError::Pem {
        path: path.to_path_buf(),
        message: err.to_string(),
    })?;
    let mut certs = Vec::new();
    for item in iter {
        let cert = item.map_err(|err| MtlsError::Pem {
            path: path.to_path_buf(),
            message: err.to_string(),
        })?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(MtlsError::EmptyCertificateFile(path.to_path_buf()));
    }
    Ok(certs)
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, MtlsError> {
    PrivateKeyDer::from_pem_file(path).map_err(|err| MtlsError::Pem {
        path: path.to_path_buf(),
        message: err.to_string(),
    })
}

/// Build a TLS 1.3 `rustls::ServerConfig` with optional WebPKI client certificate verification.
///
/// When `client_ca_path` is set, client certificates are verified against that CA bundle using
/// `allow_unauthenticated()`. Unauthenticated clients can still reach `/healthz`, while Axum
/// middleware rejects every `/v1/*` request lacking a verified SPIFFE URI SAN.
pub fn build_server_config(cfg: &MtlsServerConfig) -> Result<Arc<ServerConfig>, MtlsError> {
    let cert_chain = load_cert_chain(&cfg.cert_path)?;
    let private_key = load_private_key(&cfg.key_path)?;
    #[allow(deprecated)] // ring is the locked offline crypto provider in Cargo.lock
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| MtlsError::TlsConfig(err.to_string()))?;

    let mut server_config = if let Some(ref ca_path) = cfg.client_ca_path {
        let ca_certs = load_cert_chain(ca_path)?;
        let mut root_store = RootCertStore::empty();
        for cert in ca_certs {
            root_store
                .add(cert)
                .map_err(|err| MtlsError::TlsConfig(format!("add client CA cert: {err}")))?;
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), provider)
            .allow_unauthenticated()
            .build()
            .map_err(|err| MtlsError::TlsConfig(format!("build client verifier: {err}")))?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(cert_chain, private_key)
            .map_err(|err| MtlsError::TlsConfig(err.to_string()))?
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(cert_chain, private_key)
            .map_err(|err| MtlsError::TlsConfig(err.to_string()))?
    };

    server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(server_config))
}

/// Extract a single valid SPIFFE URI SAN (`spiffe://...`) from a DER-encoded leaf certificate.
#[must_use]
pub fn extract_spiffe_from_der(der: &[u8]) -> Option<SpiffeIdentity> {
    let (_, cert) = parse_x509_certificate(der).ok()?;
    let san_ext = cert.subject_alternative_name().ok().flatten()?;
    let mut found: Option<SpiffeIdentity> = None;
    for name in &san_ext.value.general_names {
        if let GeneralName::URI(uri) = name {
            if uri.starts_with("spiffe://") {
                if found.is_some() {
                    // Reject ambiguous certificates carrying multiple SPIFFE URI SANs.
                    return None;
                }
                found = Some(SpiffeIdentity::parse(uri).ok()?);
            }
        }
    }
    found
}

/// Extract the verified leaf peer SPIFFE identity from an established `rustls` server connection.
#[must_use]
pub fn extract_peer_spiffe_identity(conn: &ServerConnection) -> Option<SpiffeIdentity> {
    let certs = conn.peer_certificates()?;
    let leaf = certs.first()?;
    extract_spiffe_from_der(leaf.as_ref())
}

/// Accept TLS 1.3 connections on `listener` and dispatch requests into `router`.
///
/// Each request receives an `MtlsPeerIdentity` extension populated from the verified peer X.509
/// leaf certificate's `spiffe://` URI SAN.
pub async fn serve_mtls(
    listener: TcpListener,
    router: Router,
    cfg: MtlsServerConfig,
) -> Result<(), MtlsError> {
    let server_config = build_server_config(&cfg)?;
    let acceptor = TlsAcceptor::from(server_config);

    loop {
        let (tcp_stream, _remote_addr) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let router = router.clone();

        tokio::spawn(async move {
            let Ok(tls_stream) = acceptor.accept(tcp_stream).await else {
                return;
            };
            let peer_identity =
                MtlsPeerIdentity(extract_peer_spiffe_identity(tls_stream.get_ref().1));
            let io = TokioIo::new(tls_stream);

            let service = service_fn(move |mut req: hyper::Request<Incoming>| {
                let router = router.clone();
                let peer = peer_identity.clone();
                async move {
                    req.extensions_mut().insert(peer);
                    let req = req.map(Body::new);
                    router.oneshot(req).await
                }
            });

            let _ = http1::Builder::new().serve_connection(io, service).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ED25519, SanType};

    use super::*;

    #[test]
    fn extracts_single_valid_spiffe_uri_san_and_rejects_ambiguous_sans() {
        let key = KeyPair::generate_for(&PKCS_ED25519).expect("generate key");
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, "john");
        params.subject_alt_names = vec![SanType::URI(
            "spiffe://vakhta.internal/human/john"
                .to_string()
                .try_into()
                .expect("uri"),
        )];
        let cert = params.self_signed(&key).expect("self-sign");
        let extracted = extract_spiffe_from_der(cert.der()).expect("extract spiffe");
        assert_eq!(extracted.to_uri(), "spiffe://vakhta.internal/human/john");

        let mut dup_params = CertificateParams::default();
        dup_params.subject_alt_names = vec![
            SanType::URI(
                "spiffe://vakhta.internal/human/john"
                    .to_string()
                    .try_into()
                    .expect("uri 1"),
            ),
            SanType::URI(
                "spiffe://vakhta.internal/guest/browser-1"
                    .to_string()
                    .try_into()
                    .expect("uri 2"),
            ),
        ];
        let dup_cert = dup_params.self_signed(&key).expect("self-sign dup");
        assert!(extract_spiffe_from_der(dup_cert.der()).is_none());
    }
}
