use std::path::Path;
use std::time::Duration;

use serde_json::Value;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

const DRIVER_OP_TIMEOUT: Duration = Duration::from_secs(35);

/// Errors returned while proxying NDJSON PTY requests to `vakhta-driver`.
#[derive(Debug, Error)]
pub enum PtyProxyError {
    #[error("failed to connect to vakhta-driver socket {path}: {source}")]
    Connect {
        path: String,
        source: std::io::Error,
    },
    #[error("vakhta-driver NDJSON I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("vakhta-driver returned EOF without a response")]
    UnexpectedEof,
    #[error("vakhta-driver request timed out")]
    Timeout,
    #[error("invalid JSON payload: {0}")]
    Json(#[from] serde_json::Error),
}

/// Send one NDJSON operation line to `vakhta-driver` over its Unix socket and decode the reply.
pub async fn send_driver_op(sock_path: &Path, request: &Value) -> Result<Value, PtyProxyError> {
    tokio::time::timeout(DRIVER_OP_TIMEOUT, async move {
        let stream =
            UnixStream::connect(sock_path)
                .await
                .map_err(|source| PtyProxyError::Connect {
                    path: sock_path.display().to_string(),
                    source,
                })?;
        let (read_half, mut write_half) = stream.into_split();

        let mut payload = serde_json::to_string(request)?;
        payload.push('\n');
        write_half.write_all(payload.as_bytes()).await?;
        write_half.flush().await?;

        let mut reader = BufReader::new(read_half);
        let mut resp_line = String::new();
        let bytes = reader.read_line(&mut resp_line).await?;
        if bytes == 0 {
            return Err(PtyProxyError::UnexpectedEof);
        }
        let decoded: Value = serde_json::from_str(&resp_line)?;
        Ok(decoded)
    })
    .await
    .map_err(|_| PtyProxyError::Timeout)?
}
