use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Errors returned by content-addressed storage operations.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("object {0} not found in any healthy backend")]
    NotFound(String),
    #[error("object {0} is tombstoned and scrubbed")]
    Tombstoned(String),
    #[error("integrity mismatch for {expected}: computed {actual}")]
    IntegrityMismatch { expected: String, actual: String },
    #[error("write quorum not met: wrote {succeeded} of {required} required backends")]
    WriteQuorumFailed { succeeded: usize, required: usize },
    #[error("backend {backend} unavailable: {message}")]
    BackendUnavailable { backend: String, message: String },
    #[error("invalid digest format: {0}")]
    InvalidDigest(String),
    #[error("invalid embedding dimension {len}; maximum supported is {max}")]
    InvalidEmbeddingDimension { len: usize, max: usize },
    #[error("storage conflict: {0}")]
    Conflict(String),
    #[error("database error: {0}")]
    Database(String),
    #[error("HTTP storage error: {0}")]
    Http(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

/// Configuration descriptor for an S3-compatible CAS backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct S3BackendConfig {
    pub name: String,
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    #[serde(default)]
    pub key_prefix: String,
}

/// Compute lowercase hex SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub(crate) fn validate_digest(digest: &str) -> Result<(), StorageError> {
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(StorageError::InvalidDigest(digest.to_string()));
    }
    Ok(())
}

/// S3-compatible content-addressed object storage backend.
pub trait ObjectStore: Send + Sync {
    /// Human-readable backend name for diagnostics and failover reports.
    fn name(&self) -> &str;

    /// Store raw bytes under content-addressed `digest`.
    fn put_object(&self, digest: &str, bytes: &[u8]) -> Result<(), StorageError>;

    /// Fetch raw bytes for `digest`.
    fn get_object(&self, digest: &str) -> Result<Vec<u8>, StorageError>;

    /// Delete `digest` from this backend. Missing objects succeed idempotently.
    fn delete_object(&self, digest: &str) -> Result<bool, StorageError>;

    /// Return true if `digest` exists in this backend.
    fn exists(&self, digest: &str) -> Result<bool, StorageError>;
}

/// Deterministic in-memory `ObjectStore` with toggleable outage simulation.
#[derive(Debug)]
pub struct MemoryObjectStore {
    name: String,
    available: AtomicBool,
    objects: RwLock<BTreeMap<String, Vec<u8>>>,
}

impl MemoryObjectStore {
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            available: AtomicBool::new(true),
            objects: RwLock::new(BTreeMap::new()),
        }
    }

    /// Toggle backend availability to simulate outages during failover tests.
    pub fn set_available(&self, available: bool) {
        self.available.store(available, Ordering::SeqCst);
    }

    fn ensure_available(&self) -> Result<(), StorageError> {
        if !self.available.load(Ordering::SeqCst) {
            return Err(StorageError::BackendUnavailable {
                backend: self.name.clone(),
                message: "simulated outage".to_string(),
            });
        }
        Ok(())
    }
}

impl ObjectStore for MemoryObjectStore {
    fn name(&self) -> &str {
        &self.name
    }

    fn put_object(&self, digest: &str, bytes: &[u8]) -> Result<(), StorageError> {
        self.ensure_available()?;
        validate_digest(digest)?;
        let mut guard = self.objects.write().expect("lock poisoned");
        guard.insert(digest.to_string(), bytes.to_vec());
        Ok(())
    }

    fn get_object(&self, digest: &str) -> Result<Vec<u8>, StorageError> {
        self.ensure_available()?;
        validate_digest(digest)?;
        let guard = self.objects.read().expect("lock poisoned");
        guard
            .get(digest)
            .cloned()
            .ok_or_else(|| StorageError::NotFound(digest.to_string()))
    }

    fn delete_object(&self, digest: &str) -> Result<bool, StorageError> {
        self.ensure_available()?;
        validate_digest(digest)?;
        let mut guard = self.objects.write().expect("lock poisoned");
        Ok(guard.remove(digest).is_some())
    }

    fn exists(&self, digest: &str) -> Result<bool, StorageError> {
        self.ensure_available()?;
        validate_digest(digest)?;
        let guard = self.objects.read().expect("lock poisoned");
        Ok(guard.contains_key(digest))
    }
}

/// Content-addressed local filesystem `ObjectStore` using atomic temp-file writes.
#[derive(Debug)]
pub struct FsObjectStore {
    name: String,
    root: PathBuf,
}

impl FsObjectStore {
    pub fn new(name: impl Into<String>, root: impl Into<PathBuf>) -> Result<Self, StorageError> {
        let root = root.into();
        fs::create_dir_all(root.join("objects"))?;
        Ok(Self {
            name: name.into(),
            root,
        })
    }

    fn object_path(&self, digest: &str) -> Result<PathBuf, StorageError> {
        validate_digest(digest)?;
        Ok(self.root.join("objects").join(&digest[0..2]).join(digest))
    }
}

impl ObjectStore for FsObjectStore {
    fn name(&self) -> &str {
        &self.name
    }

    fn put_object(&self, digest: &str, bytes: &[u8]) -> Result<(), StorageError> {
        let path = self.object_path(digest)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp_path = path.with_extension("tmp");
        fs::write(&tmp_path, bytes)?;
        fs::rename(&tmp_path, &path)?;
        Ok(())
    }

    fn get_object(&self, digest: &str) -> Result<Vec<u8>, StorageError> {
        let path = self.object_path(digest)?;
        match fs::read(&path) {
            Ok(bytes) => Ok(bytes),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Err(StorageError::NotFound(digest.to_string()))
            }
            Err(err) => Err(StorageError::Io(err)),
        }
    }

    fn delete_object(&self, digest: &str) -> Result<bool, StorageError> {
        let path = self.object_path(digest)?;
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(StorageError::Io(err)),
        }
    }

    fn exists(&self, digest: &str) -> Result<bool, StorageError> {
        let path = self.object_path(digest)?;
        Ok(path.is_file())
    }
}

/// Summary returned after fanning out a CAS write across configured backends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasWriteReport {
    pub digest: String,
    pub bytes: usize,
    pub written_backends: Vec<String>,
    pub failed_backends: Vec<String>,
}

/// Summary returned after tombstoning and scrubbing an object across backends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrubReport {
    pub digest: String,
    pub scrubbed_backends: Vec<String>,
    pub failed_backends: Vec<String>,
}

/// Multi-backend SHA-256 CAS coordinator supporting fan-out writes, read failover, and scrubbing.
pub struct MultiBackendCas {
    backends: Vec<Arc<dyn ObjectStore>>,
    write_quorum: usize,
    tombstones: RwLock<BTreeSet<String>>,
}

impl MultiBackendCas {
    /// Construct a `MultiBackendCas` requiring at least `write_quorum` backends per write.
    #[must_use]
    pub fn new(backends: Vec<Arc<dyn ObjectStore>>, write_quorum: usize) -> Self {
        let quorum = write_quorum.max(1);
        Self {
            backends,
            write_quorum: quorum,
            tombstones: RwLock::new(BTreeSet::new()),
        }
    }

    /// Write `bytes` to all configured backends under their SHA-256 digest.
    pub fn put(&self, bytes: &[u8]) -> Result<CasWriteReport, StorageError> {
        let digest = sha256_hex(bytes);
        if self.is_tombstoned(&digest) {
            return Err(StorageError::Tombstoned(digest));
        }

        let mut written = Vec::new();
        let mut failed = Vec::new();

        for backend in &self.backends {
            match backend.put_object(&digest, bytes) {
                Ok(()) => written.push(backend.name().to_string()),
                Err(_) => failed.push(backend.name().to_string()),
            }
        }

        if written.len() < self.write_quorum {
            return Err(StorageError::WriteQuorumFailed {
                succeeded: written.len(),
                required: self.write_quorum,
            });
        }

        Ok(CasWriteReport {
            digest,
            bytes: bytes.len(),
            written_backends: written,
            failed_backends: failed,
        })
    }

    /// Read `digest` with failover across backends and verify SHA-256 integrity.
    pub fn get(&self, digest: &str) -> Result<Vec<u8>, StorageError> {
        validate_digest(digest)?;
        if self.is_tombstoned(digest) {
            return Err(StorageError::Tombstoned(digest.to_string()));
        }

        let mut last_err = StorageError::NotFound(digest.to_string());
        for backend in &self.backends {
            match backend.get_object(digest) {
                Ok(bytes) => {
                    let actual = sha256_hex(&bytes);
                    if actual != digest {
                        last_err = StorageError::IntegrityMismatch {
                            expected: digest.to_string(),
                            actual,
                        };
                        continue;
                    }
                    return Ok(bytes);
                }
                Err(err) => {
                    last_err = err;
                }
            }
        }

        Err(last_err)
    }

    /// Tombstone `digest` and delete its bytes from every backend.
    pub fn tombstone_and_scrub(&self, digest: &str) -> Result<ScrubReport, StorageError> {
        validate_digest(digest)?;
        {
            let mut guard = self.tombstones.write().expect("lock poisoned");
            guard.insert(digest.to_string());
        }

        let mut scrubbed = Vec::new();
        let mut failed = Vec::new();
        for backend in &self.backends {
            match backend.delete_object(digest) {
                Ok(_) => scrubbed.push(backend.name().to_string()),
                Err(_) => failed.push(backend.name().to_string()),
            }
        }

        Ok(ScrubReport {
            digest: digest.to_string(),
            scrubbed_backends: scrubbed,
            failed_backends: failed,
        })
    }

    /// Return true if `digest` has been tombstoned.
    #[must_use]
    pub fn is_tombstoned(&self, digest: &str) -> bool {
        self.tombstones
            .read()
            .expect("lock poisoned")
            .contains(digest)
    }

    /// Return all tombstoned digests for durable snapshotting.
    #[must_use]
    pub fn tombstones(&self) -> BTreeSet<String> {
        self.tombstones.read().expect("lock poisoned").clone()
    }

    /// Restore tombstoned digests after process restart.
    pub fn restore_tombstones(&self, digests: impl IntoIterator<Item = String>) {
        let mut guard = self.tombstones.write().expect("lock poisoned");
        guard.extend(digests);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_backend_fanout_failover_and_scrub() {
        let primary = Arc::new(MemoryObjectStore::new("s3-primary"));
        let tmp = tempfile::tempdir().expect("tempdir");
        let secondary = Arc::new(FsObjectStore::new("fs-secondary", tmp.path()).expect("fs store"));

        let cas = MultiBackendCas::new(
            vec![
                primary.clone() as Arc<dyn ObjectStore>,
                secondary as Arc<dyn ObjectStore>,
            ],
            1,
        );

        let payload = b"checkpoint state payload";
        let report = cas.put(payload).expect("put succeeds");
        assert_eq!(report.written_backends.len(), 2);

        // Simulate primary backend outage: reads fail over cleanly to secondary.
        primary.set_available(false);
        let fetched = cas.get(&report.digest).expect("failover read succeeds");
        assert_eq!(fetched, payload);

        // Bring primary back and tombstone/scrub across all backends.
        primary.set_available(true);
        let scrub = cas
            .tombstone_and_scrub(&report.digest)
            .expect("scrub succeeds");
        assert_eq!(scrub.scrubbed_backends.len(), 2);

        let err = cas
            .get(&report.digest)
            .expect_err("tombstoned object denied");
        assert!(matches!(err, StorageError::Tombstoned(_)));
        let put_err = cas
            .put(payload)
            .expect_err("cannot resurrect tombstoned digest");
        assert!(matches!(put_err, StorageError::Tombstoned(_)));
    }
}
