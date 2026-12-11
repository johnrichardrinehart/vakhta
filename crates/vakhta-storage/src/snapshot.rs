use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vakhta_core::broker::CapabilityBroker;
use vakhta_core::classifier::ClassifierRegistry;
use vakhta_core::cloud::CloudRegistry;
use vakhta_core::compute::ComputeRegistry;
use vakhta_core::compute_broker::ComputeBrokerState;
use vakhta_core::escalation::EscalationRegistry;
use vakhta_core::memory::MemoryStore;
use vakhta_core::pubsub::PubSubRegistry;
use vakhta_core::session::{SessionId, SessionState};
use vakhta_core::stepup::StepUpRegistry;

use crate::cas::StorageError;

/// Serializable snapshot of authoritative control-plane state.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ControlPlaneSnapshot {
    #[serde(default)]
    pub sessions: BTreeMap<SessionId, SessionState>,
    #[serde(default)]
    pub memory: MemoryStore,
    #[serde(default)]
    pub broker: CapabilityBroker,
    #[serde(default)]
    pub classifier: ClassifierRegistry,
    #[serde(default)]
    pub compute: ComputeRegistry,
    #[serde(default)]
    pub cas_tombstones: BTreeSet<String>,
    #[serde(default)]
    pub stepup: StepUpRegistry,
    #[serde(default)]
    pub cloud: CloudRegistry,
    #[serde(default)]
    pub pubsub: PubSubRegistry,
    #[serde(default)]
    pub escalation: EscalationRegistry,
    #[serde(default)]
    pub compute_broker: ComputeBrokerState,
}

/// Persistence adapter for authoritative control-plane snapshots.
pub trait SnapshotStore: Send + Sync {
    fn load(&self) -> Result<Option<ControlPlaneSnapshot>, StorageError>;
    fn save(&self, snapshot: &ControlPlaneSnapshot) -> Result<(), StorageError>;
}

/// No-op in-memory snapshot store for ephemeral runs.
#[derive(Debug, Default)]
pub struct MemorySnapshotStore;

impl SnapshotStore for MemorySnapshotStore {
    fn load(&self) -> Result<Option<ControlPlaneSnapshot>, StorageError> {
        Ok(None)
    }

    fn save(&self, _snapshot: &ControlPlaneSnapshot) -> Result<(), StorageError> {
        Ok(())
    }
}

/// Atomic JSON-file snapshot store for crash-safe restart and failover testing.
#[derive(Debug, Clone)]
pub struct JsonFileSnapshotStore {
    path: PathBuf,
}

impl JsonFileSnapshotStore {
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl SnapshotStore for JsonFileSnapshotStore {
    fn load(&self) -> Result<Option<ControlPlaneSnapshot>, StorageError> {
        match fs::read(&self.path) {
            Ok(bytes) => {
                let snapshot = serde_json::from_slice(&bytes)?;
                Ok(Some(snapshot))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(StorageError::Io(err)),
        }
    }

    fn save(&self, snapshot: &ControlPlaneSnapshot) -> Result<(), StorageError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(snapshot)?;
        fs::write(&tmp, bytes)?;
        fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vakhta_core::session::HostId;

    #[test]
    fn json_snapshot_roundtrips_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = JsonFileSnapshotStore::new(dir.path().join("state.json"));
        assert!(store.load().expect("initial load").is_none());

        let mut snap = ControlPlaneSnapshot::default();
        snap.sessions.insert(
            SessionId::new("sess-1"),
            SessionState::new(SessionId::new("sess-1"), HostId::new("host-a"), 100),
        );
        store.save(&snap).expect("save succeeds");

        let loaded = store
            .load()
            .expect("reload succeeds")
            .expect("snapshot exists");
        assert_eq!(loaded, snap);
    }

    #[test]
    fn legacy_snapshot_without_stepup_deserializes_with_default_registry() {
        let legacy_json = br#"{"sessions":{},"cas_tombstones":[]}"#;
        let loaded: ControlPlaneSnapshot =
            serde_json::from_slice(legacy_json).expect("legacy snapshot decodes");
        assert!(loaded.stepup.challenges.is_empty());
        assert!(loaded.stepup.grants.is_empty());
        assert!(loaded.cloud.instances.is_empty());
        assert!(loaded.pubsub.topics.is_empty());
        assert!(loaded.escalation.events_by_approval.is_empty());
    }
}
