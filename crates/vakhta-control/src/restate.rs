use std::collections::BTreeMap;
use std::sync::RwLock;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Lifecycle state of a Restate-compatible virtual-object awakeable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum AwakeableState {
    Pending {
        virtual_object_key: String,
        created_at_ms: u64,
    },
    Resolved {
        virtual_object_key: String,
        payload: Value,
        resolved_at_ms: u64,
    },
    Rejected {
        virtual_object_key: String,
        reason: String,
        resolved_at_ms: u64,
    },
}

/// Restate-compatible virtual-object awakeable registry.
#[derive(Debug, Default)]
pub struct RestateAwakeableRegistry {
    awakeables: RwLock<BTreeMap<String, AwakeableState>>,
}

impl RestateAwakeableRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(
        &self,
        awakeable_id: impl Into<String>,
        virtual_object_key: impl Into<String>,
        created_at_ms: u64,
    ) {
        let mut guard = self.awakeables.write().expect("lock poisoned");
        guard.insert(
            awakeable_id.into(),
            AwakeableState::Pending {
                virtual_object_key: virtual_object_key.into(),
                created_at_ms,
            },
        );
    }

    pub fn resolve(&self, awakeable_id: &str, payload: Value, resolved_at_ms: u64) -> bool {
        let mut guard = self.awakeables.write().expect("lock poisoned");
        let Some(existing) = guard.get(awakeable_id).cloned() else {
            return false;
        };
        let virtual_object_key = match existing {
            AwakeableState::Pending {
                virtual_object_key, ..
            } => virtual_object_key,
            AwakeableState::Resolved { .. } | AwakeableState::Rejected { .. } => return false,
        };
        guard.insert(
            awakeable_id.to_string(),
            AwakeableState::Resolved {
                virtual_object_key,
                payload,
                resolved_at_ms,
            },
        );
        true
    }

    pub fn reject(
        &self,
        awakeable_id: &str,
        reason: impl Into<String>,
        resolved_at_ms: u64,
    ) -> bool {
        let mut guard = self.awakeables.write().expect("lock poisoned");
        let Some(existing) = guard.get(awakeable_id).cloned() else {
            return false;
        };
        let virtual_object_key = match existing {
            AwakeableState::Pending {
                virtual_object_key, ..
            } => virtual_object_key,
            AwakeableState::Resolved { .. } | AwakeableState::Rejected { .. } => return false,
        };
        guard.insert(
            awakeable_id.to_string(),
            AwakeableState::Rejected {
                virtual_object_key,
                reason: reason.into(),
                resolved_at_ms,
            },
        );
        true
    }

    #[must_use]
    pub fn get(&self, awakeable_id: &str) -> Option<AwakeableState> {
        self.awakeables
            .read()
            .expect("lock poisoned")
            .get(awakeable_id)
            .cloned()
    }
}
