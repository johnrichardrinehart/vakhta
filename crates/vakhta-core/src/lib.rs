pub mod broker;
pub mod classifier;
pub mod cloud;
pub mod compute;
pub mod compute_broker;
pub mod escalation;
pub mod identity;
pub mod memory;
pub mod pubsub;
pub mod session;
pub mod stepup;
pub mod util;

use std::time::{SystemTime, UNIX_EPOCH};

/// Return the current wall-clock time in Unix milliseconds.
#[must_use]
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}
