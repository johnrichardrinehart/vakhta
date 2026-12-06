use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

/// Default delay before Tier 2 SMS/email escalation fires (5 minutes).
pub const DEFAULT_TIER2_DELAY_MS: u64 = 5 * 60 * 1000;

/// Default delay before Tier 3 voice escalation fires (15 minutes).
pub const DEFAULT_TIER3_DELAY_MS: u64 = 15 * 60 * 1000;

/// Default delay before an unresolved approval auto-denies (30 minutes).
pub const DEFAULT_DENY_DELAY_MS: u64 = 30 * 60 * 1000;

/// Ordered stage in the 3-tier human approval escalation ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalationTier {
    Tier1Ntfy,
    Tier2SmsEmail,
    Tier3Voice,
    DefaultDenyTimeout,
}

impl EscalationTier {
    /// Return the canonical snake_case wire label for this escalation tier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tier1Ntfy => "tier1_ntfy",
            Self::Tier2SmsEmail => "tier2_sms_email",
            Self::Tier3Voice => "tier3_voice",
            Self::DefaultDenyTimeout => "default_deny_timeout",
        }
    }

    /// Return the default delivery channel label for this tier.
    #[must_use]
    pub const fn default_channel(self) -> &'static str {
        match self {
            Self::Tier1Ntfy => "ntfy",
            Self::Tier2SmsEmail => "sms_email",
            Self::Tier3Voice => "voice",
            Self::DefaultDenyTimeout => "default_deny_timeout",
        }
    }
}

impl fmt::Display for EscalationTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Delay schedule and channel policy for approval escalation and default-deny timeout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalationPolicy {
    #[serde(default = "default_tier2_delay_ms")]
    pub tier2_delay_ms: u64,
    #[serde(default = "default_tier3_delay_ms")]
    pub tier3_delay_ms: u64,
    #[serde(default = "default_deny_delay_ms")]
    pub default_deny_delay_ms: u64,
    #[serde(default = "default_voice_enabled")]
    pub voice_enabled: bool,
}

const fn default_tier2_delay_ms() -> u64 {
    DEFAULT_TIER2_DELAY_MS
}

const fn default_tier3_delay_ms() -> u64 {
    DEFAULT_TIER3_DELAY_MS
}

const fn default_deny_delay_ms() -> u64 {
    DEFAULT_DENY_DELAY_MS
}

const fn default_voice_enabled() -> bool {
    true
}

impl Default for EscalationPolicy {
    fn default() -> Self {
        Self {
            tier2_delay_ms: DEFAULT_TIER2_DELAY_MS,
            tier3_delay_ms: DEFAULT_TIER3_DELAY_MS,
            default_deny_delay_ms: DEFAULT_DENY_DELAY_MS,
            voice_enabled: true,
        }
    }
}

/// Recorded escalation dispatch event carrying strictly opaque alert metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalationEvent {
    pub approval_request_id: String,
    pub awakeable_id: String,
    pub tier: EscalationTier,
    pub channel: String,
    pub dispatched_at_ms: u64,
    pub opaque_message: String,
}

/// Format an opaque operator alert containing only the tier and approval request ID.
///
/// Secrets, capability leases, and approval tokens are never included.
#[must_use]
pub fn format_opaque_escalation_message(approval_request_id: &str, tier: EscalationTier) -> String {
    match tier {
        EscalationTier::Tier1Ntfy => {
            format!("vakhta approval required: request_id={approval_request_id} (tier=tier1_ntfy)")
        }
        EscalationTier::Tier2SmsEmail => format!(
            "vakhta escalation: approval pending for request_id={approval_request_id} (tier=tier2_sms_email)"
        ),
        EscalationTier::Tier3Voice => format!(
            "vakhta urgent voice escalation: approval pending for request_id={approval_request_id} (tier=tier3_voice)"
        ),
        EscalationTier::DefaultDenyTimeout => format!(
            "vakhta default-deny timeout: approval rejected for request_id={approval_request_id}"
        ),
    }
}

/// Stateful registry tracking dispatched escalation tiers per approval request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalationRegistry {
    #[serde(default)]
    pub policy: EscalationPolicy,
    #[serde(default)]
    pub events_by_approval: BTreeMap<String, Vec<EscalationEvent>>,
}

impl EscalationRegistry {
    /// Create a registry with a custom `EscalationPolicy`.
    #[must_use]
    pub fn with_policy(policy: EscalationPolicy) -> Self {
        Self {
            policy,
            events_by_approval: BTreeMap::new(),
        }
    }

    /// Return true when `tier` has already been dispatched for `approval_request_id`.
    #[must_use]
    pub fn has_dispatched(&self, approval_request_id: &str, tier: EscalationTier) -> bool {
        self.events_by_approval
            .get(approval_request_id)
            .is_some_and(|events| events.iter().any(|ev| ev.tier == tier))
    }

    /// Idempotently record a tier dispatch for `approval_request_id`.
    ///
    /// Returns `(event, true)` on first dispatch for that `(approval_request_id, tier)` pair,
    /// or `(existing_event, false)` when duplicate delivery is deduplicated.
    pub fn record_dispatch(
        &mut self,
        approval_request_id: impl Into<String>,
        awakeable_id: impl Into<String>,
        tier: EscalationTier,
        channel: impl Into<String>,
        dispatched_at_ms: u64,
    ) -> (EscalationEvent, bool) {
        let req_id = approval_request_id.into();
        let entry = self.events_by_approval.entry(req_id.clone()).or_default();
        if let Some(existing) = entry.iter().find(|ev| ev.tier == tier) {
            return (existing.clone(), false);
        }

        let event = EscalationEvent {
            opaque_message: format_opaque_escalation_message(&req_id, tier),
            approval_request_id: req_id,
            awakeable_id: awakeable_id.into(),
            tier,
            channel: channel.into(),
            dispatched_at_ms,
        };
        entry.push(event.clone());
        (event, true)
    }

    /// Return all recorded escalation events for `approval_request_id` in dispatch order.
    #[must_use]
    pub fn events_for(&self, approval_request_id: &str) -> Vec<EscalationEvent> {
        self.events_by_approval
            .get(approval_request_id)
            .cloned()
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_matches_3tier_escalation_schedule() {
        let policy = EscalationPolicy::default();
        assert_eq!(policy.tier2_delay_ms, 5 * 60 * 1000);
        assert_eq!(policy.tier3_delay_ms, 15 * 60 * 1000);
        assert_eq!(policy.default_deny_delay_ms, 30 * 60 * 1000);
        assert!(policy.voice_enabled);
    }

    #[test]
    fn escalation_dispatch_is_idempotent_per_tier_and_opaque() {
        let mut reg = EscalationRegistry::default();

        let (e1, fresh1) = reg.record_dispatch(
            "apr-000001",
            "restate-awk-000001",
            EscalationTier::Tier1Ntfy,
            "ntfy",
            1_000,
        );
        assert!(fresh1);
        assert!(e1.opaque_message.contains("apr-000001"));
        assert!(!e1.opaque_message.contains("token"));

        // Duplicate delivery of Tier 1 is deduplicated cleanly.
        let (e1_dup, fresh_dup) = reg.record_dispatch(
            "apr-000001",
            "restate-awk-000001",
            EscalationTier::Tier1Ntfy,
            "ntfy",
            2_000,
        );
        assert!(!fresh_dup);
        assert_eq!(e1_dup, e1);

        let (_, fresh2) = reg.record_dispatch(
            "apr-000001",
            "restate-awk-000001",
            EscalationTier::Tier2SmsEmail,
            "sms_email",
            301_000,
        );
        let (_, fresh3) = reg.record_dispatch(
            "apr-000001",
            "restate-awk-000001",
            EscalationTier::Tier3Voice,
            "voice",
            901_000,
        );
        let (_, fresh4) = reg.record_dispatch(
            "apr-000001",
            "restate-awk-000001",
            EscalationTier::DefaultDenyTimeout,
            "default_deny_timeout",
            1_801_000,
        );
        assert!(fresh2 && fresh3 && fresh4);

        let events = reg.events_for("apr-000001");
        let tiers: Vec<EscalationTier> = events.iter().map(|e| e.tier).collect();
        assert_eq!(
            tiers,
            vec![
                EscalationTier::Tier1Ntfy,
                EscalationTier::Tier2SmsEmail,
                EscalationTier::Tier3Voice,
                EscalationTier::DefaultDenyTimeout,
            ]
        );
    }
}
