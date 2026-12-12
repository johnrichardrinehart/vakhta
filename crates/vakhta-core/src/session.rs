use std::collections::BTreeSet;
use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::{BuildHasher, Hasher};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Stable identifier for a managed agent session.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SessionId(pub String);

impl SessionId {
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Stable identifier for an execution host.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct HostId(pub String);

impl HostId {
    pub const UNASSIGNED: &'static str = "unassigned";

    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    #[must_use]
    pub fn unassigned() -> Self {
        Self(Self::UNASSIGNED.to_string())
    }

    #[must_use]
    pub fn is_unassigned(&self) -> bool {
        let trimmed = self.0.trim();
        trimmed.is_empty() || trimmed == Self::UNASSIGNED
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HostId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Monotonic fencing token that prevents stale hosts from mutating a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Epoch(pub u64);

impl Epoch {
    pub const INITIAL: Self = Self(1);

    #[must_use]
    pub const fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }

    #[must_use]
    pub const fn value(self) -> u64 {
        self.0
    }
}

/// Lifecycle state of a managed session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    Pending,
    Active,
    Idle,
    Migrating,
    Suspended,
    Terminated,
    Failed,
}

/// Classification of an append-only semantic delta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeltaKind {
    TurnDigest,
    ToolCall,
    ToolResult,
    SteeringApplied,
    StatusChanged,
    Migrated,
    ArtifactStored,
}

/// Classification of an ephemeral real-time streaming chunk emitted during an active turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamChunkKind {
    TurnStart,
    ThinkingDelta,
    AssistantTextDelta,
    ToolCallDelta,
    ToolOutputDelta,
    TurnEnd,
}

/// Ephemeral real-time stream chunk broadcast to live SSE subscribers during a turn.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionStreamChunk {
    pub session_id: SessionId,
    pub epoch: Epoch,
    pub request_id: String,
    pub timestamp_ms: u64,
    pub kind: StreamChunkKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    #[serde(default)]
    pub payload: Value,
}

/// Ordered semantic delta emitted by a session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SemanticDelta {
    pub session_id: SessionId,
    pub epoch: Epoch,
    pub seq: u64,
    pub timestamp_ms: u64,
    pub kind: DeltaKind,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_digest: Option<String>,
    #[serde(default)]
    pub payload: Value,
}

/// Idempotent steering command addressed to a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SteeringIntent {
    pub request_id: String,
    pub session_id: SessionId,
    pub prompt: String,
    pub requested_by: String,
    pub timestamp_ms: u64,
}

/// Result of applying a steering intent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SteeringReceipt {
    pub request_id: String,
    pub deduplicated: bool,
    pub delta: Option<SemanticDelta>,
}

/// Tool execution locality chosen by an attached external session driver.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolLocality {
    #[default]
    Remote,
    Local,
}

impl ToolLocality {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Remote => "remote",
            Self::Local => "local",
        }
    }
}

/// Exclusive driver takeover lease held by an external attached harness (e.g. omp, pi, claude-code).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverLease {
    pub driver_id: String,
    pub driver_spiffe_id: String,
    pub epoch: Epoch,
    #[serde(default)]
    pub tool_locality: ToolLocality,
    pub lease_ttl_ms: u64,
    pub acquired_at_ms: u64,
    pub last_heartbeat_ms: u64,
    pub expires_at_ms: u64,
}

impl DriverLease {
    #[must_use]
    pub const fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_ms
    }
}

/// Curated concrete nouns used for memorable `<noun>-<adjective>-<noun>-<number>` session IDs.
pub const SESSION_NOUNS: &[&str] = &[
    "acorn", "alder", "anvil", "aspen", "badger", "beacon", "birch", "boulder", "brook", "cactus",
    "canyon", "cedar", "clover", "comet", "coral", "crane", "cypress", "delta", "drift", "ember",
    "falcon", "fern", "fjord", "flint", "geyser", "glacier", "granite", "grove", "harbor", "heron",
    "hollow", "indigo", "island", "jasper", "kestrel", "lagoon", "lantern", "larch", "lichen",
    "lotus", "lynx", "maple", "marmot", "meadow", "moss", "nebula", "orchard", "osprey", "otter",
    "panther", "pebble", "pelican", "pine", "plover", "poppy", "prairie", "quartz", "raven",
    "redwood", "ridge", "river", "robin", "saffron", "salmon", "sequoia", "sparrow", "spruce",
    "starling", "summit", "terrace", "thistle", "timber", "trail", "tundra", "valley", "walnut",
    "willow", "wombat", "wren", "yarrow",
];

/// Curated adjectives used for memorable `<noun>-<adjective>-<noun>-<number>` session IDs.
pub const SESSION_ADJECTIVES: &[&str] = &[
    "agile", "amber", "arctic", "azure", "bold", "bright", "brisk", "bronze", "calm", "clear",
    "clever", "cobalt", "copper", "crisp", "dapper", "deft", "eager", "emerald", "faint", "fast",
    "fierce", "fleet", "frosty", "gentle", "gilded", "glad", "golden", "grand", "green", "hardy",
    "hazy", "ivory", "jolly", "keen", "kind", "lively", "lucid", "lunar", "mellow", "mighty",
    "misty", "nimble", "noble", "ochre", "olive", "opal", "patient", "placid", "plain", "proud",
    "quick", "quiet", "rapid", "ready", "rosy", "russet", "rustic", "scarlet", "serene", "sharp",
    "silver", "sleek", "smart", "smooth", "solar", "solid", "spry", "steady", "stout", "sunny",
    "swift", "teal", "tidy", "velvet", "vivid", "warm", "wild", "wise", "witty", "zesty",
];

/// Generate a memorable hyphenated session ID of the form `<noun>-<adjective>-<noun>-<number>`.
///
/// The two nouns are guaranteed to be distinct and the trailing number is in `10..=99`.
#[must_use]
pub fn generate_memorable_session_id(salt: u64) -> SessionId {
    let mut h1 = RandomState::new().build_hasher();
    h1.write_u64(salt);
    let r1 = h1.finish();

    let mut h2 = RandomState::new().build_hasher();
    h2.write_u64(salt.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1));
    let r2 = h2.finish();

    let n_len = SESSION_NOUNS.len() as u64;
    let a_len = SESSION_ADJECTIVES.len() as u64;

    let noun1_idx = (r1 % n_len) as usize;
    let adj_idx = ((r1 / n_len) % a_len) as usize;
    let mut noun2_idx = (r2 % (n_len - 1)) as usize;
    if noun2_idx >= noun1_idx {
        noun2_idx += 1;
    }
    let num = 10 + ((r2 / n_len) % 90);

    SessionId::new(format!(
        "{}-{}-{}-{num}",
        SESSION_NOUNS[noun1_idx], SESSION_ADJECTIVES[adj_idx], SESSION_NOUNS[noun2_idx]
    ))
}

/// Result error from fuzzy session ID resolution.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SessionLookupError {
    #[error("session '{query}' not found")]
    NotFound { query: String },
    #[error("ambiguous session '{query}' matches multiple sessions: {}", matches.join(", "))]
    Ambiguous { query: String, matches: Vec<String> },
}

fn segment_prefix_matches(query_tokens: &[&str], candidate: &str) -> bool {
    if query_tokens.is_empty() {
        return false;
    }
    let segs: Vec<&str> = candidate
        .split(|c: char| matches!(c, '-' | '_' | ' '))
        .filter(|s| !s.is_empty())
        .collect();
    if segs.len() < query_tokens.len() {
        return false;
    }
    // Backtracking distinct-segment matching (small segment counts, typically 4).
    fn assign(tokens: &[&str], segs: &[&str], used: &mut [bool]) -> bool {
        let Some((&tok, rest)) = tokens.split_first() else {
            return true;
        };
        for (i, seg) in segs.iter().enumerate() {
            if !used[i] && seg.starts_with(tok) {
                used[i] = true;
                if assign(rest, segs, used) {
                    return true;
                }
                used[i] = false;
            }
        }
        false
    }
    let mut used = vec![false; segs.len()];
    assign(query_tokens, &segs, &mut used)
}

fn is_alnum_subsequence(needle: &str, haystack: &str) -> bool {
    let mut n_chars = needle.chars().filter(|c| c.is_ascii_alphanumeric());
    let Some(mut target) = n_chars.next() else {
        return false;
    };
    let mut count = 1usize;
    for hc in haystack.chars().filter(|c| c.is_ascii_alphanumeric()) {
        if hc == target {
            match n_chars.next() {
                Some(next) => {
                    target = next;
                    count += 1;
                }
                None => return count >= 3,
            }
        }
    }
    false
}

fn damerau_levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let (m, n) = (a.len(), b.len());
    if m == 0 {
        return n;
    }
    if n == 0 {
        return m;
    }
    let mut dp = vec![vec![0usize; n + 1]; m + 1];
    for (i, row) in dp.iter_mut().enumerate().take(m + 1) {
        row[0] = i;
    }
    for (j, cell) in dp[0].iter_mut().enumerate().take(n + 1) {
        *cell = j;
    }
    for i in 1..=m {
        for j in 1..=n {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut best = (dp[i - 1][j] + 1)
                .min(dp[i][j - 1] + 1)
                .min(dp[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                best = best.min(dp[i - 2][j - 2] + 1);
            }
            dp[i][j] = best;
        }
    }
    dp[m][n]
}

fn fuzzy_typo_matches(query_tokens: &[&str], q_lower: &str, candidate: &str) -> bool {
    if q_lower.len() < 4 {
        return false;
    }
    if damerau_levenshtein(q_lower, candidate) <= 2 {
        return true;
    }
    if query_tokens.is_empty() {
        return false;
    }
    let segs: Vec<&str> = candidate
        .split(|c: char| matches!(c, '-' | '_' | ' '))
        .filter(|s| !s.is_empty())
        .collect();
    if segs.len() < query_tokens.len() {
        return false;
    }
    fn assign_typo(tokens: &[&str], segs: &[&str], used: &mut [bool]) -> bool {
        let Some((&tok, rest)) = tokens.split_first() else {
            return true;
        };
        let max_dist = usize::from(tok.len() >= 4);
        for (i, seg) in segs.iter().enumerate() {
            if !used[i]
                && (seg.starts_with(tok)
                    || (max_dist > 0 && damerau_levenshtein(tok, seg) <= max_dist))
            {
                used[i] = true;
                if assign_typo(rest, segs, used) {
                    return true;
                }
                used[i] = false;
            }
        }
        false
    }
    let mut used = vec![false; segs.len()];
    assign_typo(query_tokens, &segs, &mut used)
}

/// Resolve a user-supplied session selector against `candidates` using tiered fuzzy matching.
///
/// Exact matches always win immediately. Lower tiers match prefixes, hyphen-separated segment
/// prefixes, substrings, ordered alphanumeric subsequences, and small typos. Any ambiguity at
/// the winning tier fails with [`SessionLookupError::Ambiguous`].
pub fn resolve_session_id_fuzzy<'a>(
    query: &str,
    candidates: impl IntoIterator<Item = &'a str>,
) -> Result<SessionId, SessionLookupError> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err(SessionLookupError::NotFound {
            query: String::new(),
        });
    }

    let mut unique: Vec<&'a str> = candidates.into_iter().collect();
    unique.sort_unstable();
    unique.dedup();

    // Tier 0a: exact case-sensitive match.
    if let Some(&exact) = unique.iter().find(|&&c| c == trimmed) {
        return Ok(SessionId::new(exact));
    }

    let q_lower = trimmed.to_ascii_lowercase();
    let lowered: Vec<(&'a str, String)> = unique
        .iter()
        .map(|&c| (c, c.to_ascii_lowercase()))
        .collect();

    let pick = |mut matches: Vec<String>| -> Option<Result<SessionId, SessionLookupError>> {
        if matches.is_empty() {
            None
        } else if matches.len() == 1 {
            Some(Ok(SessionId::new(matches.remove(0))))
        } else {
            matches.sort();
            Some(Err(SessionLookupError::Ambiguous {
                query: trimmed.to_string(),
                matches,
            }))
        }
    };

    // Tier 0b: exact case-insensitive match.
    if let Some(res) = pick(
        lowered
            .iter()
            .filter(|(_, lc)| lc == &q_lower)
            .map(|(orig, _)| (*orig).to_string())
            .collect(),
    ) {
        return res;
    }

    // Tier 1: prefix match.
    if let Some(res) = pick(
        lowered
            .iter()
            .filter(|(_, lc)| lc.starts_with(&q_lower))
            .map(|(orig, _)| (*orig).to_string())
            .collect(),
    ) {
        return res;
    }

    let query_tokens: Vec<&str> = q_lower
        .split(|c: char| matches!(c, '-' | '_' | ' '))
        .filter(|s| !s.is_empty())
        .collect();

    // Tier 2: hyphen/token segment prefix match (e.g. `amber-beacon`, `otter-42`, `beacon`, `42`).
    if let Some(res) = pick(
        lowered
            .iter()
            .filter(|(_, lc)| segment_prefix_matches(&query_tokens, lc))
            .map(|(orig, _)| (*orig).to_string())
            .collect(),
    ) {
        return res;
    }

    // Tier 3: substring match.
    if let Some(res) = pick(
        lowered
            .iter()
            .filter(|(_, lc)| lc.contains(&q_lower))
            .map(|(orig, _)| (*orig).to_string())
            .collect(),
    ) {
        return res;
    }

    // Tier 4: ordered alphanumeric subsequence (for queries with >= 3 alphanumeric chars).
    if q_lower
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .count()
        >= 3
    {
        if let Some(res) = pick(
            lowered
                .iter()
                .filter(|(_, lc)| is_alnum_subsequence(&q_lower, lc))
                .map(|(orig, _)| (*orig).to_string())
                .collect(),
        ) {
            return res;
        }
    }

    // Tier 5: typo-tolerant match (Damerau-Levenshtein).
    if let Some(res) = pick(
        lowered
            .iter()
            .filter(|(_, lc)| fuzzy_typo_matches(&query_tokens, &q_lower, lc))
            .map(|(orig, _)| (*orig).to_string())
            .collect(),
    ) {
        return res;
    }

    Err(SessionLookupError::NotFound {
        query: trimmed.to_string(),
    })
}

/// Normalize an arbitrary user-assigned session tag (trimmed, lowercase, `[a-z0-9._:/-]`, max 64 chars).
#[must_use]
pub fn normalize_session_tag(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/'))
    {
        Some(trimmed)
    } else {
        None
    }
}

/// Extract unique 64-hex SHA-256 digests referenced via canonical `blob:sha256:<64-hex>` tokens.
#[must_use]
pub fn extract_blob_sha256_digests(text: &str) -> Vec<String> {
    const PREFIX: &str = "blob:sha256:";
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(idx) = rest.find(PREFIX) {
        let after = &rest[idx + PREFIX.len()..];
        if after.len() >= 64 {
            let candidate = &after[..64];
            let valid_hex = candidate.bytes().all(|b| b.is_ascii_hexdigit());
            let boundary_ok = after
                .as_bytes()
                .get(64)
                .is_none_or(|b| !b.is_ascii_hexdigit());
            if valid_hex && boundary_ok {
                let lower = candidate.to_ascii_lowercase();
                if seen.insert(lower.clone()) {
                    out.push(lower);
                }
            }
        }
        rest = after;
    }
    out
}

/// Errors produced by session state transitions.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SessionError {
    #[error("stale epoch {provided} for session {session_id}; current epoch is {current}")]
    StaleEpoch {
        session_id: SessionId,
        provided: u64,
        current: u64,
    },
    #[error("steering session mismatch: expected {expected}, got {got}")]
    SessionMismatch { expected: SessionId, got: SessionId },
    #[error("steering request_id cannot be empty")]
    EmptyRequestId,
    #[error("steering prompt cannot be empty")]
    EmptyPrompt,
    #[error("session {0} is terminated")]
    Terminated(SessionId),
    #[error("session {session_id} is pinned to host {pinned_host} and cannot run on {target_host}")]
    PinnedToHost {
        session_id: SessionId,
        pinned_host: HostId,
        target_host: HostId,
    },
    #[error(
        "session {session_id} is active on host {current_host}; pass force_migrate to move it to {target_host}"
    )]
    ActiveOnDifferentHost {
        session_id: SessionId,
        current_host: HostId,
        target_host: HostId,
    },
    #[error("session {session_id} is already driven by {current_driver} (pass force to take over)")]
    DriverLeaseConflict {
        session_id: SessionId,
        current_driver: String,
    },
    #[error("session {session_id} does not have an active matching driver lease for {driver_id}")]
    DriverLeaseNotFound {
        session_id: SessionId,
        driver_id: String,
    },
}

/// Authoritative control-plane state for a single session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionState {
    pub session_id: SessionId,
    pub host_id: HostId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_host_id: Option<HostId>,
    pub epoch: Epoch,
    pub status: SessionStatus,
    pub next_seq: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner_spiffe_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_session_id: Option<SessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_session_id: Option<SessionId>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub origin_owner_spiffe_id: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub halted_by_revocation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub halted_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_cas_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_lease: Option<DriverLease>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub tags: BTreeSet<String>,
    #[serde(default)]
    pub applied_steering_ids: BTreeSet<String>,
    #[serde(default)]
    pub deltas: Vec<SemanticDelta>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl SessionState {
    /// Create a new active session on `host_id` at the initial fencing epoch.
    #[must_use]
    pub fn new(session_id: SessionId, host_id: HostId, now_ms: u64) -> Self {
        Self {
            session_id,
            host_id,
            pinned_host_id: None,
            epoch: Epoch::INITIAL,
            status: SessionStatus::Active,
            next_seq: 1,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            owner_spiffe_id: String::new(),
            parent_session_id: None,
            root_session_id: None,
            origin_owner_spiffe_id: String::new(),
            halted_by_revocation: false,
            halted_reason: None,
            checkpoint_cas_digest: None,
            preferred_model: None,
            driver_lease: None,
            tags: BTreeSet::new(),
            applied_steering_ids: BTreeSet::new(),
            deltas: Vec::new(),
        }
    }

    /// Create a new unassigned session waiting for a live runner to claim it.
    #[must_use]
    pub fn new_pending(session_id: SessionId, now_ms: u64) -> Self {
        Self {
            session_id,
            host_id: HostId::unassigned(),
            pinned_host_id: None,
            epoch: Epoch::INITIAL,
            status: SessionStatus::Pending,
            next_seq: 1,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            owner_spiffe_id: String::new(),
            parent_session_id: None,
            root_session_id: None,
            origin_owner_spiffe_id: String::new(),
            halted_by_revocation: false,
            halted_reason: None,
            checkpoint_cas_digest: None,
            preferred_model: None,
            driver_lease: None,
            tags: BTreeSet::new(),
            applied_steering_ids: BTreeSet::new(),
            deltas: Vec::new(),
        }
    }

    /// Return true when an external driver currently holds an unexpired lease on this session.
    #[must_use]
    pub fn has_active_driver_lease(&self, now_ms: u64) -> bool {
        self.driver_lease
            .as_ref()
            .is_some_and(|lease| !lease.is_expired(now_ms))
    }

    /// Clear an expired driver lease and emit a `status_changed` delta when one is reaped.
    pub fn reap_expired_driver_lease(&mut self, now_ms: u64) -> Option<SemanticDelta> {
        let expired = self
            .driver_lease
            .as_ref()
            .is_some_and(|lease| lease.is_expired(now_ms));
        if !expired {
            return None;
        }
        let prev = self.driver_lease.take()?;
        let delta = SemanticDelta {
            session_id: self.session_id.clone(),
            epoch: self.epoch,
            seq: self.next_seq,
            timestamp_ms: now_ms,
            kind: DeltaKind::StatusChanged,
            summary: format!(
                "driver lease expired for {} (returned to runner)",
                prev.driver_id
            ),
            cas_digest: self.checkpoint_cas_digest.clone(),
            payload: serde_json::json!({
                "event": "driver_lease_expired",
                "driver_id": prev.driver_id,
                "driver_spiffe_id": prev.driver_spiffe_id,
                "epoch": prev.epoch.value(),
            }),
        };
        self.next_seq += 1;
        self.updated_at_ms = now_ms;
        self.deltas.push(delta.clone());
        Some(delta)
    }

    /// Acquire or take over the exclusive external driver lease, advancing the fencing epoch.
    pub fn acquire_driver_lease(
        &mut self,
        driver_id: String,
        driver_spiffe_id: String,
        tool_locality: ToolLocality,
        lease_ttl_ms: u64,
        force: bool,
        now_ms: u64,
    ) -> Result<(DriverLease, SemanticDelta), SessionError> {
        if self.status == SessionStatus::Terminated {
            return Err(SessionError::Terminated(self.session_id.clone()));
        }
        let _ = self.reap_expired_driver_lease(now_ms);
        if let Some(ref existing) = self.driver_lease {
            if existing.driver_id != driver_id && !force {
                return Err(SessionError::DriverLeaseConflict {
                    session_id: self.session_id.clone(),
                    current_driver: existing.driver_id.clone(),
                });
            }
        }

        let ttl = lease_ttl_ms.clamp(5_000, 300_000);
        self.epoch = self.epoch.next();
        let lease = DriverLease {
            driver_id: driver_id.clone(),
            driver_spiffe_id: driver_spiffe_id.clone(),
            epoch: self.epoch,
            tool_locality,
            lease_ttl_ms: ttl,
            acquired_at_ms: now_ms,
            last_heartbeat_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(ttl),
        };
        self.driver_lease = Some(lease.clone());
        let delta = SemanticDelta {
            session_id: self.session_id.clone(),
            epoch: self.epoch,
            seq: self.next_seq,
            timestamp_ms: now_ms,
            kind: DeltaKind::StatusChanged,
            summary: format!(
                "driver lease acquired by {driver_id} (tools={})",
                tool_locality.as_str()
            ),
            cas_digest: self.checkpoint_cas_digest.clone(),
            payload: serde_json::json!({
                "event": "driver_lease_acquired",
                "driver_id": driver_id,
                "driver_spiffe_id": driver_spiffe_id,
                "tool_locality": tool_locality,
                "epoch": self.epoch.value(),
                "lease_ttl_ms": ttl,
                "force": force,
            }),
        };
        self.next_seq += 1;
        self.updated_at_ms = now_ms;
        self.deltas.push(delta.clone());
        Ok((lease, delta))
    }

    /// Extend an active driver lease owned by `(driver_id, epoch)`.
    pub fn heartbeat_driver_lease(
        &mut self,
        driver_id: &str,
        epoch: u64,
        lease_ttl_ms: Option<u64>,
        tool_locality: Option<ToolLocality>,
        now_ms: u64,
    ) -> Result<DriverLease, SessionError> {
        let _ = self.reap_expired_driver_lease(now_ms);
        let Some(ref mut lease) = self.driver_lease else {
            return Err(SessionError::DriverLeaseNotFound {
                session_id: self.session_id.clone(),
                driver_id: driver_id.to_string(),
            });
        };
        if lease.driver_id != driver_id {
            return Err(SessionError::DriverLeaseNotFound {
                session_id: self.session_id.clone(),
                driver_id: driver_id.to_string(),
            });
        }
        if lease.epoch.value() != epoch {
            return Err(SessionError::StaleEpoch {
                session_id: self.session_id.clone(),
                provided: epoch,
                current: lease.epoch.value(),
            });
        }
        let ttl = lease_ttl_ms
            .unwrap_or(lease.lease_ttl_ms)
            .clamp(5_000, 300_000);
        lease.lease_ttl_ms = ttl;
        if let Some(loc) = tool_locality {
            lease.tool_locality = loc;
        }
        lease.last_heartbeat_ms = now_ms;
        lease.expires_at_ms = now_ms.saturating_add(ttl);
        self.updated_at_ms = now_ms;
        Ok(lease.clone())
    }

    /// Release an active driver lease and return autonomous control to the assigned runner.
    pub fn release_driver_lease(
        &mut self,
        driver_id: &str,
        epoch: u64,
        checkpoint_cas_digest: Option<String>,
        summary: Option<String>,
        now_ms: u64,
    ) -> Result<SemanticDelta, SessionError> {
        let _ = self.reap_expired_driver_lease(now_ms);
        let Some(ref existing) = self.driver_lease else {
            return Err(SessionError::DriverLeaseNotFound {
                session_id: self.session_id.clone(),
                driver_id: driver_id.to_string(),
            });
        };
        if existing.driver_id != driver_id {
            return Err(SessionError::DriverLeaseNotFound {
                session_id: self.session_id.clone(),
                driver_id: driver_id.to_string(),
            });
        }
        if existing.epoch.value() != epoch {
            return Err(SessionError::StaleEpoch {
                session_id: self.session_id.clone(),
                provided: epoch,
                current: existing.epoch.value(),
            });
        }
        if let Some(digest) = checkpoint_cas_digest {
            self.checkpoint_cas_digest = Some(digest);
        }
        let released = self.driver_lease.take().expect("checked above");
        let delta = SemanticDelta {
            session_id: self.session_id.clone(),
            epoch: self.epoch,
            seq: self.next_seq,
            timestamp_ms: now_ms,
            kind: DeltaKind::StatusChanged,
            summary: summary.unwrap_or_else(|| {
                format!(
                    "driver lease released by {} (returned to runner)",
                    released.driver_id
                )
            }),
            cas_digest: self.checkpoint_cas_digest.clone(),
            payload: serde_json::json!({
                "event": "driver_lease_released",
                "driver_id": released.driver_id,
                "driver_spiffe_id": released.driver_spiffe_id,
                "epoch": released.epoch.value(),
            }),
        };
        self.next_seq += 1;
        self.updated_at_ms = now_ms;
        self.deltas.push(delta.clone());
        Ok(delta)
    }

    /// Return the originating owner SPIFFE ID for fork lineage governance.
    #[must_use]
    pub fn effective_origin_owner(&self) -> &str {
        if !self.origin_owner_spiffe_id.is_empty() {
            &self.origin_owner_spiffe_id
        } else {
            &self.owner_spiffe_id
        }
    }

    /// Return the root session ID for fork lineage governance.
    #[must_use]
    pub fn effective_root_session_id(&self) -> &SessionId {
        self.root_session_id.as_ref().unwrap_or(&self.session_id)
    }

    /// Assign or transfer this session to `new_host`, advancing the fencing epoch on re-claims.
    pub fn claim_by_host(
        &mut self,
        new_host: HostId,
        now_ms: u64,
    ) -> Result<SemanticDelta, SessionError> {
        if self.status == SessionStatus::Terminated {
            return Err(SessionError::Terminated(self.session_id.clone()));
        }
        if let Some(ref pinned) = self.pinned_host_id {
            if pinned != &new_host {
                return Err(SessionError::PinnedToHost {
                    session_id: self.session_id.clone(),
                    pinned_host: pinned.clone(),
                    target_host: new_host,
                });
            }
        }
        if self.host_id == new_host && self.status == SessionStatus::Active {
            if let Some(last) = self.deltas.last() {
                return Ok(last.clone());
            }
            return Ok(SemanticDelta {
                session_id: self.session_id.clone(),
                epoch: self.epoch,
                seq: self.next_seq.saturating_sub(1),
                timestamp_ms: now_ms,
                kind: DeltaKind::Migrated,
                summary: format!(
                    "session already claimed by {} at epoch {}",
                    self.host_id,
                    self.epoch.value()
                ),
                cas_digest: None,
                payload: serde_json::json!({
                    "from_host": self.host_id,
                    "to_host": self.host_id,
                    "new_epoch": self.epoch.value(),
                    "reason": "runner_claim",
                }),
            });
        }

        let from_host = self.host_id.clone();
        // Keep Epoch::INITIAL only for the first host claim of an unassigned session.
        let is_first_claim = from_host.is_unassigned() && self.epoch == Epoch::INITIAL;
        if !is_first_claim {
            self.epoch = self.epoch.next();
        }
        self.host_id = new_host;
        self.status = SessionStatus::Active;

        let summary = format!(
            "claimed by {} from {} at epoch {}",
            self.host_id,
            from_host,
            self.epoch.value()
        );
        let payload = serde_json::json!({
            "from_host": from_host,
            "to_host": self.host_id,
            "new_epoch": self.epoch.value(),
            "reason": "runner_claim",
        });
        self.append_delta(
            self.epoch,
            DeltaKind::Migrated,
            summary,
            None,
            payload,
            now_ms,
        )
    }

    /// Release this session back to the runner pool and advance the fencing epoch immediately.
    pub fn release_to_pool(
        &mut self,
        reason: &str,
        now_ms: u64,
    ) -> Result<SemanticDelta, SessionError> {
        if self.status == SessionStatus::Terminated {
            return Err(SessionError::Terminated(self.session_id.clone()));
        }

        let prev_host = self.host_id.clone();
        self.host_id = HostId::unassigned();
        self.status = SessionStatus::Pending;
        self.epoch = self.epoch.next();

        let summary = format!(
            "released from {} to runner pool at epoch {} ({reason})",
            prev_host,
            self.epoch.value()
        );
        let payload = serde_json::json!({
            "from_host": prev_host,
            "status": "pending",
            "reason": reason,
            "new_epoch": self.epoch.value(),
        });
        self.append_delta(
            self.epoch,
            DeltaKind::StatusChanged,
            summary,
            None,
            payload,
            now_ms,
        )
    }

    /// Verify that a writer holds the current fencing epoch.
    pub fn check_epoch(&self, epoch: Epoch) -> Result<(), SessionError> {
        if epoch != self.epoch {
            return Err(SessionError::StaleEpoch {
                session_id: self.session_id.clone(),
                provided: epoch.value(),
                current: self.epoch.value(),
            });
        }
        Ok(())
    }

    /// Append a semantic delta if `epoch` matches the current fencing token.
    pub fn append_delta(
        &mut self,
        epoch: Epoch,
        kind: DeltaKind,
        summary: impl Into<String>,
        cas_digest: Option<String>,
        payload: Value,
        timestamp_ms: u64,
    ) -> Result<SemanticDelta, SessionError> {
        if self.status == SessionStatus::Terminated {
            return Err(SessionError::Terminated(self.session_id.clone()));
        }
        self.check_epoch(epoch)?;

        let delta = SemanticDelta {
            session_id: self.session_id.clone(),
            epoch: self.epoch,
            seq: self.next_seq,
            timestamp_ms,
            kind,
            summary: summary.into(),
            cas_digest,
            payload,
        };
        self.next_seq = self.next_seq.saturating_add(1);
        self.updated_at_ms = timestamp_ms;
        self.deltas.push(delta.clone());
        Ok(delta)
    }

    /// Apply a steering intent exactly once per `request_id`.
    pub fn apply_steering(
        &mut self,
        intent: &SteeringIntent,
    ) -> Result<SteeringReceipt, SessionError> {
        if self.status == SessionStatus::Terminated {
            return Err(SessionError::Terminated(self.session_id.clone()));
        }
        if intent.session_id != self.session_id {
            return Err(SessionError::SessionMismatch {
                expected: self.session_id.clone(),
                got: intent.session_id.clone(),
            });
        }
        if intent.request_id.trim().is_empty() {
            return Err(SessionError::EmptyRequestId);
        }
        if intent.prompt.trim().is_empty() {
            return Err(SessionError::EmptyPrompt);
        }

        if self.applied_steering_ids.contains(&intent.request_id) {
            return Ok(SteeringReceipt {
                request_id: intent.request_id.clone(),
                deduplicated: true,
                delta: None,
            });
        }

        self.applied_steering_ids.insert(intent.request_id.clone());
        let delta = self.append_delta(
            self.epoch,
            DeltaKind::SteeringApplied,
            format!("steering from {}: {}", intent.requested_by, intent.prompt),
            None,
            serde_json::json!({
                "request_id": intent.request_id,
                "requested_by": intent.requested_by,
                "prompt": intent.prompt,
            }),
            intent.timestamp_ms,
        )?;

        Ok(SteeringReceipt {
            request_id: intent.request_id.clone(),
            deduplicated: false,
            delta: Some(delta),
        })
    }

    /// Migrate the session to `target_host`, advancing the fencing epoch.
    pub fn migrate(
        &mut self,
        target_host: HostId,
        checkpoint_cas_digest: Option<String>,
        reason: impl Into<String>,
        timestamp_ms: u64,
    ) -> Result<SemanticDelta, SessionError> {
        if self.status == SessionStatus::Terminated {
            return Err(SessionError::Terminated(self.session_id.clone()));
        }
        if let Some(ref pinned) = self.pinned_host_id {
            if pinned != &target_host {
                return Err(SessionError::PinnedToHost {
                    session_id: self.session_id.clone(),
                    pinned_host: pinned.clone(),
                    target_host,
                });
            }
        }

        let previous_host = self.host_id.clone();
        self.epoch = self.epoch.next();
        self.host_id = target_host.clone();
        self.status = SessionStatus::Active;
        if let Some(digest) = checkpoint_cas_digest.clone() {
            self.checkpoint_cas_digest = Some(digest);
        }

        let reason_text = reason.into();
        self.append_delta(
            self.epoch,
            DeltaKind::Migrated,
            format!(
                "migrated from {} to {} at epoch {} ({})",
                previous_host,
                target_host,
                self.epoch.value(),
                reason_text
            ),
            checkpoint_cas_digest,
            serde_json::json!({
                "from_host": previous_host,
                "to_host": target_host,
                "epoch": self.epoch.value(),
                "reason": reason_text,
                "pinned_host_id": self.pinned_host_id,
            }),
            timestamp_ms,
        )
    }

    /// Pin this session to `target_host`, optionally forcing migration when the session is
    /// currently assigned to a different host.
    ///
    /// Returns `(migrated, optional_delta)`.
    pub fn pin_to_host(
        &mut self,
        target_host: HostId,
        force_migrate: bool,
        checkpoint_cas_digest: Option<String>,
        reason: impl Into<String>,
        timestamp_ms: u64,
    ) -> Result<(bool, Option<SemanticDelta>), SessionError> {
        if self.status == SessionStatus::Terminated {
            return Err(SessionError::Terminated(self.session_id.clone()));
        }

        // Already assigned to target_host: apply pin in place without advancing epoch.
        if self.host_id == target_host {
            if self.pinned_host_id.as_ref() == Some(&target_host) {
                return Ok((false, None));
            }
            self.pinned_host_id = Some(target_host.clone());
            let delta = self.append_delta(
                self.epoch,
                DeltaKind::StatusChanged,
                format!("pinned to host {target_host}"),
                None,
                serde_json::json!({
                    "pinned_host_id": target_host,
                    "host_id": self.host_id,
                    "reason": reason.into(),
                }),
                timestamp_ms,
            )?;
            return Ok((false, Some(delta)));
        }

        // Pending / unassigned: restrict pool claiming exclusively to target_host.
        if self.host_id.is_unassigned() {
            if self.pinned_host_id.as_ref() == Some(&target_host) {
                return Ok((false, None));
            }
            self.pinned_host_id = Some(target_host.clone());
            let delta = self.append_delta(
                self.epoch,
                DeltaKind::StatusChanged,
                format!("pinned to host {target_host} (pending claim)"),
                None,
                serde_json::json!({
                    "pinned_host_id": target_host,
                    "host_id": self.host_id,
                    "reason": reason.into(),
                }),
                timestamp_ms,
            )?;
            return Ok((false, Some(delta)));
        }

        // Assigned to a different host: require explicit force_migrate to fence and move.
        if !force_migrate {
            return Err(SessionError::ActiveOnDifferentHost {
                session_id: self.session_id.clone(),
                current_host: self.host_id.clone(),
                target_host,
            });
        }

        self.pinned_host_id = Some(target_host.clone());
        let delta = self.migrate(target_host, checkpoint_cas_digest, reason, timestamp_ms)?;
        Ok((true, Some(delta)))
    }

    /// Remove any host pin so the session may float across eligible runners.
    pub fn unpin(&mut self, timestamp_ms: u64) -> Result<Option<SemanticDelta>, SessionError> {
        if self.status == SessionStatus::Terminated {
            return Err(SessionError::Terminated(self.session_id.clone()));
        }
        let Some(prev) = self.pinned_host_id.take() else {
            return Ok(None);
        };
        let delta = self.append_delta(
            self.epoch,
            DeltaKind::StatusChanged,
            format!("unpinned from host {prev}"),
            None,
            serde_json::json!({
                "previous_pinned_host_id": prev,
                "pinned_host_id": Value::Null,
            }),
            timestamp_ms,
        )?;
        Ok(Some(delta))
    }

    /// Return all semantic deltas with sequence number strictly greater than `since_seq`.
    #[must_use]
    pub fn deltas_since(&self, since_seq: u64) -> Vec<SemanticDelta> {
        self.deltas
            .iter()
            .filter(|delta| delta.seq > since_seq)
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_fencing_blocks_stale_host_after_migration() {
        let mut session = SessionState::new(SessionId::new("sess-1"), HostId::new("host-a"), 100);
        let initial_epoch = session.epoch;

        let d1 = session
            .append_delta(
                initial_epoch,
                DeltaKind::TurnDigest,
                "turn 1",
                None,
                serde_json::json!({"tokens": 120}),
                110,
            )
            .expect("delta at current epoch succeeds");
        assert_eq!(d1.seq, 1);

        let mig = session
            .migrate(
                HostId::new("host-b"),
                Some("deadbeef".to_string()),
                "host-a crash",
                120,
            )
            .expect("migration succeeds");
        assert_eq!(mig.epoch, Epoch(2));
        assert_eq!(session.host_id, HostId::new("host-b"));

        let err = session
            .append_delta(
                initial_epoch,
                DeltaKind::TurnDigest,
                "stale write",
                None,
                Value::Null,
                130,
            )
            .expect_err("stale epoch must fail");
        assert_eq!(
            err,
            SessionError::StaleEpoch {
                session_id: SessionId::new("sess-1"),
                provided: 1,
                current: 2,
            }
        );
    }

    #[test]
    fn steering_is_idempotent_by_request_id() {
        let mut session = SessionState::new(SessionId::new("sess-2"), HostId::new("host-a"), 100);
        let intent = SteeringIntent {
            request_id: "steer-req-42".to_string(),
            session_id: SessionId::new("sess-2"),
            prompt: "focus on tests".to_string(),
            requested_by: "operator".to_string(),
            timestamp_ms: 200,
        };

        let first = session.apply_steering(&intent).expect("first steer");
        assert!(!first.deduplicated);
        assert!(first.delta.is_some());

        let second = session.apply_steering(&intent).expect("duplicate steer");
        assert!(second.deduplicated);
        assert!(second.delta.is_none());
        assert_eq!(session.deltas.len(), 1);
    }

    #[test]
    fn pending_claim_release_fences_dead_host_and_reclaims() {
        let mut session = SessionState::new_pending(SessionId::new("sess-pool"), 100);
        assert_eq!(session.status, SessionStatus::Pending);
        assert!(session.host_id.is_unassigned());
        assert_eq!(session.host_id.as_str(), HostId::UNASSIGNED);
        assert_eq!(session.epoch, Epoch::INITIAL);
        assert_eq!(
            serde_json::to_value(session.status).expect("serialize status"),
            serde_json::json!("pending")
        );

        // Steering works on a Pending session before any runner claims it.
        let steer = SteeringIntent {
            request_id: "init-100".to_string(),
            session_id: SessionId::new("sess-pool"),
            prompt: "boot task".to_string(),
            requested_by: "operator".to_string(),
            timestamp_ms: 101,
        };
        let steer_receipt = session
            .apply_steering(&steer)
            .expect("steering on pending session succeeds");
        assert!(!steer_receipt.deduplicated);
        assert_eq!(session.status, SessionStatus::Pending);

        // First claim keeps Epoch::INITIAL and activates the session.
        let claim_a = session
            .claim_by_host(HostId::new("runner-a"), 110)
            .expect("first claim succeeds");
        assert_eq!(claim_a.kind, DeltaKind::Migrated);
        assert_eq!(claim_a.epoch, Epoch::INITIAL);
        assert_eq!(session.epoch, Epoch::INITIAL);
        assert_eq!(session.host_id, HostId::new("runner-a"));
        assert_eq!(session.status, SessionStatus::Active);
        assert_eq!(claim_a.payload["from_host"], HostId::UNASSIGNED);
        assert_eq!(claim_a.payload["to_host"], "runner-a");
        assert_eq!(claim_a.payload["new_epoch"], 1);
        assert_eq!(claim_a.payload["reason"], "runner_claim");

        // Re-claiming by the same active host is a no-op.
        let seq_before_noop = session.next_seq;
        let noop = session
            .claim_by_host(HostId::new("runner-a"), 115)
            .expect("idempotent claim succeeds");
        assert_eq!(noop.seq, claim_a.seq);
        assert_eq!(session.next_seq, seq_before_noop);

        // Releasing to the pool fences out runner-a immediately by bumping epoch.
        let released = session
            .release_to_pool("runner_lease_expired", 200)
            .expect("release succeeds");
        assert_eq!(released.kind, DeltaKind::StatusChanged);
        assert_eq!(session.status, SessionStatus::Pending);
        assert!(session.host_id.is_unassigned());
        assert_eq!(session.epoch, Epoch(2));
        assert_eq!(released.payload["from_host"], "runner-a");
        assert_eq!(released.payload["status"], "pending");
        assert_eq!(released.payload["reason"], "runner_lease_expired");
        assert_eq!(released.payload["new_epoch"], 2);

        // Stale delta from dead runner-a at epoch 1 must be rejected.
        let stale_err = session
            .append_delta(
                Epoch::INITIAL,
                DeltaKind::TurnDigest,
                "stale turn from runner-a",
                None,
                Value::Null,
                205,
            )
            .expect_err("dead host epoch must be fenced");
        assert_eq!(
            stale_err,
            SessionError::StaleEpoch {
                session_id: SessionId::new("sess-pool"),
                provided: 1,
                current: 2,
            }
        );

        // Runner B claims the released session at a strictly higher epoch.
        let claim_b = session
            .claim_by_host(HostId::new("runner-b"), 210)
            .expect("re-claim by runner-b succeeds");
        assert_eq!(claim_b.kind, DeltaKind::Migrated);
        assert_eq!(session.host_id, HostId::new("runner-b"));
        assert_eq!(session.status, SessionStatus::Active);
        assert!(session.epoch.value() > 1);
        assert_eq!(claim_b.epoch, session.epoch);
        assert_eq!(claim_b.payload["to_host"], "runner-b");
        assert_eq!(claim_b.payload["new_epoch"], session.epoch.value());

        // Runner B can write at its current epoch; runner A remains fenced.
        let b_delta = session
            .append_delta(
                session.epoch,
                DeltaKind::TurnDigest,
                "runner-b resumed",
                None,
                Value::Null,
                220,
            )
            .expect("runner-b write succeeds");
        assert_eq!(b_delta.epoch, session.epoch);

        // Terminated sessions reject claim and release.
        session.status = SessionStatus::Terminated;
        assert_eq!(
            session.claim_by_host(HostId::new("runner-c"), 230),
            Err(SessionError::Terminated(SessionId::new("sess-pool")))
        );
        assert_eq!(
            session.release_to_pool("cleanup", 231),
            Err(SessionError::Terminated(SessionId::new("sess-pool")))
        );
    }

    #[test]
    fn host_pin_blocks_other_hosts_and_force_migrates_active_session() {
        let mut pending = SessionState::new_pending(SessionId::new("sess-pin"), 100);
        let (migrated, delta) = pending
            .pin_to_host(HostId::new("host-a"), false, None, "gpu_required", 110)
            .expect("pin pending");
        assert!(!migrated);
        assert!(delta.is_some());
        assert_eq!(pending.pinned_host_id, Some(HostId::new("host-a")));

        // Wrong host cannot claim a pinned session.
        assert_eq!(
            pending.claim_by_host(HostId::new("host-b"), 120),
            Err(SessionError::PinnedToHost {
                session_id: SessionId::new("sess-pin"),
                pinned_host: HostId::new("host-a"),
                target_host: HostId::new("host-b"),
            })
        );

        // Pinned host claims cleanly.
        pending
            .claim_by_host(HostId::new("host-a"), 130)
            .expect("host-a claim succeeds");
        assert_eq!(pending.host_id, HostId::new("host-a"));
        assert_eq!(pending.epoch, Epoch(1));

        // Pinning an active session to another host without force_migrate fails cleanly.
        assert_eq!(
            pending.pin_to_host(HostId::new("host-b"), false, None, "move", 140),
            Err(SessionError::ActiveOnDifferentHost {
                session_id: SessionId::new("sess-pin"),
                current_host: HostId::new("host-a"),
                target_host: HostId::new("host-b"),
            })
        );

        // Passing force_migrate=true re-pins, advances epoch, and migrates immediately.
        let (migrated, mig_delta) = pending
            .pin_to_host(
                HostId::new("host-b"),
                true,
                Some("sha256-ckpt".to_string()),
                "operator_force_pin",
                150,
            )
            .expect("force pin migrates");
        assert!(migrated);
        assert_eq!(pending.host_id, HostId::new("host-b"));
        assert_eq!(pending.pinned_host_id, Some(HostId::new("host-b")));
        assert_eq!(pending.epoch, Epoch(2));
        assert_eq!(mig_delta.expect("delta").kind, DeltaKind::Migrated);

        // Unpin clears the pin and allows migration to another host.
        let unpin_delta = pending.unpin(160).expect("unpin");
        assert!(unpin_delta.is_some());
        assert_eq!(pending.pinned_host_id, None);
        pending
            .migrate(HostId::new("host-c"), None, "floating", 170)
            .expect("migrate after unpin");
        assert_eq!(pending.host_id, HostId::new("host-c"));
    }

    #[test]
    fn driver_lease_acquire_heartbeat_conflict_force_expiry_and_blob_extraction() {
        let mut sess = SessionState::new(SessionId::new("sess-drv"), HostId::new("uz801-0"), 1_000);
        let (lease, acq_delta) = sess
            .acquire_driver_lease(
                "omp-framie".to_string(),
                "spiffe://vakhta.internal/human/john".to_string(),
                ToolLocality::Remote,
                30_000,
                false,
                2_000,
            )
            .expect("acquire");
        assert_eq!(lease.epoch, Epoch(2));
        assert_eq!(acq_delta.kind, DeltaKind::StatusChanged);
        assert!(sess.has_active_driver_lease(10_000));

        // Second driver without force conflicts.
        assert_eq!(
            sess.acquire_driver_lease(
                "pi-other".to_string(),
                "spiffe://vakhta.internal/human/john".to_string(),
                ToolLocality::Local,
                30_000,
                false,
                10_000,
            ),
            Err(SessionError::DriverLeaseConflict {
                session_id: SessionId::new("sess-drv"),
                current_driver: "omp-framie".to_string(),
            })
        );

        // Heartbeat extends TTL and updates locality.
        let hb = sess
            .heartbeat_driver_lease(
                "omp-framie",
                lease.epoch.value(),
                Some(20_000),
                Some(ToolLocality::Local),
                15_000,
            )
            .expect("heartbeat");
        assert_eq!(hb.tool_locality, ToolLocality::Local);
        assert_eq!(hb.expires_at_ms, 35_000);

        // Expiry reaps cleanly after expires_at_ms.
        assert!(!sess.has_active_driver_lease(35_000));
        let reaped = sess.reap_expired_driver_lease(35_000);
        assert!(reaped.is_some());
        assert!(sess.driver_lease.is_none());

        // Blob extraction finds unique 64-hex SHA-256 refs only.
        let h1 = "057c77ba3fe0dfac3b27c73d89bf616da7136154cf150e78c12963ac3a577db1";
        let h2 = "a611eb78a34b541f81156ad43bfcc86d08f3f6df5c4a3ec41b86ad8327ba9071";
        let sample = format!(
            "{{\"data\":\"blob:sha256:{h1}\"}}\n{{\"data\":\"blob:sha256:{h1}\"}}\n{{\"data\":\"blob:sha256:{h2}\"}}\nblob:sha256:short"
        );
        assert_eq!(
            extract_blob_sha256_digests(&sample),
            vec![h1.to_string(), h2.to_string()]
        );
    }

    #[test]
    fn generates_memorable_noun_adj_noun_number_ids_and_resolves_fuzzily() {
        for salt in 0..32u64 {
            let sid = generate_memorable_session_id(salt);
            let parts: Vec<&str> = sid.as_str().split('-').collect();
            assert_eq!(parts.len(), 4, "expected 4 segments in {sid}");
            assert!(SESSION_NOUNS.contains(&parts[0]));
            assert!(SESSION_ADJECTIVES.contains(&parts[1]));
            assert!(SESSION_NOUNS.contains(&parts[2]));
            assert_ne!(parts[0], parts[2], "nouns must be distinct in {sid}");
            let num: u64 = parts[3].parse().expect("numeric suffix");
            assert!((10..=99).contains(&num));
        }

        let candidates = [
            "otter-amber-beacon-42",
            "otter-brisk-canyon-19",
            "falcon-velvet-harbor-73",
            "sess-1a252e41017-1",
        ];

        // Exact match wins immediately.
        assert_eq!(
            resolve_session_id_fuzzy("otter-amber-beacon-42", candidates),
            Ok(SessionId::new("otter-amber-beacon-42"))
        );
        // Unambiguous prefix / segment / number / subsequence / typo matches.
        assert_eq!(
            resolve_session_id_fuzzy("falcon", candidates),
            Ok(SessionId::new("falcon-velvet-harbor-73"))
        );
        assert_eq!(
            resolve_session_id_fuzzy("beacon-42", candidates),
            Ok(SessionId::new("otter-amber-beacon-42"))
        );
        assert_eq!(
            resolve_session_id_fuzzy("amber", candidates),
            Ok(SessionId::new("otter-amber-beacon-42"))
        );
        assert_eq!(
            resolve_session_id_fuzzy("19", candidates),
            Ok(SessionId::new("otter-brisk-canyon-19"))
        );
        assert_eq!(
            resolve_session_id_fuzzy("fvh73", candidates),
            Ok(SessionId::new("falcon-velvet-harbor-73"))
        );
        assert_eq!(
            resolve_session_id_fuzzy("otter-ambr-beacon-42", candidates),
            Ok(SessionId::new("otter-amber-beacon-42"))
        );
        // Ambiguity fails cleanly with all matching candidates.
        assert_eq!(
            resolve_session_id_fuzzy("otter", candidates),
            Err(SessionLookupError::Ambiguous {
                query: "otter".to_string(),
                matches: vec![
                    "otter-amber-beacon-42".to_string(),
                    "otter-brisk-canyon-19".to_string(),
                ],
            })
        );
        // Unknown query fails with NotFound.
        assert_eq!(
            resolve_session_id_fuzzy("zzzz-nothing", candidates),
            Err(SessionLookupError::NotFound {
                query: "zzzz-nothing".to_string(),
            })
        );
    }
}
