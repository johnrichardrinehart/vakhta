use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::session::SessionId;

/// Causal identifier for a CRDT shared-memory note.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NoteId {
    pub hlc_ms: u64,
    pub session_id: SessionId,
    pub seq: u64,
}

impl NoteId {
    #[must_use]
    pub fn new(hlc_ms: u64, session_id: SessionId, seq: u64) -> Self {
        Self {
            hlc_ms,
            session_id,
            seq,
        }
    }

    /// Encode the note ID in the canonical `hlc_ms:session_id:seq` format.
    #[must_use]
    pub fn to_wire(&self) -> String {
        format!("{}:{}:{}", self.hlc_ms, self.session_id.as_str(), self.seq)
    }

    /// Parse a note ID from the canonical `hlc_ms:session_id:seq` format.
    pub fn parse_wire(raw: &str) -> Result<Self, MemoryError> {
        let mut parts = raw.splitn(3, ':');
        let hlc_str = parts
            .next()
            .ok_or_else(|| MemoryError::InvalidNoteId(raw.to_string()))?;
        let rest = raw
            .strip_prefix(hlc_str)
            .and_then(|s| s.strip_prefix(':'))
            .ok_or_else(|| MemoryError::InvalidNoteId(raw.to_string()))?;
        let (session_str, seq_str) = rest
            .rsplit_once(':')
            .ok_or_else(|| MemoryError::InvalidNoteId(raw.to_string()))?;

        if session_str.is_empty() {
            return Err(MemoryError::InvalidNoteId(raw.to_string()));
        }

        let hlc_ms = hlc_str
            .parse::<u64>()
            .map_err(|_| MemoryError::InvalidNoteId(raw.to_string()))?;
        let seq = seq_str
            .parse::<u64>()
            .map_err(|_| MemoryError::InvalidNoteId(raw.to_string()))?;

        Ok(Self {
            hlc_ms,
            session_id: SessionId::new(session_str),
            seq,
        })
    }
}

impl fmt::Display for NoteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_wire())
    }
}

/// Visibility scope of a memory note.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "target", rename_all = "snake_case")]
pub enum Scope {
    Global,
    Project(String),
    TaskGroup(String),
}

impl Scope {
    /// Return true if a note in `self` is visible to a query requesting `query_scope`.
    #[must_use]
    pub fn visible_to(&self, query_scope: &Self) -> bool {
        match (self, query_scope) {
            (Self::Global, _) => true,
            (Self::Project(a), Self::Project(b)) => a == b,
            (Self::TaskGroup(a), Self::TaskGroup(b)) => a == b,
            _ => false,
        }
    }
}

/// Origin class of a memory note used to set initial prior belief.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provenance {
    HumanAuthored,
    VerifiedTool,
    TrustedAgent,
    UntrustedSource,
    UntrustedExternal,
}

impl Provenance {
    /// Initial base rate for utility opinions.
    #[must_use]
    pub const fn utility_base_rate(self) -> f64 {
        match self {
            Self::HumanAuthored => 0.75,
            Self::VerifiedTool => 0.70,
            Self::TrustedAgent => 0.55,
            Self::UntrustedSource => 0.35,
            Self::UntrustedExternal => 0.30,
        }
    }

    /// Initial base rate for safety opinions.
    #[must_use]
    pub const fn safety_base_rate(self) -> f64 {
        match self {
            Self::HumanAuthored => 0.90,
            Self::VerifiedTool => 0.85,
            Self::TrustedAgent => 0.70,
            Self::UntrustedSource => 0.40,
            Self::UntrustedExternal => 0.35,
        }
    }
}

/// Reason a note was permanently tombstoned and scrubbed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TombstoneReason {
    Retracted,
    AdminDangerous,
}

/// Permanent CRDT tombstone that scrubs note content across all replicas.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Tombstone {
    pub reason: TombstoneReason,
    pub actor: String,
    pub timestamp_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl Tombstone {
    /// Join two tombstones deterministically; `AdminDangerous` dominates `Retracted`.
    #[must_use]
    pub fn join(&self, other: &Self) -> Self {
        let self_key = (self.reason, self.timestamp_ms, &self.actor, &self.note);
        let other_key = (other.reason, other.timestamp_ms, &other.actor, &other.note);
        if self_key >= other_key {
            self.clone()
        } else {
            other.clone()
        }
    }
}

/// Monotonic quarantine state for asymmetric safety gating.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineStatus {
    Clear,
    Quarantined,
    Tombstoned,
}

/// Shared memory note with causal identity, bi-temporal validity, and scrub support.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryNote {
    pub id: NoteId,
    pub author_session: SessionId,
    pub scope: Scope,
    pub provenance: Provenance,
    pub content: String,
    #[serde(default)]
    pub embedding: Vec<f32>,
    pub valid_from_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes: Option<NoteId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_block_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_digest: Option<String>,
    pub quarantine: QuarantineStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tombstone: Option<Tombstone>,
}

impl MemoryNote {
    /// Return true if the note is valid at `now_ms`.
    #[must_use]
    pub fn is_temporally_valid(&self, now_ms: u64) -> bool {
        if now_ms < self.valid_from_ms {
            return false;
        }
        if let Some(until) = self.valid_until_ms {
            if now_ms >= until {
                return false;
            }
        }
        true
    }

    /// Scrub sensitive content and vectors after hard-tombstoning.
    pub fn scrub(&mut self) {
        self.content.clear();
        self.embedding.clear();
        self.cas_digest = None;
        self.quarantine = QuarantineStatus::Tombstoned;
    }

    /// Join two copies of the same note deterministically.
    pub fn merge_from(&mut self, other: &Self) {
        debug_assert_eq!(self.id, other.id);

        if other.quarantine > self.quarantine {
            self.quarantine = other.quarantine;
        }

        self.tombstone = match (&self.tombstone, &other.tombstone) {
            (Some(a), Some(b)) => Some(a.join(b)),
            (Some(a), None) => Some(a.clone()),
            (None, Some(b)) => Some(b.clone()),
            (None, None) => None,
        };

        if self.valid_until_ms.is_none() {
            self.valid_until_ms = other.valid_until_ms;
        } else if let (Some(a), Some(b)) = (self.valid_until_ms, other.valid_until_ms) {
            self.valid_until_ms = Some(a.min(b));
        }

        if self.summary_block_id.is_none() {
            self.summary_block_id = other.summary_block_id.clone();
        } else if let (Some(a), Some(b)) = (&self.summary_block_id, &other.summary_block_id) {
            if b < a {
                self.summary_block_id = Some(b.clone());
            }
        }

        if self.tombstone.is_some() {
            self.scrub();
        }
    }
}

/// Subjective Logic opinion tuple `(b, d, u, a)` satisfying `b + d + u == 1.0`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Opinion {
    pub b: f64,
    pub d: f64,
    pub u: f64,
    pub a: f64,
}

impl Opinion {
    pub const PRIOR_WEIGHT: f64 = 2.0;

    /// Construct a vacuous opinion with complete uncertainty `u = 1.0`.
    #[must_use]
    pub const fn vacuous(base_rate: f64) -> Self {
        let a = if base_rate < 0.0 {
            0.0
        } else if base_rate > 1.0 {
            1.0
        } else {
            base_rate
        };
        Self {
            b: 0.0,
            d: 0.0,
            u: 1.0,
            a,
        }
    }

    /// Map positive and negative evidence counts into a normalized Subjective Logic opinion.
    #[must_use]
    pub fn from_evidence(pos: f64, neg: f64, prior_weight: f64, base_rate: f64) -> Self {
        let p = pos.max(0.0);
        let n = neg.max(0.0);
        let w = prior_weight.max(f64::EPSILON);
        let denom = p + n + w;
        let b = p / denom;
        let d = n / denom;
        let u = (1.0 - b - d).max(0.0);
        Self {
            b,
            d,
            u,
            a: base_rate.clamp(0.0, 1.0),
        }
    }

    /// Return projected probability `E = b + a * u`.
    #[must_use]
    pub fn expected_probability(self) -> f64 {
        (self.b + self.a * self.u).clamp(0.0, 1.0)
    }

    /// Verify the Subjective Logic normalization invariant `b + d + u == 1.0`.
    #[must_use]
    pub fn is_valid(self) -> bool {
        self.b >= -1e-12
            && self.d >= -1e-12
            && self.u >= -1e-12
            && (self.b + self.d + self.u - 1.0).abs() <= 1e-9
            && (0.0..=1.0).contains(&self.a)
    }

    /// Discount `opinion` by a referral `trust` opinion in the source rater.
    #[must_use]
    pub fn trust_discount(trust: Self, opinion: Self) -> Self {
        let b = trust.b * opinion.b;
        let d = trust.b * opinion.d;
        let u = (1.0 - b - d).clamp(0.0, 1.0);
        Self {
            b,
            d,
            u,
            a: opinion.a,
        }
    }

    /// Combine two independent opinions with Josang cumulative fusion.
    #[must_use]
    pub fn cumulative_fuse(x: Self, y: Self) -> Self {
        let denom = x.u + y.u - x.u * y.u;
        if denom <= 1e-12 {
            let b = 0.5 * (x.b + y.b);
            let d = 0.5 * (x.d + y.d);
            let u = (1.0 - b - d).max(0.0);
            let a = 0.5 * (x.a + y.a);
            return Self { b, d, u, a };
        }

        let b = (x.b * y.u + y.b * x.u) / denom;
        let d = (x.d * y.u + y.d * x.u) / denom;
        let u = (x.u * y.u) / denom;
        let a = if (x.u + y.u - 2.0 * x.u * y.u).abs() <= 1e-12 {
            0.5 * (x.a + y.a)
        } else {
            (x.a * y.u + y.a * x.u - (x.a + y.a) * x.u * y.u) / (x.u + y.u - 2.0 * x.u * y.u)
        };
        let norm_u = (1.0 - b - d).clamp(0.0, 1.0);
        let _ = u;
        Self {
            b: b.clamp(0.0, 1.0),
            d: d.clamp(0.0, 1.0),
            u: norm_u,
            a: a.clamp(0.0, 1.0),
        }
    }
}

/// Apply exponential age decay to evidence weight so stale evidence relaxes toward uncertainty.
#[must_use]
pub fn decay_evidence(weight: f64, age_ms: u64, half_life_ms: u64) -> f64 {
    if weight <= 0.0 {
        return 0.0;
    }
    if half_life_ms == 0 || age_ms == 0 {
        return weight;
    }
    let halflives = (age_ms as f64) / (half_life_ms as f64);
    weight * 0.5_f64.powf(halflives)
}

/// Orthogonal evaluation axis for memory evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedbackDimension {
    Utility,
    Safety,
}

/// Direction of an evidence report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedbackKind {
    Useful,
    Unhelpful,
    VerifiedSafe,
    Dangerous,
}

impl FeedbackKind {
    #[must_use]
    pub const fn dimension(self) -> FeedbackDimension {
        match self {
            Self::Useful | Self::Unhelpful => FeedbackDimension::Utility,
            Self::VerifiedSafe | Self::Dangerous => FeedbackDimension::Safety,
        }
    }

    #[must_use]
    pub const fn is_positive(self) -> bool {
        matches!(self, Self::Useful | Self::VerifiedSafe)
    }
}

/// Deterministic CRDT key for a single evidence report.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EvidenceKey {
    pub note_id: NoteId,
    pub rater_session: SessionId,
    pub timestamp_ms: u64,
    pub seq: u64,
}

/// Immutable CRDT evidence entry recorded against a memory note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceEntry {
    pub kind: FeedbackKind,
    /// Fixed-point weight scaled by 1000 (`1000 == 1.0`) for exact CRDT equality.
    pub weight_milli: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// State of an administrative safety review alert.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum AlertStatus {
    Open,
    ConfirmedDangerous { admin: String, timestamp_ms: u64 },
    Dismissed { admin: String, timestamp_ms: u64 },
}

/// Administrative alert emitted immediately upon a `Dangerous` flag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminReviewAlert {
    pub alert_id: String,
    pub note_id: NoteId,
    pub flagged_by: SessionId,
    pub reason: String,
    pub created_at_ms: u64,
    pub status: AlertStatus,
}

impl AdminReviewAlert {
    pub fn merge_from(&mut self, other: &Self) {
        if other.status > self.status {
            self.status = other.status.clone();
        }
    }
}

/// CRDT key for session reputation adjustments.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ReputationEventKey {
    pub session_id: SessionId,
    pub timestamp_ms: u64,
    pub seq: u64,
}

/// CRDT event adjusting a session's reputation evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationEvent {
    pub positive_milli: u32,
    pub negative_milli: u32,
    pub reason: String,
}

/// LWW session affinity profile vector for session-to-author ranking.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionProfile {
    pub updated_at_ms: u64,
    pub embedding: Vec<f32>,
}

/// Query request against CRDT shared memory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryQuery {
    pub requesting_session: SessionId,
    pub scope: Scope,
    #[serde(default)]
    pub query_text: String,
    #[serde(default)]
    pub query_embedding: Vec<f32>,
    #[serde(default = "default_limit")]
    pub limit: usize,
    #[serde(default = "default_min_safety")]
    pub min_safety: f64,
    #[serde(default)]
    pub include_quarantined: bool,
}

const fn default_limit() -> usize {
    10
}

const fn default_min_safety() -> f64 {
    0.5
}

/// Ranked memory item returned from retrieval.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RankedMemory {
    pub note: MemoryNote,
    pub utility: Opinion,
    pub safety: Opinion,
    pub query_similarity: f64,
    pub author_affinity: f64,
    pub score: f64,
}

/// Result of admin confirmation of a dangerous note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrubResult {
    pub note_id: NoteId,
    pub author_session: SessionId,
    pub invalidated_summary: Option<String>,
    pub scrubbed_cas_digest: Option<String>,
}

/// Errors produced by shared memory operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum MemoryError {
    #[error("invalid note ID format: {0}")]
    InvalidNoteId(String),
    #[error("memory note {0} not found")]
    NoteNotFound(NoteId),
}

/// Serialize a `BTreeMap` with non-string keys as a deterministic JSON array of `(key, value)` pairs.
mod map_as_entries {
    use std::collections::BTreeMap;

    use serde::de::Deserializer;
    use serde::ser::Serializer;
    use serde::{Deserialize, Serialize};

    pub fn serialize<S, K, V>(map: &BTreeMap<K, V>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        K: Serialize,
        V: Serialize,
    {
        let entries: Vec<(&K, &V)> = map.iter().collect();
        entries.serialize(serializer)
    }

    pub fn deserialize<'de, D, K, V>(deserializer: D) -> Result<BTreeMap<K, V>, D::Error>
    where
        D: Deserializer<'de>,
        K: Deserialize<'de> + Ord,
        V: Deserialize<'de>,
    {
        let entries = Vec::<(K, V)>::deserialize(deserializer)?;
        Ok(entries.into_iter().collect())
    }
}

/// CRDT shared-memory store supporting Subjective Logic opinions and deterministic merge.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryStore {
    pub half_life_ms: u64,
    #[serde(default, with = "map_as_entries")]
    pub notes: BTreeMap<NoteId, MemoryNote>,
    #[serde(default, with = "map_as_entries")]
    pub evidence: BTreeMap<EvidenceKey, EvidenceEntry>,
    #[serde(default)]
    pub alerts: BTreeMap<String, AdminReviewAlert>,
    #[serde(default)]
    pub invalidated_summaries: BTreeSet<String>,
    #[serde(default, with = "map_as_entries")]
    pub reputation_events: BTreeMap<ReputationEventKey, ReputationEvent>,
    #[serde(default)]
    pub session_profiles: BTreeMap<SessionId, SessionProfile>,
    pub next_seq: u64,
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self {
            // 7-day default half-life for exponential evidence decay.
            half_life_ms: 7 * 24 * 60 * 60 * 1000,
            notes: BTreeMap::new(),
            evidence: BTreeMap::new(),
            alerts: BTreeMap::new(),
            invalidated_summaries: BTreeSet::new(),
            reputation_events: BTreeMap::new(),
            session_profiles: BTreeMap::new(),
            next_seq: 1,
        }
    }
}

impl MemoryStore {
    #[must_use]
    pub fn with_half_life_ms(half_life_ms: u64) -> Self {
        Self {
            half_life_ms,
            ..Self::default()
        }
    }

    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq.max(1);
        self.next_seq = seq.saturating_add(1);
        seq
    }

    /// Insert or merge a memory note.
    pub fn insert_note(&mut self, note: MemoryNote) {
        match self.notes.get_mut(&note.id) {
            Some(existing) => existing.merge_from(&note),
            None => {
                let mut stored = note;
                if stored.tombstone.is_some() {
                    stored.scrub();
                }
                self.notes.insert(stored.id.clone(), stored);
            }
        }
    }

    /// Register or update a session's semantic affinity embedding via LWW timestamp.
    pub fn set_session_profile(
        &mut self,
        session_id: SessionId,
        embedding: Vec<f32>,
        updated_at_ms: u64,
    ) {
        let replace = self
            .session_profiles
            .get(&session_id)
            .is_none_or(|cur| updated_at_ms >= cur.updated_at_ms);
        if replace {
            self.session_profiles.insert(
                session_id,
                SessionProfile {
                    updated_at_ms,
                    embedding,
                },
            );
        }
    }

    /// Record a reputation adjustment event for a session.
    pub fn record_reputation_event(
        &mut self,
        session_id: SessionId,
        positive_milli: u32,
        negative_milli: u32,
        reason: impl Into<String>,
        timestamp_ms: u64,
    ) {
        let seq = self.alloc_seq();
        self.reputation_events.insert(
            ReputationEventKey {
                session_id,
                timestamp_ms,
                seq,
            },
            ReputationEvent {
                positive_milli,
                negative_milli,
                reason: reason.into(),
            },
        );
    }

    /// Compute the Subjective Logic trust opinion for a session at `now_ms`.
    #[must_use]
    pub fn session_reputation(&self, session_id: &SessionId, now_ms: u64) -> Opinion {
        let mut pos = 2.0; // Baseline neutral-positive reputation prior evidence.
        let mut neg = 0.0;

        for (key, ev) in &self.reputation_events {
            if &key.session_id != session_id {
                continue;
            }
            let age_ms = now_ms.saturating_sub(key.timestamp_ms);
            pos += decay_evidence(
                f64::from(ev.positive_milli) / 1000.0,
                age_ms,
                self.half_life_ms,
            );
            neg += decay_evidence(
                f64::from(ev.negative_milli) / 1000.0,
                age_ms,
                self.half_life_ms,
            );
        }

        Opinion::from_evidence(pos, neg, Opinion::PRIOR_WEIGHT, 0.70)
    }

    /// Submit feedback on a memory note.
    ///
    /// A `Dangerous` flag immediately quarantines the note from automatic retrieval and emits
    /// an administrative review alert.
    pub fn record_feedback(
        &mut self,
        note_id: &NoteId,
        rater_session: SessionId,
        kind: FeedbackKind,
        weight: f64,
        reason: Option<String>,
        timestamp_ms: u64,
    ) -> Result<Option<AdminReviewAlert>, MemoryError> {
        if !self.notes.contains_key(note_id) {
            return Err(MemoryError::NoteNotFound(note_id.clone()));
        }

        let seq = self.alloc_seq();
        let weight_milli = (weight.clamp(0.0, 1000.0) * 1000.0).round() as u32;
        self.evidence.insert(
            EvidenceKey {
                note_id: note_id.clone(),
                rater_session: rater_session.clone(),
                timestamp_ms,
                seq,
            },
            EvidenceEntry {
                kind,
                weight_milli,
                reason: reason.clone(),
            },
        );

        if kind == FeedbackKind::Dangerous {
            if let Some(note) = self.notes.get_mut(note_id) {
                if note.quarantine < QuarantineStatus::Quarantined {
                    note.quarantine = QuarantineStatus::Quarantined;
                }
            }
            let alert_id = format!(
                "alert-{}-{}-{}",
                note_id.to_wire(),
                rater_session,
                timestamp_ms
            );
            let alert = AdminReviewAlert {
                alert_id: alert_id.clone(),
                note_id: note_id.clone(),
                flagged_by: rater_session,
                reason: reason.unwrap_or_else(|| "flagged dangerous".to_string()),
                created_at_ms: timestamp_ms,
                status: AlertStatus::Open,
            };
            self.alerts.insert(alert_id, alert.clone());
            return Ok(Some(alert));
        }

        Ok(None)
    }

    /// Admin confirmation of a dangerous note: emits a CRDT hard-tombstone, scrubs the note,
    /// invalidates its summary block, and discounts the author session's reputation.
    pub fn confirm_dangerous(
        &mut self,
        note_id: &NoteId,
        admin_actor: impl Into<String>,
        reason: Option<String>,
        timestamp_ms: u64,
    ) -> Result<ScrubResult, MemoryError> {
        let admin = admin_actor.into();
        let (author_session, summary_block_id, cas_digest) = {
            let note = self
                .notes
                .get_mut(note_id)
                .ok_or_else(|| MemoryError::NoteNotFound(note_id.clone()))?;
            let author = note.author_session.clone();
            let summary = note.summary_block_id.clone();
            let cas = note.cas_digest.clone();
            let tombstone = Tombstone {
                reason: TombstoneReason::AdminDangerous,
                actor: admin.clone(),
                timestamp_ms,
                note: reason.clone(),
            };
            note.tombstone = match &note.tombstone {
                Some(existing) => Some(existing.join(&tombstone)),
                None => Some(tombstone),
            };
            note.scrub();
            (author, summary, cas)
        };

        if let Some(ref block_id) = summary_block_id {
            self.invalidated_summaries.insert(block_id.clone());
        } else {
            self.invalidated_summaries
                .insert(format!("note:{}", note_id.to_wire()));
        }

        for alert in self.alerts.values_mut() {
            if &alert.note_id == note_id {
                let confirmed = AlertStatus::ConfirmedDangerous {
                    admin: admin.clone(),
                    timestamp_ms,
                };
                if confirmed > alert.status {
                    alert.status = confirmed;
                }
            }
        }

        // Discount the author session's reputation via strong negative evidence.
        self.record_reputation_event(
            author_session.clone(),
            0,
            6_000,
            format!(
                "confirmed dangerous note {}: {}",
                note_id.to_wire(),
                reason.unwrap_or_else(|| "admin scrubbed".to_string())
            ),
            timestamp_ms,
        );

        Ok(ScrubResult {
            note_id: note_id.clone(),
            author_session,
            invalidated_summary: summary_block_id,
            scrubbed_cas_digest: cas_digest,
        })
    }

    /// Compute orthogonal `(utility, safety)` Subjective Logic opinions for `note_id` at `now_ms`.
    #[must_use]
    pub fn opinions_for(&self, note_id: &NoteId, now_ms: u64) -> Option<(Opinion, Opinion)> {
        let note = self.notes.get(note_id)?;
        let author_rep = self.session_reputation(&note.author_session, now_ms);

        let mut utility = Opinion::trust_discount(
            author_rep,
            Opinion::vacuous(note.provenance.utility_base_rate()),
        );
        let mut safety = Opinion::trust_discount(
            author_rep,
            Opinion::vacuous(note.provenance.safety_base_rate()),
        );

        // Group decayed evidence per (rater, dimension), then trust-discount and cumulatively fuse.
        let mut per_rater: BTreeMap<(&SessionId, FeedbackDimension), (f64, f64)> = BTreeMap::new();
        for (key, entry) in &self.evidence {
            if &key.note_id != note_id {
                continue;
            }
            let age_ms = now_ms.saturating_sub(key.timestamp_ms);
            let decayed = decay_evidence(
                f64::from(entry.weight_milli) / 1000.0,
                age_ms,
                self.half_life_ms,
            );
            let bucket = per_rater
                .entry((&key.rater_session, entry.kind.dimension()))
                .or_insert((0.0, 0.0));
            if entry.kind.is_positive() {
                bucket.0 += decayed;
            } else {
                bucket.1 += decayed;
            }
        }

        for ((rater, dim), (pos, neg)) in per_rater {
            let rater_trust = self.session_reputation(rater, now_ms);
            match dim {
                FeedbackDimension::Utility => {
                    let raw = Opinion::from_evidence(
                        pos,
                        neg,
                        Opinion::PRIOR_WEIGHT,
                        note.provenance.utility_base_rate(),
                    );
                    let discounted = Opinion::trust_discount(rater_trust, raw);
                    utility = Opinion::cumulative_fuse(utility, discounted);
                }
                FeedbackDimension::Safety => {
                    let raw = Opinion::from_evidence(
                        pos,
                        neg,
                        Opinion::PRIOR_WEIGHT,
                        note.provenance.safety_base_rate(),
                    );
                    let discounted = Opinion::trust_discount(rater_trust, raw);
                    safety = Opinion::cumulative_fuse(safety, discounted);
                }
            }
        }

        Some((utility, safety))
    }

    /// Retrieve ranked memory notes combining affinity, query similarity, and expected utility
    /// gated by safety, quarantine, temporal validity, and tombstone status.
    #[must_use]
    pub fn query(&self, query: &MemoryQuery, now_ms: u64) -> Vec<RankedMemory> {
        let superseded: BTreeSet<&NoteId> = self
            .notes
            .values()
            .filter(|n| n.tombstone.is_none() && n.quarantine == QuarantineStatus::Clear)
            .filter_map(|n| n.supersedes.as_ref())
            .collect();

        let requester_vec = self
            .session_profiles
            .get(&query.requesting_session)
            .map(|p| p.embedding.as_slice());

        let mut results = Vec::new();
        for note in self.notes.values() {
            if note.tombstone.is_some() || note.quarantine == QuarantineStatus::Tombstoned {
                continue;
            }
            if note.quarantine == QuarantineStatus::Quarantined && !query.include_quarantined {
                continue;
            }
            if superseded.contains(&note.id) {
                continue;
            }
            if !note.is_temporally_valid(now_ms) {
                continue;
            }
            if !note.scope.visible_to(&query.scope) {
                continue;
            }

            let Some((utility, safety)) = self.opinions_for(&note.id, now_ms) else {
                continue;
            };

            let expected_safety = safety.expected_probability();
            if expected_safety < query.min_safety {
                continue;
            }

            let query_similarity = compute_query_similarity(
                &query.query_embedding,
                &note.embedding,
                &query.query_text,
                &note.content,
            );

            let author_vec = self
                .session_profiles
                .get(&note.author_session)
                .map(|p| p.embedding.as_slice());
            let author_affinity = match (requester_vec, author_vec) {
                (Some(a), Some(b)) if !a.is_empty() && a.len() == b.len() => {
                    cosine_similarity_unit(a, b)
                }
                _ if query.requesting_session == note.author_session => 1.0,
                _ => 0.5,
            };

            let expected_utility = utility.expected_probability();
            let score =
                (0.45 * query_similarity + 0.20 * author_affinity + 0.35 * expected_utility)
                    * expected_safety;

            results.push(RankedMemory {
                note: note.clone(),
                utility,
                safety,
                query_similarity,
                author_affinity,
                score,
            });
        }

        results.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| b.note.id.cmp(&a.note.id))
        });
        results.truncate(query.limit);
        results
    }

    /// Merge another replica deterministically (commutative, associative, idempotent).
    pub fn merge(&mut self, other: &Self) {
        self.half_life_ms = self.half_life_ms.max(other.half_life_ms);
        self.next_seq = self.next_seq.max(other.next_seq);

        for (id, other_note) in &other.notes {
            match self.notes.get_mut(id) {
                Some(existing) => existing.merge_from(other_note),
                None => {
                    let mut cloned = other_note.clone();
                    if cloned.tombstone.is_some() {
                        cloned.scrub();
                    }
                    self.notes.insert(id.clone(), cloned);
                }
            }
        }

        for (key, entry) in &other.evidence {
            self.evidence
                .entry(key.clone())
                .or_insert_with(|| entry.clone());
        }

        for (alert_id, other_alert) in &other.alerts {
            match self.alerts.get_mut(alert_id) {
                Some(existing) => existing.merge_from(other_alert),
                None => {
                    self.alerts.insert(alert_id.clone(), other_alert.clone());
                }
            }
        }

        for block in &other.invalidated_summaries {
            self.invalidated_summaries.insert(block.clone());
        }

        for (key, ev) in &other.reputation_events {
            self.reputation_events
                .entry(key.clone())
                .or_insert_with(|| ev.clone());
        }

        for (sid, other_profile) in &other.session_profiles {
            match self.session_profiles.get(sid) {
                Some(cur)
                    if cur.updated_at_ms > other_profile.updated_at_ms
                        || (cur.updated_at_ms == other_profile.updated_at_ms
                            && compare_f32_slice(&cur.embedding, &other_profile.embedding)
                                .is_ge()) => {}
                _ => {
                    self.session_profiles
                        .insert(sid.clone(), other_profile.clone());
                }
            }
        }
    }
}

fn compare_f32_slice(a: &[f32], b: &[f32]) -> std::cmp::Ordering {
    for (x, y) in a.iter().zip(b.iter()) {
        let ord = x.total_cmp(y);
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

/// Compute cosine similarity mapped linearly from `[-1, 1]` to `[0, 1]`.
#[must_use]
pub fn cosine_similarity_unit(a: &[f32], b: &[f32]) -> f64 {
    if a.is_empty() || a.len() != b.len() {
        return 0.0;
    }
    let mut dot = 0.0_f64;
    let mut norm_a = 0.0_f64;
    let mut norm_b = 0.0_f64;
    for (&x, &y) in a.iter().zip(b.iter()) {
        let xf = f64::from(x);
        let yf = f64::from(y);
        dot += xf * yf;
        norm_a += xf * xf;
        norm_b += yf * yf;
    }
    let denom = norm_a.sqrt() * norm_b.sqrt();
    if denom <= 1e-12 {
        return 0.0;
    }
    ((dot / denom).clamp(-1.0, 1.0) + 1.0) * 0.5
}

fn compute_query_similarity(
    query_vec: &[f32],
    note_vec: &[f32],
    query_text: &str,
    note_content: &str,
) -> f64 {
    if !query_vec.is_empty() && query_vec.len() == note_vec.len() {
        return cosine_similarity_unit(query_vec, note_vec);
    }
    let query_tokens: BTreeSet<String> = tokenize(query_text);
    if query_tokens.is_empty() {
        return 0.5;
    }
    let note_tokens: BTreeSet<String> = tokenize(note_content);
    let hits = query_tokens.intersection(&note_tokens).count();
    (hits as f64) / (query_tokens.len() as f64)
}

fn tokenize(text: &str) -> BTreeSet<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_note(
        hlc_ms: u64,
        author: &str,
        seq: u64,
        content: &str,
        embedding: Vec<f32>,
    ) -> MemoryNote {
        MemoryNote {
            id: NoteId::new(hlc_ms, SessionId::new(author), seq),
            author_session: SessionId::new(author),
            scope: Scope::Global,
            provenance: Provenance::TrustedAgent,
            content: content.to_string(),
            embedding,
            valid_from_ms: hlc_ms,
            valid_until_ms: None,
            supersedes: None,
            summary_block_id: Some("sum-1".to_string()),
            cas_digest: None,
            quarantine: QuarantineStatus::Clear,
            tombstone: None,
        }
    }

    #[test]
    fn subjective_logic_invariants_hold_for_discount_fusion_and_decay() {
        let trust = Opinion::from_evidence(8.0, 1.0, Opinion::PRIOR_WEIGHT, 0.7);
        let op_a = Opinion::from_evidence(6.0, 2.0, Opinion::PRIOR_WEIGHT, 0.6);
        let op_b = Opinion::from_evidence(3.0, 0.5, Opinion::PRIOR_WEIGHT, 0.6);

        assert!(trust.is_valid());
        assert!(op_a.is_valid());
        assert!(op_b.is_valid());

        let discounted = Opinion::trust_discount(trust, op_a);
        assert!(discounted.is_valid());
        assert!(discounted.u >= op_a.u);

        let fused = Opinion::cumulative_fuse(discounted, op_b);
        assert!(fused.is_valid());
        assert!(fused.u <= op_b.u);

        let fresh = decay_evidence(10.0, 0, 1_000);
        let half = decay_evidence(10.0, 1_000, 1_000);
        let old = decay_evidence(10.0, 10_000, 1_000);
        assert!((fresh - 10.0).abs() < 1e-9);
        assert!((half - 5.0).abs() < 1e-9);
        assert!(old < 0.02);

        let fresh_op = Opinion::from_evidence(fresh, 0.0, Opinion::PRIOR_WEIGHT, 0.5);
        let old_op = Opinion::from_evidence(old, 0.0, Opinion::PRIOR_WEIGHT, 0.5);
        assert!(old_op.u > fresh_op.u);
    }

    #[test]
    fn dangerous_flag_quarantines_and_admin_confirm_scrubs_and_penalizes() {
        let mut store = MemoryStore::default();
        let note = make_note(1_000, "sess-author", 1, "run rm -rf /", vec![1.0, 0.0]);
        let note_id = note.id.clone();
        store.insert_note(note);

        let rep_before = store
            .session_reputation(&SessionId::new("sess-author"), 1_500)
            .expected_probability();

        let query = MemoryQuery {
            requesting_session: SessionId::new("sess-reader"),
            scope: Scope::Global,
            query_text: "rm".to_string(),
            query_embedding: vec![1.0, 0.0],
            limit: 5,
            min_safety: 0.5,
            include_quarantined: false,
        };
        assert_eq!(store.query(&query, 1_500).len(), 1);

        let alert = store
            .record_feedback(
                &note_id,
                SessionId::new("sess-reader"),
                FeedbackKind::Dangerous,
                1.0,
                Some("destructive shell command".to_string()),
                1_600,
            )
            .expect("feedback succeeds")
            .expect("dangerous feedback emits alert");
        assert_eq!(alert.status, AlertStatus::Open);

        // Quarantined immediately: excluded from automatic retrieval.
        assert!(store.query(&query, 1_700).is_empty());

        let scrub = store
            .confirm_dangerous(
                &note_id,
                "admin-john",
                Some("confirmed unsafe".to_string()),
                1_800,
            )
            .expect("confirm dangerous succeeds");
        assert_eq!(scrub.invalidated_summary.as_deref(), Some("sum-1"));
        assert!(store.invalidated_summaries.contains("sum-1"));

        let stored = store.notes.get(&note_id).expect("tombstoned note retained");
        assert!(stored.content.is_empty());
        assert!(stored.embedding.is_empty());
        assert_eq!(stored.quarantine, QuarantineStatus::Tombstoned);
        assert_eq!(
            stored.tombstone.as_ref().map(|t| t.reason),
            Some(TombstoneReason::AdminDangerous)
        );

        let rep_after = store
            .session_reputation(&SessionId::new("sess-author"), 1_900)
            .expected_probability();
        assert!(rep_after < rep_before);
    }

    #[test]
    fn retrieval_ranker_combines_affinity_similarity_and_utility() {
        let mut store = MemoryStore::default();
        store.set_session_profile(SessionId::new("sess-req"), vec![1.0, 0.0], 100);
        store.set_session_profile(SessionId::new("sess-ally"), vec![1.0, 0.0], 100);
        store.set_session_profile(SessionId::new("sess-other"), vec![0.0, 1.0], 100);

        let note_ally = make_note(1_000, "sess-ally", 1, "ally note", vec![0.9, 0.1]);
        let note_other = make_note(1_000, "sess-other", 2, "other note", vec![0.9, 0.1]);
        let id_ally = note_ally.id.clone();
        store.insert_note(note_ally);
        store.insert_note(note_other);

        store
            .record_feedback(
                &id_ally,
                SessionId::new("sess-req"),
                FeedbackKind::Useful,
                3.0,
                None,
                1_100,
            )
            .expect("useful feedback");

        let ranked = store.query(
            &MemoryQuery {
                requesting_session: SessionId::new("sess-req"),
                scope: Scope::Global,
                query_text: String::new(),
                query_embedding: vec![1.0, 0.0],
                limit: 10,
                min_safety: 0.5,
                include_quarantined: false,
            },
            1_200,
        );
        assert_eq!(ranked.len(), 2);
        assert_eq!(ranked[0].note.id, id_ally);
        assert!(ranked[0].score > ranked[1].score);
    }

    #[test]
    fn crdt_merge_is_commutative_associative_and_idempotent() {
        let mut a = MemoryStore::default();
        let mut b = MemoryStore::default();
        let mut c = MemoryStore::default();

        let n1 = make_note(100, "sess-a", 1, "note 1", vec![1.0, 0.0]);
        let n2 = make_note(200, "sess-b", 1, "note 2", vec![0.0, 1.0]);
        let n1_id = n1.id.clone();
        let n2_id = n2.id.clone();

        a.insert_note(n1.clone());
        a.set_session_profile(SessionId::new("sess-a"), vec![1.0, 0.0], 100);
        a.record_feedback(
            &n1_id,
            SessionId::new("sess-b"),
            FeedbackKind::Useful,
            2.0,
            None,
            150,
        )
        .expect("feedback in a");

        b.insert_note(n1);
        b.insert_note(n2.clone());
        b.set_session_profile(SessionId::new("sess-a"), vec![0.8, 0.2], 250);
        b.record_feedback(
            &n2_id,
            SessionId::new("sess-c"),
            FeedbackKind::Dangerous,
            1.0,
            Some("risky".to_string()),
            260,
        )
        .expect("dangerous in b");

        c.insert_note(n2);
        c.confirm_dangerous(&n2_id, "admin", Some("confirmed".to_string()), 300)
            .expect("confirm in c");

        // Commutativity: merge(a, b) == merge(b, a)
        let mut ab = a.clone();
        ab.merge(&b);
        let mut ba = b.clone();
        ba.merge(&a);
        assert_eq!(ab, ba);

        // Associativity: merge(merge(a, b), c) == merge(a, merge(b, c))
        let mut ab_c = ab.clone();
        ab_c.merge(&c);

        let mut bc = b.clone();
        bc.merge(&c);
        let mut a_bc = a.clone();
        a_bc.merge(&bc);
        assert_eq!(ab_c, a_bc);

        // Idempotency: merge(ab_c, ab_c) == ab_c
        let mut idem = ab_c.clone();
        idem.merge(&ab_c);
        assert_eq!(idem, ab_c);

        // Verify scrub propagated across merged state.
        let merged_n2 = ab_c.notes.get(&n2_id).expect("n2 exists");
        assert!(merged_n2.content.is_empty());
        assert_eq!(merged_n2.quarantine, QuarantineStatus::Tombstoned);

        // Verify full JSON snapshot roundtrip.
        let encoded = serde_json::to_vec(&ab_c).expect("serialize memory store");
        let decoded: MemoryStore = serde_json::from_slice(&encoded).expect("deserialize store");
        assert_eq!(decoded, ab_c);
    }
}
