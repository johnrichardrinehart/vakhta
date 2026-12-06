-- Authoritative control-plane schema for Tiny Postgres.
-- Optional pgvector acceleration can alter `embedding` columns to `vector(N)` when enabled.

CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL,
    epoch BIGINT NOT NULL CHECK (epoch >= 1),
    status TEXT NOT NULL,
    next_seq BIGINT NOT NULL CHECK (next_seq >= 1),
    checkpoint_cas_digest TEXT,
    embedding JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_host_status
    ON sessions (host_id, status);

CREATE TABLE IF NOT EXISTS session_turn_digests (
    session_id TEXT NOT NULL REFERENCES sessions (session_id) ON DELETE CASCADE,
    seq BIGINT NOT NULL CHECK (seq >= 1),
    epoch BIGINT NOT NULL CHECK (epoch >= 1),
    kind TEXT NOT NULL,
    summary TEXT NOT NULL,
    cas_digest TEXT,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    embedding JSONB,
    search_tsv TSVECTOR GENERATED ALWAYS AS (
        setweight(to_tsvector('simple', coalesce(summary, '')), 'A')
        || setweight(to_tsvector('english', coalesce(summary, '')), 'B')
    ) STORED,
    timestamp_ms BIGINT NOT NULL,
    PRIMARY KEY (session_id, seq)
);

CREATE INDEX IF NOT EXISTS idx_session_turn_digests_tsv
    ON session_turn_digests USING GIN (search_tsv);

CREATE TABLE IF NOT EXISTS steering_intents (
    request_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions (session_id) ON DELETE CASCADE,
    prompt TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    applied_seq BIGINT,
    timestamp_ms BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_steering_intents_session
    ON steering_intents (session_id, timestamp_ms);

CREATE TABLE IF NOT EXISTS memory_notes (
    hlc_ms BIGINT NOT NULL,
    session_id TEXT NOT NULL,
    seq BIGINT NOT NULL,
    author_session TEXT NOT NULL,
    scope_kind TEXT NOT NULL,
    scope_target TEXT,
    provenance TEXT NOT NULL,
    content TEXT NOT NULL,
    embedding JSONB NOT NULL DEFAULT '[]'::jsonb,
    valid_from_ms BIGINT NOT NULL,
    valid_until_ms BIGINT,
    supersedes_hlc_ms BIGINT,
    supersedes_session_id TEXT,
    supersedes_seq BIGINT,
    summary_block_id TEXT,
    cas_digest TEXT,
    quarantine_status TEXT NOT NULL DEFAULT 'clear',
    tombstone_reason TEXT,
    tombstone_actor TEXT,
    tombstone_at_ms BIGINT,
    tombstone_note TEXT,
    PRIMARY KEY (hlc_ms, session_id, seq)
);

CREATE INDEX IF NOT EXISTS idx_memory_notes_scope_quarantine
    ON memory_notes (scope_kind, scope_target, quarantine_status);

CREATE TABLE IF NOT EXISTS memory_evidence (
    note_hlc_ms BIGINT NOT NULL,
    note_session_id TEXT NOT NULL,
    note_seq BIGINT NOT NULL,
    rater_session TEXT NOT NULL,
    timestamp_ms BIGINT NOT NULL,
    seq BIGINT NOT NULL,
    kind TEXT NOT NULL,
    weight_milli INTEGER NOT NULL CHECK (weight_milli >= 0),
    reason TEXT,
    PRIMARY KEY (note_hlc_ms, note_session_id, note_seq, rater_session, timestamp_ms, seq),
    FOREIGN KEY (note_hlc_ms, note_session_id, note_seq)
        REFERENCES memory_notes (hlc_ms, session_id, seq)
        ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS memory_summary_blocks (
    block_id TEXT PRIMARY KEY,
    scope_kind TEXT NOT NULL,
    scope_target TEXT,
    summary_text TEXT NOT NULL,
    invalidated BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS memory_admin_alerts (
    alert_id TEXT PRIMARY KEY,
    note_hlc_ms BIGINT NOT NULL,
    note_session_id TEXT NOT NULL,
    note_seq BIGINT NOT NULL,
    flagged_by TEXT NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL,
    resolved_by TEXT,
    resolved_at_ms BIGINT,
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS memory_reputation_events (
    session_id TEXT NOT NULL,
    timestamp_ms BIGINT NOT NULL,
    seq BIGINT NOT NULL,
    positive_milli INTEGER NOT NULL CHECK (positive_milli >= 0),
    negative_milli INTEGER NOT NULL CHECK (negative_milli >= 0),
    reason TEXT NOT NULL,
    PRIMARY KEY (session_id, timestamp_ms, seq)
);

CREATE TABLE IF NOT EXISTS classifier_tags (
    session_id TEXT PRIMARY KEY REFERENCES sessions (session_id) ON DELETE CASCADE,
    group_name TEXT NOT NULL,
    facet TEXT NOT NULL,
    description TEXT NOT NULL,
    progress REAL NOT NULL CHECK (progress >= 0.0 AND progress <= 1.0),
    related_sessions JSONB NOT NULL DEFAULT '[]'::jsonb,
    updated_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS classifier_human_overrides (
    session_id TEXT PRIMARY KEY REFERENCES sessions (session_id) ON DELETE CASCADE,
    group_name TEXT,
    facet TEXT,
    description TEXT,
    progress REAL CHECK (progress IS NULL OR (progress >= 0.0 AND progress <= 1.0)),
    related_sessions JSONB,
    overridden_by TEXT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS classifier_corrections (
    correction_id BIGSERIAL PRIMARY KEY,
    session_id TEXT NOT NULL,
    automated_before JSONB NOT NULL,
    human_after JSONB NOT NULL,
    context_snippet TEXT NOT NULL,
    timestamp_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS capability_trust_modes (
    scope_kind TEXT NOT NULL,
    scope_target TEXT NOT NULL,
    trust_mode TEXT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (scope_kind, scope_target)
);

CREATE TABLE IF NOT EXISTS capability_budgets (
    scope_kind TEXT NOT NULL,
    scope_target TEXT NOT NULL,
    limit_units BIGINT NOT NULL CHECK (limit_units >= 0),
    spent_units BIGINT NOT NULL CHECK (spent_units >= 0),
    updated_at_ms BIGINT NOT NULL,
    PRIMARY KEY (scope_kind, scope_target)
);

CREATE TABLE IF NOT EXISTS capability_approvals (
    approval_id TEXT PRIMARY KEY,
    awakeable_id TEXT NOT NULL UNIQUE,
    request_json JSONB NOT NULL,
    effective_trust_mode TEXT NOT NULL,
    status TEXT NOT NULL,
    actor TEXT,
    reason TEXT,
    lease_id TEXT,
    expires_at_ms BIGINT,
    created_at_ms BIGINT NOT NULL,
    resolved_at_ms BIGINT
);

CREATE TABLE IF NOT EXISTS capability_audit_log (
    audit_id BIGSERIAL PRIMARY KEY,
    seq BIGINT NOT NULL UNIQUE,
    deployment TEXT NOT NULL,
    host_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    capability TEXT NOT NULL,
    resource TEXT NOT NULL,
    justification TEXT NOT NULL,
    trust_mode TEXT NOT NULL,
    decision TEXT NOT NULL,
    timestamp_ms BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_capability_audit_session_ts
    ON capability_audit_log (session_id, timestamp_ms);
