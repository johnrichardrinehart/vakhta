-- User-assigned arbitrary session tags and tag-based default sharing rules.

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS tags JSONB NOT NULL DEFAULT '[]'::jsonb;

CREATE INDEX IF NOT EXISTS idx_sessions_tags_gin
    ON sessions USING GIN (tags);

CREATE TABLE IF NOT EXISTS session_tag_share_rules (
    rule_id TEXT PRIMARY KEY,
    owner_spiffe_id TEXT NOT NULL,
    tag TEXT NOT NULL,
    grantee_spiffe_id TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('read_only', 'collaborative')),
    permissions_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    billing_mode TEXT NOT NULL DEFAULT 'none'
        CHECK (billing_mode IN ('none', 'entire_session_split', 'marginal_split', 'per_turn_actor')),
    grantee_cost_pct SMALLINT NOT NULL DEFAULT 0
        CHECK (grantee_cost_pct >= 0 AND grantee_cost_pct <= 100),
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    UNIQUE (owner_spiffe_id, tag, grantee_spiffe_id)
);

CREATE INDEX IF NOT EXISTS idx_session_tag_share_rules_owner_tag
    ON session_tag_share_rules (owner_spiffe_id, tag);
