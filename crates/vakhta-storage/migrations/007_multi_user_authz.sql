-- Multi-user ownership, fork lineage, consent-gated collaboration shares,
-- atomic permissions, operator-defined bundles, Cedar policies, and runner tenancy.

-- 1. Session ownership, fork lineage, and unilateral revocation halt state.
ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS owner_spiffe_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS parent_session_id TEXT REFERENCES sessions (session_id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS root_session_id TEXT,
    ADD COLUMN IF NOT EXISTS origin_owner_spiffe_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS halted_by_revocation BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS halted_reason TEXT;

CREATE INDEX IF NOT EXISTS idx_sessions_owner_status
    ON sessions (owner_spiffe_id, status);

CREATE INDEX IF NOT EXISTS idx_sessions_parent
    ON sessions (parent_session_id)
    WHERE parent_session_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_sessions_root
    ON sessions (root_session_id)
    WHERE root_session_id IS NOT NULL;

-- 2. Credential ownership, sharing scope, and multi-user usage/chargeback attribution.
ALTER TABLE llm_provider_credentials
    ADD COLUMN IF NOT EXISTS owner_spiffe_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS scope TEXT NOT NULL DEFAULT 'personal'
        CHECK (scope IN ('personal', 'team', 'org'));

ALTER TABLE llm_provider_credentials
    DROP CONSTRAINT IF EXISTS llm_provider_credentials_provider_name_label_key;

CREATE UNIQUE INDEX IF NOT EXISTS idx_llm_provider_credentials_owner_provider_label
    ON llm_provider_credentials (owner_spiffe_id, provider_name, label);

CREATE INDEX IF NOT EXISTS idx_llm_provider_credentials_owner
    ON llm_provider_credentials (owner_spiffe_id, provider_name, enabled, priority ASC, id ASC);

ALTER TABLE llm_usage_ledger
    ADD COLUMN IF NOT EXISTS actor_spiffe_id TEXT,
    ADD COLUMN IF NOT EXISTS billed_owner_spiffe_id TEXT,
    ADD COLUMN IF NOT EXISTS split_agreement_id TEXT,
    ADD COLUMN IF NOT EXISTS split_allocations_json JSONB;

CREATE INDEX IF NOT EXISTS idx_llm_usage_ledger_session_time
    ON llm_usage_ledger (session_id, created_at_ms DESC)
    WHERE session_id IS NOT NULL;

-- 3. Authorization principals, operator-defined permission bundles, direct grants, and Cedar policies.
CREATE TABLE IF NOT EXISTS authz_principals (
    spiffe_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('human', 'service', 'runner', 'guest')),
    display_name TEXT,
    attributes_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS authz_permission_bundles (
    name TEXT PRIMARY KEY,
    description TEXT NOT NULL DEFAULT '',
    actions_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    resource_selector TEXT NOT NULL DEFAULT '*',
    effect TEXT NOT NULL DEFAULT 'permit' CHECK (effect IN ('permit', 'forbid')),
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS authz_principal_grants (
    grant_id TEXT PRIMARY KEY,
    principal_spiffe_id TEXT NOT NULL,
    action TEXT,
    bundle_name TEXT REFERENCES authz_permission_bundles (name) ON DELETE CASCADE,
    resource_selector TEXT NOT NULL DEFAULT '*',
    effect TEXT NOT NULL DEFAULT 'permit' CHECK (effect IN ('permit', 'forbid')),
    conditions_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    granted_by TEXT NOT NULL,
    expires_at_ms BIGINT,
    revoked_at_ms BIGINT,
    created_at_ms BIGINT NOT NULL,
    CHECK (action IS NOT NULL OR bundle_name IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS idx_authz_principal_grants_principal
    ON authz_principal_grants (principal_spiffe_id, revoked_at_ms);

CREATE TABLE IF NOT EXISTS authz_cedar_policies (
    policy_id TEXT PRIMARY KEY,
    description TEXT NOT NULL DEFAULT '',
    cedar_src TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    updated_by TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

-- 4. Consent-gated session shares, invite context, and flexible billing split agreements.
CREATE TABLE IF NOT EXISTS session_shares (
    share_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions (session_id) ON DELETE CASCADE,
    owner_spiffe_id TEXT NOT NULL,
    grantee_spiffe_id TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('read_only', 'collaborative')),
    permissions_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    invite_brief TEXT,
    invite_goal TEXT,
    billing_mode TEXT NOT NULL DEFAULT 'none'
        CHECK (billing_mode IN ('none', 'entire_session_split', 'marginal_split', 'per_turn_actor')),
    grantee_cost_pct SMALLINT NOT NULL DEFAULT 0
        CHECK (grantee_cost_pct >= 0 AND grantee_cost_pct <= 100),
    sunk_cost_usd_at_invite DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    join_turn_seq BIGINT,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'accepted', 'declined', 'revoked')),
    accepted_at_ms BIGINT,
    revoked_at_ms BIGINT,
    revoked_by TEXT,
    revoke_reason TEXT,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_session_shares_session_grantee
    ON session_shares (session_id, grantee_spiffe_id, status);

CREATE INDEX IF NOT EXISTS idx_session_shares_grantee
    ON session_shares (grantee_spiffe_id, status);

-- 5. Runner tenancy, personal ownership, and isolation tier metadata.
CREATE TABLE IF NOT EXISTS runner_registry (
    host_id TEXT PRIMARY KEY,
    owner_spiffe_id TEXT,
    tenancy TEXT NOT NULL DEFAULT 'fleet' CHECK (tenancy IN ('fleet', 'personal')),
    isolation_tier TEXT NOT NULL DEFAULT 'host_process'
        CHECK (isolation_tier IN ('host_process', 'os_user', 'container', 'microvm')),
    allow_collaborators BOOLEAN NOT NULL DEFAULT FALSE,
    attestation_kind TEXT,
    updated_at_ms BIGINT NOT NULL
);
