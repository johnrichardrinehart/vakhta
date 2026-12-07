CREATE TABLE IF NOT EXISTS llm_providers (
    name TEXT PRIMARY KEY,
    plugin_kind TEXT NOT NULL,
    upstream_base_url TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    model_selection_mode TEXT NOT NULL DEFAULT 'all',
    budget_usd DOUBLE PRECISION,
    max_requests BIGINT,
    window_secs BIGINT,
    extra_headers_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS llm_provider_credentials (
    id TEXT PRIMARY KEY,
    provider_name TEXT NOT NULL REFERENCES llm_providers(name) ON DELETE CASCADE,
    label TEXT NOT NULL,
    auth_kind TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 100,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    secret_value TEXT,
    openbao_mount TEXT,
    openbao_path TEXT,
    openbao_field TEXT,
    extra_headers_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    budget_usd DOUBLE PRECISION,
    max_requests BIGINT,
    window_secs BIGINT,
    cooldown_until_ms BIGINT NOT NULL DEFAULT 0,
    last_error TEXT,
    last_used_at_ms BIGINT,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL,
    UNIQUE (provider_name, label)
);

CREATE INDEX IF NOT EXISTS idx_llm_provider_credentials_routing
    ON llm_provider_credentials (provider_name, enabled, priority ASC, id ASC);

CREATE TABLE IF NOT EXISTS llm_provider_models (
    provider_name TEXT NOT NULL REFERENCES llm_providers(name) ON DELETE CASCADE,
    model_id TEXT NOT NULL,
    tier TEXT NOT NULL DEFAULT 'balanced',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    default_thinking TEXT,
    max_tokens INTEGER,
    context_window INTEGER,
    input_cost_per_mtok_usd DOUBLE PRECISION,
    output_cost_per_mtok_usd DOUBLE PRECISION,
    cache_read_cost_per_mtok_usd DOUBLE PRECISION,
    budget_usd DOUBLE PRECISION,
    max_requests BIGINT,
    discovered_at_ms BIGINT NOT NULL,
    PRIMARY KEY (provider_name, model_id)
);

ALTER TABLE llm_usage_ledger
    ADD COLUMN IF NOT EXISTS credential_id TEXT;

CREATE INDEX IF NOT EXISTS idx_llm_usage_ledger_credential_time
    ON llm_usage_ledger (route_name, credential_id, created_at_ms DESC);
