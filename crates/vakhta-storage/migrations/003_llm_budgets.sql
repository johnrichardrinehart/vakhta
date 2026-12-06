CREATE TABLE IF NOT EXISTS llm_usage_ledger (
    id BIGSERIAL PRIMARY KEY,
    route_name TEXT NOT NULL,
    model_id TEXT NOT NULL,
    session_id TEXT,
    caller_spiffe_id TEXT NOT NULL,
    input_tokens BIGINT NOT NULL DEFAULT 0,
    output_tokens BIGINT NOT NULL DEFAULT 0,
    cache_read_tokens BIGINT NOT NULL DEFAULT 0,
    estimated_cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    http_status INTEGER NOT NULL,
    created_at_ms BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_llm_usage_ledger_route_model_time
    ON llm_usage_ledger (route_name, model_id, created_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_llm_usage_ledger_created_at
    ON llm_usage_ledger (created_at_ms DESC);
