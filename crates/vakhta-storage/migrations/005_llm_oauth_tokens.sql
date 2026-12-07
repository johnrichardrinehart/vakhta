ALTER TABLE llm_provider_credentials
    ADD COLUMN IF NOT EXISTS refresh_token TEXT;

ALTER TABLE llm_provider_credentials
    ADD COLUMN IF NOT EXISTS expires_at_ms BIGINT;
