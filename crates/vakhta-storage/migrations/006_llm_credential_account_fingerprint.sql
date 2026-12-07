ALTER TABLE llm_provider_credentials
    ADD COLUMN IF NOT EXISTS account_fingerprint TEXT;

CREATE INDEX IF NOT EXISTS idx_llm_provider_credentials_fingerprint
    ON llm_provider_credentials (provider_name, account_fingerprint)
    WHERE account_fingerprint IS NOT NULL;
