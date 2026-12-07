-- Optional host pin restricting a session to a single execution runner host.

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS pinned_host_id TEXT;

CREATE INDEX IF NOT EXISTS idx_sessions_pinned_host
    ON sessions (pinned_host_id)
    WHERE pinned_host_id IS NOT NULL;
