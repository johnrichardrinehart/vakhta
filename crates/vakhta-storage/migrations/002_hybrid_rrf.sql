-- Hybrid weighted RRF search migration: pgvector halfvec(384), dual-config weighted tsvector,
-- and partial HNSW indexes that exclude quarantined and tombstoned notes.

CREATE EXTENSION IF NOT EXISTS vector;

ALTER TABLE session_turn_digests
    ADD COLUMN IF NOT EXISTS embedding_vec halfvec(384);

CREATE INDEX IF NOT EXISTS idx_session_turn_digests_hnsw
    ON session_turn_digests
    USING hnsw (embedding_vec halfvec_cosine_ops)
    WITH (m = 16, ef_construction = 64)
    WHERE embedding_vec IS NOT NULL;

ALTER TABLE memory_notes
    ADD COLUMN IF NOT EXISTS embedding_vec halfvec(384);

ALTER TABLE memory_notes
    ADD COLUMN IF NOT EXISTS search_tsv TSVECTOR GENERATED ALWAYS AS (
        setweight(to_tsvector('simple', coalesce(content, '')), 'A')
        || setweight(to_tsvector('english', coalesce(content, '')), 'B')
    ) STORED;

CREATE INDEX IF NOT EXISTS idx_memory_notes_tsv
    ON memory_notes USING GIN (search_tsv);

CREATE INDEX IF NOT EXISTS idx_memory_notes_hnsw
    ON memory_notes
    USING hnsw (embedding_vec halfvec_cosine_ops)
    WITH (m = 16, ef_construction = 64)
    WHERE tombstone_reason IS NULL
      AND quarantine_status = 'clear'
      AND embedding_vec IS NOT NULL;
