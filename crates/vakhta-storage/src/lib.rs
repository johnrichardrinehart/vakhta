pub mod cas;
pub mod pg;
pub mod s3;
pub mod snapshot;

/// Authoritative Tiny Postgres initial schema migration.
pub const MIGRATION_001_INIT: &str = include_str!("../migrations/001_init.sql");

/// Hybrid weighted RRF migration adding pgvector `halfvec(384)` and dual-config `tsvector` indexes.
pub const MIGRATION_002_HYBRID_RRF: &str = include_str!("../migrations/002_hybrid_rrf.sql");

/// Distributed LLM gateway usage and budget ledger migration.
pub const MIGRATION_003_LLM_BUDGETS: &str = include_str!("../migrations/003_llm_budgets.sql");

/// Dynamic PostgreSQL-backed LLM provider, multi-credential, and model catalog migration.
pub const MIGRATION_004_LLM_DYNAMIC_CONFIG: &str =
    include_str!("../migrations/004_llm_dynamic_config.sql");

/// OAuth refresh token and expiry columns on `llm_provider_credentials`.
pub const MIGRATION_005_LLM_OAUTH_TOKENS: &str =
    include_str!("../migrations/005_llm_oauth_tokens.sql");

/// Deduplication account fingerprint column on `llm_provider_credentials`.
pub const MIGRATION_006_LLM_CREDENTIAL_ACCOUNT_FINGERPRINT: &str =
    include_str!("../migrations/006_llm_credential_account_fingerprint.sql");

/// Multi-user ownership, fork lineage, consent-gated collaboration shares,
/// atomic permissions, Cedar policies, and runner tenancy migration.
pub const MIGRATION_007_MULTI_USER_AUTHZ: &str =
    include_str!("../migrations/007_multi_user_authz.sql");

/// Optional host pin column on `sessions`.
pub const MIGRATION_008_SESSION_HOST_PIN: &str =
    include_str!("../migrations/008_session_host_pin.sql");

/// Arbitrary user-assigned session tags and tag-based default sharing rules.
pub const MIGRATION_009_SESSION_TAGS_AND_DEFAULT_SHARES: &str =
    include_str!("../migrations/009_session_tags_and_default_shares.sql");

/// Hardware-backed device identities (TPM 2.0, Android StrongBox/TEE, FIDO2/PIV).
pub const MIGRATION_010_HARDWARE_DEVICES: &str =
    include_str!("../migrations/010_hardware_devices.sql");

#[cfg(test)]
mod tests {
    use super::{
        MIGRATION_001_INIT, MIGRATION_002_HYBRID_RRF, MIGRATION_003_LLM_BUDGETS,
        MIGRATION_004_LLM_DYNAMIC_CONFIG, MIGRATION_005_LLM_OAUTH_TOKENS,
        MIGRATION_006_LLM_CREDENTIAL_ACCOUNT_FINGERPRINT, MIGRATION_007_MULTI_USER_AUTHZ,
        MIGRATION_008_SESSION_HOST_PIN, MIGRATION_009_SESSION_TAGS_AND_DEFAULT_SHARES,
        MIGRATION_010_HARDWARE_DEVICES,
    };

    #[test]
    fn migration_contains_all_authoritative_tables() {
        let required_tables = [
            "CREATE TABLE IF NOT EXISTS sessions",
            "CREATE TABLE IF NOT EXISTS session_turn_digests",
            "CREATE TABLE IF NOT EXISTS steering_intents",
            "CREATE TABLE IF NOT EXISTS memory_notes",
            "CREATE TABLE IF NOT EXISTS memory_evidence",
            "CREATE TABLE IF NOT EXISTS memory_summary_blocks",
            "CREATE TABLE IF NOT EXISTS memory_admin_alerts",
            "CREATE TABLE IF NOT EXISTS memory_reputation_events",
            "CREATE TABLE IF NOT EXISTS classifier_tags",
            "CREATE TABLE IF NOT EXISTS classifier_human_overrides",
            "CREATE TABLE IF NOT EXISTS classifier_corrections",
            "CREATE TABLE IF NOT EXISTS capability_trust_modes",
            "CREATE TABLE IF NOT EXISTS capability_budgets",
            "CREATE TABLE IF NOT EXISTS capability_approvals",
            "CREATE TABLE IF NOT EXISTS capability_audit_log",
        ];

        for table in required_tables {
            assert!(
                MIGRATION_001_INIT.contains(table),
                "missing schema definition: {table}"
            );
        }
        assert!(MIGRATION_001_INIT.contains("search_tsv TSVECTOR"));
        assert!(MIGRATION_001_INIT.contains("USING GIN (search_tsv)"));
        assert!(MIGRATION_002_HYBRID_RRF.contains("CREATE EXTENSION IF NOT EXISTS vector"));
        assert!(MIGRATION_002_HYBRID_RRF.contains("halfvec(384)"));
        assert!(MIGRATION_002_HYBRID_RRF.contains("halfvec_cosine_ops"));
        assert!(MIGRATION_003_LLM_BUDGETS.contains("CREATE TABLE IF NOT EXISTS llm_usage_ledger"));
        assert!(
            MIGRATION_004_LLM_DYNAMIC_CONFIG.contains("CREATE TABLE IF NOT EXISTS llm_providers")
        );
        assert!(
            MIGRATION_004_LLM_DYNAMIC_CONFIG
                .contains("CREATE TABLE IF NOT EXISTS llm_provider_credentials")
        );
        assert!(
            MIGRATION_004_LLM_DYNAMIC_CONFIG
                .contains("CREATE TABLE IF NOT EXISTS llm_provider_models")
        );
        assert!(MIGRATION_005_LLM_OAUTH_TOKENS.contains("refresh_token"));
        assert!(MIGRATION_006_LLM_CREDENTIAL_ACCOUNT_FINGERPRINT.contains("account_fingerprint"));
        assert!(MIGRATION_007_MULTI_USER_AUTHZ.contains("owner_spiffe_id"));
        assert!(
            MIGRATION_007_MULTI_USER_AUTHZ.contains("CREATE TABLE IF NOT EXISTS session_shares")
        );
        assert!(
            MIGRATION_007_MULTI_USER_AUTHZ
                .contains("CREATE TABLE IF NOT EXISTS authz_cedar_policies")
        );
        assert!(
            MIGRATION_007_MULTI_USER_AUTHZ.contains("CREATE TABLE IF NOT EXISTS runner_registry")
        );
        assert!(MIGRATION_008_SESSION_HOST_PIN.contains("pinned_host_id"));
        assert!(MIGRATION_009_SESSION_TAGS_AND_DEFAULT_SHARES.contains("session_tag_share_rules"));
        assert!(
            MIGRATION_010_HARDWARE_DEVICES.contains("CREATE TABLE IF NOT EXISTS hardware_devices")
        );
    }
}
