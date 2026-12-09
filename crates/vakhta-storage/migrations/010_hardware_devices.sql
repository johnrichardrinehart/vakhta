-- Hardware-backed device identities (TPM 2.0, Android StrongBox/TEE, FIDO2/PIV)
-- used for passwordless challenge-response authentication and short-lived cert issuance.

CREATE TABLE IF NOT EXISTS hardware_devices (
    device_id TEXT PRIMARY KEY,
    owner_spiffe_id TEXT NOT NULL,
    label TEXT NOT NULL,
    key_kind TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    public_key_pem TEXT NOT NULL,
    public_key_fingerprint TEXT NOT NULL UNIQUE,
    attestation_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    default_permissions_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    max_cert_ttl_secs BIGINT NOT NULL DEFAULT 3600,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at_ms BIGINT NOT NULL,
    last_used_at_ms BIGINT,
    revoked_at_ms BIGINT
);

CREATE INDEX IF NOT EXISTS idx_hardware_devices_owner
    ON hardware_devices (owner_spiffe_id);

CREATE INDEX IF NOT EXISTS idx_hardware_devices_fingerprint
    ON hardware_devices (public_key_fingerprint);
