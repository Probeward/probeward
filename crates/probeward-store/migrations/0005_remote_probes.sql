-- Remote probes: the probe certificate authority, pairing tokens, each probe's identity and
-- revocation, and what the core last knew about its connection.
--
-- None of these tables has a configuration revision trigger: connection status changes every
-- few seconds and must not make the engine reload its configuration. The runtime learns about
-- pairing and revocation directly from the API.

-- The certificate authority that signs probe client certificates and the core's probe listener
-- certificate. The private key is sealed with the vault master key (envelope encryption, as for
-- credentials), so a database dump alone does not hold it; restoring the database together with
-- the vault key file restores probe trust.
CREATE TABLE probe_ca (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    cert_der bytea NOT NULL,
    key_id text NOT NULL REFERENCES vault_keys (key_id),
    wrapped_key bytea NOT NULL,
    ciphertext bytea NOT NULL,
    created_at timestamptz NOT NULL
);

-- One-time pairing tokens. Only a SHA-256 of the token's secret is stored.
CREATE TABLE probe_pairing_tokens (
    token_hash bytea PRIMARY KEY,
    probe_id uuid NOT NULL REFERENCES probes (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    created_by uuid REFERENCES users (id) ON DELETE SET NULL
);
CREATE INDEX probe_pairing_tokens_probe ON probe_pairing_tokens (probe_id);

-- A remote probe's identity, settings and last known connection state. The local probe has no
-- row here.
CREATE TABLE probe_remote (
    probe_id uuid PRIMARY KEY REFERENCES probes (id) ON DELETE CASCADE,
    auto_update boolean NOT NULL DEFAULT true,
    paired_at timestamptz,
    -- SHA-256 of the client certificate (DER), lower-case hex: what the listener checks.
    cert_fingerprint text UNIQUE,
    cert_serial text,
    cert_not_after timestamptz,
    revoked_at timestamptz,
    revoked_by uuid REFERENCES users (id) ON DELETE SET NULL,
    connected boolean NOT NULL DEFAULT false,
    connected_since timestamptz,
    last_seen timestamptz,
    probe_version text,
    protocol_version integer,
    target text,
    -- Why the core last refused this probe (incompatible protocol, revoked), until it connects.
    refusal text,
    -- Probe clock minus core clock, as last measured.
    clock_offset_ms bigint,
    buffered_samples bigint NOT NULL DEFAULT 0,
    buffered_bytes bigint NOT NULL DEFAULT 0,
    buffer_cap_bytes bigint NOT NULL DEFAULT 0,
    -- Samples the probe dropped because its buffer was full, and the time range they covered.
    lost_samples bigint NOT NULL DEFAULT 0,
    lost_from timestamptz,
    lost_until timestamptz,
    replayed_samples bigint NOT NULL DEFAULT 0,
    duplicate_samples bigint NOT NULL DEFAULT 0,
    rejected_samples bigint NOT NULL DEFAULT 0,
    -- Credentialed sensors a restarted probe could not poll before the core sent credentials.
    skipped_polls bigint NOT NULL DEFAULT 0,
    update_status text,
    updated_at timestamptz NOT NULL DEFAULT now()
);
