-- API tokens for scripts, and the ingest tokens of push sensors.
--
-- Both kinds of token are random 256-bit values shown once at creation. Only their SHA-256 is
-- stored: the tokens are not passwords, they have far more entropy than any guess can cover,
-- so a fast hash is enough to keep a copy of the table from being usable.

-- A personal API token: a user's own credential for scripts, with a role that can be at most
-- the creator's. Sent as `Authorization: Bearer`. Revoking sets `revoked_at` and keeps the row,
-- so the list shows what happened; deleting the user removes their tokens.
CREATE TABLE api_tokens (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name text NOT NULL,
    role text NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    -- The first characters of the random part, so a person can tell tokens apart in a list.
    prefix text NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz,
    last_used_at timestamptz,
    last_used_ip inet,
    revoked_at timestamptz,
    revoked_by uuid,
    -- Set once the expiry has been written to the audit log.
    expiry_audited_at timestamptz
);
CREATE INDEX api_tokens_user ON api_tokens (user_id);
CREATE INDEX api_tokens_expiry ON api_tokens (expires_at)
    WHERE expires_at IS NOT NULL AND expiry_audited_at IS NULL AND revoked_at IS NULL;

-- The ingest token of an HTTP push sensor: the secret in `POST /api/v1/push/{token}`. One per
-- sensor; rotating replaces it, and the old one stops working at once.
CREATE TABLE push_tokens (
    sensor_id uuid PRIMARY KEY REFERENCES sensors (id) ON DELETE CASCADE,
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    created_at timestamptz NOT NULL,
    rotated_at timestamptz,
    last_push_at timestamptz,
    last_push_ip inet
);
