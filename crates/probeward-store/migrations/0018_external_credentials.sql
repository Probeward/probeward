-- A credential is either held here, encrypted under the vault key, or a reference to a secret in
-- an external store (OpenBao or another server with the Vault HTTP API). A reference is
-- configuration, not a secret, so it is kept in the clear; the values it points to are read at
-- poll time and never written to the database. `resolved_at` is when the core last read it.
ALTER TABLE credentials
    ADD COLUMN source text NOT NULL DEFAULT 'vault' CHECK (source IN ('vault', 'openbao')),
    ADD COLUMN reference jsonb,
    ADD COLUMN resolved_at timestamptz,
    ALTER COLUMN key_id DROP NOT NULL,
    ALTER COLUMN wrapped_key DROP NOT NULL,
    ALTER COLUMN ciphertext DROP NOT NULL,
    ADD CONSTRAINT credentials_source_shape CHECK (
        (source = 'vault' AND reference IS NULL
            AND key_id IS NOT NULL AND wrapped_key IS NOT NULL AND ciphertext IS NOT NULL)
        OR (source <> 'vault' AND purpose = 'general' AND jsonb_typeof(reference) = 'object'
            AND key_id IS NULL AND wrapped_key IS NULL AND ciphertext IS NULL)
    );
