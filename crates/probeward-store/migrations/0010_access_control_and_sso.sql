-- Tree-scoped roles, scoped API tokens and OIDC single sign-on (M3). See docs/access-control.md.

-- A user's role is now their grant on the root of the tree, and may be absent: such a user sees
-- only what their node grants give them. Rows from before keep their role, so nothing changes
-- for existing users.
ALTER TABLE users ALTER COLUMN role DROP NOT NULL;
-- May still sign in with a password while OIDC is required for everyone else.
ALTER TABLE users ADD COLUMN break_glass boolean NOT NULL DEFAULT false;

-- A role on one probe, group or device, inherited by everything below it. Grants on the root are
-- `users.role` when an administrator sets them; a group mapping of the sign-in provider can also
-- give one, which is the only kind of row here without a node. Deleting the node deletes its
-- grants; moving a node carries its own grants along.
CREATE TABLE access_grants (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    probe_id uuid REFERENCES probes (id) ON DELETE CASCADE,
    group_id uuid REFERENCES groups (id) ON DELETE CASCADE,
    device_id uuid REFERENCES devices (id) ON DELETE CASCADE,
    role text NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
    -- 'manual': made by an administrator. 'oidc': from a group mapping, replaced at each login.
    source text NOT NULL CHECK (source IN ('manual', 'oidc')),
    oidc_group text,
    created_at timestamptz NOT NULL,
    created_by uuid REFERENCES users (id) ON DELETE SET NULL,
    CHECK (num_nonnulls(probe_id, group_id, device_id) <= 1),
    CHECK ((source = 'oidc') = (oidc_group IS NOT NULL)),
    CHECK (source = 'oidc' OR num_nonnulls(probe_id, group_id, device_id) = 1)
);
CREATE INDEX access_grants_user ON access_grants (user_id);
CREATE INDEX access_grants_probe ON access_grants (probe_id) WHERE probe_id IS NOT NULL;
CREATE INDEX access_grants_group ON access_grants (group_id) WHERE group_id IS NOT NULL;
CREATE INDEX access_grants_device ON access_grants (device_id) WHERE device_id IS NOT NULL;
-- One manual grant per user and node: changing the role replaces it.
CREATE UNIQUE INDEX access_grants_manual_node
    ON access_grants (user_id, coalesce(probe_id, group_id, device_id)) WHERE source = 'manual';
CREATE UNIQUE INDEX access_grants_oidc_node
    ON access_grants (user_id, coalesce(probe_id, group_id, device_id, '00000000-0000-0000-0000-000000000000'::uuid), oidc_group)
    WHERE source = 'oidc';

-- Scoped API tokens. A token without `scope_kind` acts on the whole tree (the M2 meaning). The
-- node columns are cleared when the node is deleted, and a scoped token without its node sees
-- nothing, so deleting a node never widens a token. `actions` NULL means every action the
-- token's role gives (the M2 meaning).
ALTER TABLE api_tokens
    ADD COLUMN scope_kind text CHECK (scope_kind IN ('probe', 'group', 'device')),
    ADD COLUMN scope_probe_id uuid REFERENCES probes (id) ON DELETE SET NULL,
    ADD COLUMN scope_group_id uuid REFERENCES groups (id) ON DELETE SET NULL,
    ADD COLUMN scope_device_id uuid REFERENCES devices (id) ON DELETE SET NULL,
    ADD COLUMN actions text[],
    ADD CONSTRAINT api_tokens_scope_nodes CHECK (num_nonnulls(scope_probe_id, scope_group_id, scope_device_id) <= 1),
    ADD CONSTRAINT api_tokens_scope_kind CHECK (scope_kind IS NOT NULL OR num_nonnulls(scope_probe_id, scope_group_id, scope_device_id) = 0);

-- Addresses a credential may be sent to when someone without the administer action places a
-- device under it, and the only addresses the runtime uses it for. No row: no such addresses.
CREATE TABLE credential_targets (
    credential_id uuid PRIMARY KEY REFERENCES credentials (id) ON DELETE CASCADE,
    ranges cidr[] NOT NULL
);
CREATE TRIGGER credential_targets_revision AFTER INSERT OR UPDATE OR DELETE ON credential_targets
    FOR EACH STATEMENT EXECUTE FUNCTION bump_config_revision();
-- A sensor refused a credential names it; a renamed credential reaches the runtime like any
-- other configuration change.
CREATE TRIGGER credentials_name_revision AFTER UPDATE OF name ON credentials
    FOR EACH STATEMENT EXECUTE FUNCTION bump_config_revision();

-- The client secret of the sign-in provider lives in the vault, apart from the operators' list.
ALTER TABLE credentials DROP CONSTRAINT credentials_purpose_check;
ALTER TABLE credentials ADD CONSTRAINT credentials_purpose_check
    CHECK (purpose IN ('general', 'totp', 'oidc'));

-- Which provider identity belongs to which user: the stable subject, never the email address.
CREATE TABLE oidc_identities (
    issuer text NOT NULL,
    subject text NOT NULL,
    user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL,
    last_login_at timestamptz,
    PRIMARY KEY (issuer, subject)
);
CREATE INDEX oidc_identities_user ON oidc_identities (user_id);

-- A login on its way through the provider. `state` and the browser binding cookie are stored
-- only as SHA-256; the row is deleted when the browser comes back, so each can be used once.
CREATE TABLE oidc_login_attempts (
    state_hash bytea PRIMARY KEY CHECK (octet_length(state_hash) = 32),
    browser_hash bytea NOT NULL CHECK (octet_length(browser_hash) = 32),
    nonce text NOT NULL,
    code_verifier text NOT NULL,
    next_path text,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX oidc_login_attempts_expiry ON oidc_login_attempts (expires_at);

-- Sessions say how they began, so the UI can offer the right sign-out and the audit can tell.
ALTER TABLE sessions ADD COLUMN auth_method text NOT NULL DEFAULT 'password'
    CHECK (auth_method IN ('password', 'oidc'));
