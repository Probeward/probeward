-- Probeward schema, M1.
--
-- Migrations are forward-only and are never edited once released: a released file's checksum
-- is recorded in every database that ran it. Add a new numbered file instead.

-- Configuration revision -------------------------------------------------------------------
-- One row. Any change to the tree, its settings, dependencies or notification destinations
-- bumps it, so the runtime knows when to rebuild the engine configuration. The row lock taken
-- by the bump also serialises concurrent tree changes, which the group-move cycle check relies on.

CREATE TABLE config_revision (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    revision bigint NOT NULL
);
INSERT INTO config_revision (singleton, revision) VALUES (true, 1);

CREATE FUNCTION bump_config_revision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE config_revision SET revision = revision + 1;
    RETURN NULL;
END
$$;

CREATE FUNCTION refuse_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
END
$$;

-- Credential vault -------------------------------------------------------------------------
-- The master key never enters the database. `check_value` is an AEAD encryption of a fixed
-- string under the master key, so starting with the wrong key file fails at start-up.

CREATE TABLE vault_keys (
    key_id text PRIMARY KEY,
    check_value bytea NOT NULL,
    active boolean NOT NULL,
    created_at timestamptz NOT NULL,
    retired_at timestamptz
);
CREATE UNIQUE INDEX vault_keys_one_active ON vault_keys (active) WHERE active;

CREATE TABLE credentials (
    id uuid PRIMARY KEY,
    name text NOT NULL,
    kind text NOT NULL,
    -- 'general' credentials are listed and chosen by operators; 'totp' holds a user's second
    -- factor secret and is never listed.
    purpose text NOT NULL DEFAULT 'general' CHECK (purpose IN ('general', 'totp')),
    key_id text NOT NULL REFERENCES vault_keys (key_id),
    wrapped_key bytea NOT NULL,
    ciphertext bytea NOT NULL,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL
);
CREATE UNIQUE INDEX credentials_general_name ON credentials (lower(name)) WHERE purpose = 'general';

-- Users and sessions -----------------------------------------------------------------------

CREATE TABLE users (
    id uuid PRIMARY KEY,
    username text NOT NULL,
    display_name text,
    password_hash text NOT NULL,
    role text NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
    disabled boolean NOT NULL DEFAULT false,
    totp_credential_id uuid REFERENCES credentials (id) ON DELETE SET NULL,
    totp_enabled boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    version bigint NOT NULL DEFAULT 1,
    CHECK (NOT totp_enabled OR totp_credential_id IS NOT NULL)
);
CREATE UNIQUE INDEX users_username ON users (lower(username));

CREATE TABLE user_recovery_codes (
    user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash text NOT NULL,
    used_at timestamptz,
    PRIMARY KEY (user_id, code_hash)
);

-- Only a SHA-256 of the session token is stored, so a database leak does not hand out sessions.
CREATE TABLE sessions (
    token_hash bytea PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    second_factor_passed boolean NOT NULL,
    source_ip inet,
    user_agent text
);
CREATE INDEX sessions_user ON sessions (user_id);
CREATE INDEX sessions_expires ON sessions (expires_at);

-- Failed-login bookkeeping for lockout and back-off, keyed by whatever the server throttles on
-- (for example 'user:alice' and 'ip:192.0.2.1').
CREATE TABLE login_throttle (
    key text PRIMARY KEY,
    consecutive_failures integer NOT NULL,
    first_failure_at timestamptz NOT NULL,
    last_failure_at timestamptz NOT NULL
);

-- The tree ----------------------------------------------------------------------------------

CREATE TABLE probes (
    id uuid PRIMARY KEY,
    name text NOT NULL,
    is_local boolean NOT NULL DEFAULT false,
    settings jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(settings) = 'object'),
    position integer NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    version bigint NOT NULL DEFAULT 1
);
CREATE UNIQUE INDEX probes_single_local ON probes (is_local) WHERE is_local;

CREATE TABLE groups (
    id uuid PRIMARY KEY,
    probe_id uuid NOT NULL REFERENCES probes (id) ON DELETE CASCADE,
    parent_group_id uuid REFERENCES groups (id) ON DELETE CASCADE,
    name text NOT NULL,
    settings jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(settings) = 'object'),
    position integer NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    version bigint NOT NULL DEFAULT 1,
    CHECK (parent_group_id IS DISTINCT FROM id)
);
CREATE INDEX groups_probe ON groups (probe_id);
CREATE INDEX groups_parent ON groups (parent_group_id);

CREATE TABLE devices (
    id uuid PRIMARY KEY,
    probe_id uuid NOT NULL REFERENCES probes (id) ON DELETE CASCADE,
    group_id uuid REFERENCES groups (id) ON DELETE CASCADE,
    name text NOT NULL,
    address inet NOT NULL,
    hostname text,
    -- Protocol badge chosen at discovery, e.g. 'snmp_v2c', 'ssh', 'icmp'.
    protocol text,
    template_id text,
    template_version text,
    master_sensor_id uuid,
    settings jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(settings) = 'object'),
    position integer NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    version bigint NOT NULL DEFAULT 1
);
CREATE INDEX devices_probe ON devices (probe_id);
CREATE INDEX devices_group ON devices (group_id);

CREATE TABLE sensors (
    id uuid PRIMARY KEY,
    device_id uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    kind text NOT NULL,
    name text NOT NULL,
    params jsonb NOT NULL DEFAULT '{}',
    template_id text,
    template_version text,
    -- Identity of what discovery found (e.g. 'ifIndex:3' or 'mount:/var'). Unique per device so
    -- rediscovery never creates a duplicate. NULL for sensors added by hand.
    discovery_key text,
    -- Operator overrides of channel limits: {"<channel key>": Limits}.
    channel_limits jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(channel_limits) = 'object'),
    enabled boolean NOT NULL DEFAULT true,
    settings jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(settings) = 'object'),
    position integer NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    version bigint NOT NULL DEFAULT 1,
    UNIQUE (device_id, discovery_key),
    UNIQUE (id, device_id)
);

-- The master check must be one of the device's own sensors.
ALTER TABLE devices ADD CONSTRAINT devices_master_sensor_fk
    FOREIGN KEY (master_sensor_id, id) REFERENCES sensors (id, device_id)
    ON DELETE SET NULL (master_sensor_id) DEFERRABLE INITIALLY IMMEDIATE;

-- Explicit dependencies: a dependent sensor or a whole dependent device is suppressed while
-- the health-check sensor is down. Cycle validation is the engine's job.
CREATE TABLE dependencies (
    id uuid PRIMARY KEY,
    dependent_sensor_id uuid REFERENCES sensors (id) ON DELETE CASCADE,
    dependent_device_id uuid REFERENCES devices (id) ON DELETE CASCADE,
    health_check_sensor_id uuid NOT NULL REFERENCES sensors (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK (num_nonnulls(dependent_sensor_id, dependent_device_id) = 1),
    CHECK (dependent_sensor_id IS DISTINCT FROM health_check_sensor_id)
);
CREATE UNIQUE INDEX dependencies_sensor_pair
    ON dependencies (dependent_sensor_id, health_check_sensor_id) WHERE dependent_sensor_id IS NOT NULL;
CREATE UNIQUE INDEX dependencies_device_pair
    ON dependencies (dependent_device_id, health_check_sensor_id) WHERE dependent_device_id IS NOT NULL;
CREATE INDEX dependencies_health_check ON dependencies (health_check_sensor_id);

-- Notification destinations and global settings --------------------------------------------

CREATE TABLE notification_destinations (
    id uuid PRIMARY KEY,
    name text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('email', 'webhook', 'discord', 'telegram')),
    -- Non-secret configuration: recipients, SMTP host and port, chat id, and so on.
    config jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(config) = 'object'),
    -- The secret part (webhook URL, bot token, SMTP login) lives in the vault.
    credential_id uuid REFERENCES credentials (id) ON DELETE RESTRICT,
    enabled boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    version bigint NOT NULL DEFAULT 1
);

CREATE TABLE settings (
    key text PRIMARY KEY,
    value jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TRIGGER probes_revision AFTER INSERT OR UPDATE OR DELETE ON probes
    FOR EACH STATEMENT EXECUTE FUNCTION bump_config_revision();
CREATE TRIGGER groups_revision AFTER INSERT OR UPDATE OR DELETE ON groups
    FOR EACH STATEMENT EXECUTE FUNCTION bump_config_revision();
CREATE TRIGGER devices_revision AFTER INSERT OR UPDATE OR DELETE ON devices
    FOR EACH STATEMENT EXECUTE FUNCTION bump_config_revision();
CREATE TRIGGER sensors_revision AFTER INSERT OR UPDATE OR DELETE ON sensors
    FOR EACH STATEMENT EXECUTE FUNCTION bump_config_revision();
CREATE TRIGGER dependencies_revision AFTER INSERT OR UPDATE OR DELETE ON dependencies
    FOR EACH STATEMENT EXECUTE FUNCTION bump_config_revision();
CREATE TRIGGER destinations_revision AFTER INSERT OR UPDATE OR DELETE ON notification_destinations
    FOR EACH STATEMENT EXECUTE FUNCTION bump_config_revision();

-- Incidents and notification delivery ------------------------------------------------------

CREATE TABLE incidents (
    id uuid PRIMARY KEY,
    sensor_id uuid REFERENCES sensors (id) ON DELETE CASCADE,
    device_id uuid REFERENCES devices (id) ON DELETE CASCADE,
    probe_id uuid NOT NULL REFERENCES probes (id) ON DELETE CASCADE,
    severity text NOT NULL,
    summary text NOT NULL DEFAULT '',
    opened_at timestamptz NOT NULL,
    acknowledged_at timestamptz,
    acknowledged_by uuid REFERENCES users (id) ON DELETE SET NULL,
    ack_note text,
    closed_at timestamptz,
    simulated boolean NOT NULL DEFAULT false,
    facts jsonb NOT NULL DEFAULT '{}',
    CHECK (closed_at IS NULL OR closed_at >= opened_at),
    CHECK (sensor_id IS NULL OR device_id IS NOT NULL)
);
CREATE INDEX incidents_open ON incidents (opened_at DESC, id DESC) WHERE closed_at IS NULL;
CREATE INDEX incidents_closed ON incidents (closed_at DESC, id DESC) WHERE closed_at IS NOT NULL;
CREATE INDEX incidents_sensor ON incidents (sensor_id, opened_at DESC);
CREATE INDEX incidents_device ON incidents (device_id);
-- At most one open incident per sensor, and one open probe incident per probe.
CREATE UNIQUE INDEX incidents_one_open_per_sensor ON incidents (sensor_id)
    WHERE closed_at IS NULL AND sensor_id IS NOT NULL;
CREATE UNIQUE INDEX incidents_one_open_per_probe ON incidents (probe_id)
    WHERE closed_at IS NULL AND sensor_id IS NULL;

CREATE TABLE notification_events (
    id uuid PRIMARY KEY,
    event_type text NOT NULL,
    incident_id uuid REFERENCES incidents (id) ON DELETE SET NULL,
    payload jsonb NOT NULL,
    created_at timestamptz NOT NULL
);
CREATE INDEX notification_events_incident ON notification_events (incident_id, created_at);

CREATE TABLE notification_deliveries (
    event_id uuid NOT NULL REFERENCES notification_events (id) ON DELETE CASCADE,
    destination_id uuid NOT NULL REFERENCES notification_destinations (id) ON DELETE CASCADE,
    status text NOT NULL CHECK (status IN ('pending', 'delivered', 'retrying', 'exhausted')),
    attempts integer NOT NULL DEFAULT 0,
    -- For pending and retrying rows, when the next attempt is due. A claimed row has this pushed
    -- forward by the lease, so a worker that dies mid-attempt is retried when the lease runs out.
    next_attempt_at timestamptz,
    last_attempt_at timestamptz,
    last_error text,
    delivered_at timestamptz,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (event_id, destination_id)
);
CREATE INDEX notification_deliveries_due ON notification_deliveries (next_attempt_at)
    WHERE status IN ('pending', 'retrying');
CREATE INDEX notification_deliveries_attention ON notification_deliveries (last_attempt_at DESC)
    WHERE status IN ('retrying', 'exhausted');

-- Timeline and audit -------------------------------------------------------------------------
-- No foreign keys: both outlive the objects they mention.

CREATE TABLE timeline (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at timestamptz NOT NULL,
    kind text NOT NULL CHECK (kind IN ('state_change', 'suppression', 'control_action',
                                       'delivery', 'discovery', 'simulation')),
    probe_id uuid,
    device_id uuid,
    sensor_id uuid,
    incident_id uuid,
    actor_user_id uuid,
    actor_name text,
    summary text NOT NULL DEFAULT '',
    detail jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX timeline_at ON timeline (at DESC, id DESC);
CREATE INDEX timeline_sensor ON timeline (sensor_id, at DESC, id DESC) WHERE sensor_id IS NOT NULL;
CREATE INDEX timeline_device ON timeline (device_id, at DESC, id DESC) WHERE device_id IS NOT NULL;
CREATE TRIGGER timeline_append_only BEFORE UPDATE ON timeline
    FOR EACH ROW EXECUTE FUNCTION refuse_update();

CREATE TABLE audit_log (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at timestamptz NOT NULL,
    actor_user_id uuid,
    actor_name text,
    action text NOT NULL,
    object_type text NOT NULL,
    object_id text,
    before jsonb,
    after jsonb,
    source_ip inet
);
CREATE INDEX audit_log_at ON audit_log (at DESC, id DESC);
CREATE INDEX audit_log_object ON audit_log (object_type, object_id, at DESC, id DESC);
CREATE TRIGGER audit_log_append_only BEFORE UPDATE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION refuse_update();

-- Engine state -------------------------------------------------------------------------------

CREATE TABLE engine_snapshot (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    revision bigint NOT NULL,
    config_revision bigint NOT NULL,
    format_version integer NOT NULL,
    saved_at timestamptz NOT NULL,
    data bytea NOT NULL
);

CREATE TABLE sensor_status (
    sensor_id uuid PRIMARY KEY REFERENCES sensors (id) ON DELETE CASCADE,
    health text CHECK (health IN ('up', 'warning', 'down')),
    freshness text NOT NULL CHECK (freshness IN ('fresh', 'collection_failure', 'unknown')),
    freshness_reason text,
    acknowledged boolean NOT NULL DEFAULT false,
    paused boolean NOT NULL DEFAULT false,
    suppressed boolean NOT NULL DEFAULT false,
    simulated boolean NOT NULL DEFAULT false,
    last_values jsonb,
    last_good_at timestamptz,
    last_poll_at timestamptz,
    consecutive_failures integer NOT NULL DEFAULT 0,
    message text,
    open_incident_id uuid,
    missed_intervals bigint NOT NULL DEFAULT 0,
    updated_at timestamptz NOT NULL
);

-- Discovery ----------------------------------------------------------------------------------

CREATE TABLE discovery_jobs (
    id uuid PRIMARY KEY,
    probe_id uuid NOT NULL REFERENCES probes (id) ON DELETE CASCADE,
    target_group_id uuid REFERENCES groups (id) ON DELETE SET NULL,
    ranges text[] NOT NULL,
    credential_ids uuid[] NOT NULL DEFAULT '{}',
    status text NOT NULL CHECK (status IN ('queued', 'running', 'finished', 'failed', 'cancelled')),
    created_by uuid REFERENCES users (id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL,
    started_at timestamptz,
    finished_at timestamptz,
    addresses_total integer NOT NULL DEFAULT 0,
    addresses_scanned integer NOT NULL DEFAULT 0,
    addresses_responded integer NOT NULL DEFAULT 0,
    devices_created integer NOT NULL DEFAULT 0,
    sensors_created integer NOT NULL DEFAULT 0,
    error text
);
CREATE INDEX discovery_jobs_created ON discovery_jobs (created_at DESC);

CREATE TABLE discovery_results (
    job_id uuid NOT NULL REFERENCES discovery_jobs (id) ON DELETE CASCADE,
    address inet NOT NULL,
    responded boolean NOT NULL,
    -- What answered and how: ICMP, open ports and banners, SNMP sysObjectID, check outcomes.
    fingerprint jsonb NOT NULL DEFAULT '{}',
    -- What would be created or changed: device, templates, sensors, protocol badge.
    proposal jsonb NOT NULL DEFAULT '{}',
    -- What was actually applied, once it was.
    applied jsonb,
    applied_at timestamptz,
    device_id uuid REFERENCES devices (id) ON DELETE SET NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (job_id, address)
);

-- Metrics ------------------------------------------------------------------------------------
-- See docs/storage.md for the measurements behind this layout.
--
-- A scan row stores its values as float8[] in the order of a channel set: a deduplicated,
-- never-modified list of channel keys. A template that renames, reorders, adds or removes
-- channels produces a new channel set; rows already written keep pointing at the old one, so
-- history is never relabelled.

CREATE TABLE channel_sets (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    keys text[] NOT NULL UNIQUE
);
CREATE TRIGGER channel_sets_append_only BEFORE UPDATE ON channel_sets
    FOR EACH ROW EXECUTE FUNCTION refuse_update();

-- outcome: 0 ok, 1 timeout, 2 unreachable, 3 auth_failed, 4 protocol, 5 config, 6 internal.
-- health: 0 up, 1 warning, 2 down; NULL when the poll failed.
-- Partitions (scans_pYYYYMMDD, one per UTC day) are created and dropped by the store. There is
-- deliberately no default partition: see docs/storage.md.
CREATE TABLE scans (
    sensor_id uuid NOT NULL,
    ts timestamptz NOT NULL,
    outcome smallint NOT NULL,
    health smallint,
    duration_ms integer NOT NULL,
    channel_set integer NOT NULL,
    vals float8[] NOT NULL,
    PRIMARY KEY (sensor_id, ts)
) PARTITION BY RANGE (ts);
