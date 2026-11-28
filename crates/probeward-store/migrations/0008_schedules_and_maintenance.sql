-- Schedules and maintenance windows ---------------------------------------------------------
-- A schedule is a weekly pattern in a time zone; node settings refer to it by id, as a
-- monitoring schedule or in a notification rule. `spec` holds the time zone, the ranges and
-- the exception dates, validated by the server before it is written.

CREATE TABLE schedules (
    id uuid PRIMARY KEY,
    name text NOT NULL CHECK (btrim(name) <> ''),
    spec jsonb NOT NULL CHECK (jsonb_typeof(spec) = 'object'),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    version bigint NOT NULL DEFAULT 1
);
CREATE UNIQUE INDEX schedules_name ON schedules (lower(name));

-- A window hangs on exactly one tree node and goes when the node goes. `timing` is a one-off
-- start and end or a weekly or monthly recurrence; `adjustment` records an occurrence that was
-- ended early or extended.
CREATE TABLE maintenance_windows (
    id uuid PRIMARY KEY,
    name text NOT NULL CHECK (btrim(name) <> ''),
    reason text NOT NULL DEFAULT '',
    probe_id uuid REFERENCES probes (id) ON DELETE CASCADE,
    group_id uuid REFERENCES groups (id) ON DELETE CASCADE,
    device_id uuid REFERENCES devices (id) ON DELETE CASCADE,
    sensor_id uuid REFERENCES sensors (id) ON DELETE CASCADE,
    timing jsonb NOT NULL CHECK (jsonb_typeof(timing) = 'object'),
    adjustment jsonb,
    stop_polling boolean NOT NULL DEFAULT false,
    created_by uuid REFERENCES users (id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    version bigint NOT NULL DEFAULT 1,
    CHECK (num_nonnulls(probe_id, group_id, device_id, sensor_id) = 1)
);
CREATE INDEX maintenance_windows_probe ON maintenance_windows (probe_id) WHERE probe_id IS NOT NULL;
CREATE INDEX maintenance_windows_group ON maintenance_windows (group_id) WHERE group_id IS NOT NULL;
CREATE INDEX maintenance_windows_device ON maintenance_windows (device_id) WHERE device_id IS NOT NULL;
CREATE INDEX maintenance_windows_sensor ON maintenance_windows (sensor_id) WHERE sensor_id IS NOT NULL;

CREATE TRIGGER schedules_revision AFTER INSERT OR UPDATE OR DELETE ON schedules
    FOR EACH STATEMENT EXECUTE FUNCTION bump_config_revision();
CREATE TRIGGER maintenance_windows_revision AFTER INSERT OR UPDATE OR DELETE ON maintenance_windows
    FOR EACH STATEMENT EXECUTE FUNCTION bump_config_revision();

-- The handling the engine reports, for the tree and the sensor page: which window and until
-- when, or which schedule is closed and when it opens.
ALTER TABLE sensor_status
    ADD COLUMN maintenance jsonb,
    ADD COLUMN outside_schedule jsonb;
