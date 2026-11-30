-- The messages a receiver sensor matched (SNMP traps, syslog lines), kept for the sensor's page.
-- One row per message. The key is stable for a message (the receiver's run and its sequence
-- number), so a message reported twice, by a replayed poll or after the sensor's state was
-- cleared, is stored once. Rows go with the sensor, with the timeline's retention, and past a
-- per-sensor count that the store enforces when it writes. The sensor's own counts are channels
-- and live with the scans; these rows are for reading, never for alerting.
CREATE TABLE sensor_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    sensor_id uuid NOT NULL REFERENCES sensors (id) ON DELETE CASCADE,
    event_key text NOT NULL CHECK (event_key <> '' AND char_length(event_key) <= 64),
    -- When the receiver got the message.
    occurred_at timestamptz NOT NULL,
    level text CHECK (level IN ('up', 'warning', 'down')),
    summary text NOT NULL CHECK (char_length(summary) <= 300),
    detail jsonb NOT NULL DEFAULT 'null'::jsonb,
    UNIQUE (sensor_id, event_key)
);

CREATE INDEX sensor_events_by_time ON sensor_events (sensor_id, occurred_at DESC, id DESC);
CREATE INDEX sensor_events_by_age ON sensor_events (occurred_at);
