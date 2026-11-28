-- What a sensor's channels are called and measured in, for channels the sensor kind's template
-- cannot describe: the names and units a script, plugin or push sender reported. One row per
-- sensor and channel key holds the latest descriptor seen; history is untouched, because the key
-- stays the identity of a channel and the descriptor is display only. Rows go with the sensor.
CREATE TABLE sensor_channels (
    sensor_id uuid NOT NULL REFERENCES sensors (id) ON DELETE CASCADE,
    channel_key text NOT NULL CHECK (channel_key <> '' AND char_length(channel_key) <= 64),
    name text NOT NULL CHECK (name <> '' AND char_length(name) <= 80),
    unit text NOT NULL DEFAULT '' CHECK (char_length(unit) <= 16),
    -- When the poll that reported it started: a replayed older sample never replaces a newer one.
    observed_at timestamptz NOT NULL,
    PRIMARY KEY (sensor_id, channel_key)
);
