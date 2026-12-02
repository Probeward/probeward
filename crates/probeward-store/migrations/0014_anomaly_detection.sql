-- Anomaly detection: per-channel settings, the moment an operator asked to learn afresh, and the
-- learnt usual range of every watched channel. See docs/anomaly-detection.md.

-- Operator overrides of channel anomaly settings: {"<channel key>": AnomalySettings}. Like
-- channel_limits, an entry replaces the kind's default for that channel as a whole.
ALTER TABLE sensors
    ADD COLUMN channel_anomaly jsonb NOT NULL DEFAULT '{}'
        CHECK (jsonb_typeof(channel_anomaly) = 'object'),
    -- History before this moment is not used for learning. Null uses all history kept.
    ADD COLUMN anomaly_rebaseline_at timestamptz;

-- One row per watched channel. The three arrays hold one value per 5-minute slot of the UTC week
-- (2016, slot 0 is Monday 00:00 UTC), in the channel's unit; in daily mode each day repeats the
-- same 288 values. Learning rows have empty arrays. Rows of channels no longer watched are
-- removed by the job that computes them.
CREATE TABLE channel_baselines (
    sensor_id uuid NOT NULL REFERENCES sensors (id) ON DELETE CASCADE,
    channel_key text NOT NULL,
    mode text NOT NULL CHECK (mode IN ('weekly', 'daily', 'learning')),
    learned_days integer NOT NULL CHECK (learned_days >= 0),
    computed_at timestamptz NOT NULL,
    lower real[] NOT NULL,
    usual real[] NOT NULL,
    upper real[] NOT NULL,
    PRIMARY KEY (sensor_id, channel_key),
    CHECK (
        (mode = 'learning' AND cardinality(lower) = 0 AND cardinality(usual) = 0 AND cardinality(upper) = 0)
        OR (mode <> 'learning' AND cardinality(lower) = 2016 AND cardinality(usual) = 2016 AND cardinality(upper) = 2016)
    )
);

CREATE INDEX channel_baselines_by_age ON channel_baselines (computed_at);

-- Anomalies start and end on the timeline under their own kind.
ALTER TABLE timeline DROP CONSTRAINT timeline_kind_check;
ALTER TABLE timeline ADD CONSTRAINT timeline_kind_check
    CHECK (kind IN ('state_change', 'suppression', 'control_action', 'delivery', 'discovery',
                    'simulation', 'anomaly'));
