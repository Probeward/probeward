-- Rollups: 5-minute and hourly aggregates of scan history, for long-term graphs and availability.
-- See docs/storage.md for the layout and for how late samples are folded in.
--
-- A rollup row summarises one sensor over one UTC-aligned bucket. `channel_set` points at the
-- same dictionary the raw scans use (only channels that had at least one known value in the
-- bucket are listed). `stats` holds four numbers per channel, in the order of the key list:
-- min, max, sum, count. Sum and count rather than the average make a bucket exactly
-- recomputable from finer buckets: an hourly row is the merge of its twelve 5-minute rows.
--
-- Health counts: `polls` is every scan in the bucket; `failed` the polls that produced no
-- result (a collection failure); `up`, `warn` and `down` the polls that did, by health.
--
-- Both tables are partitioned by range on the bucket start, like `scans`: 5-minute rows by UTC
-- day (`rollup_5m_pYYYYMMDD`), hourly rows by UTC month (`rollup_1h_pYYYYMM`). The store
-- creates and drops the partitions; retention only ever drops whole partitions.
CREATE TABLE rollup_5m (
    sensor_id uuid NOT NULL,
    bucket timestamptz NOT NULL,
    polls integer NOT NULL,
    failed integer NOT NULL,
    up integer NOT NULL,
    warn integer NOT NULL,
    down integer NOT NULL,
    channel_set integer NOT NULL,
    stats float8[] NOT NULL,
    PRIMARY KEY (sensor_id, bucket)
) PARTITION BY RANGE (bucket);

CREATE TABLE rollup_1h (
    sensor_id uuid NOT NULL,
    bucket timestamptz NOT NULL,
    polls integer NOT NULL,
    failed integer NOT NULL,
    up integer NOT NULL,
    warn integer NOT NULL,
    down integer NOT NULL,
    channel_set integer NOT NULL,
    stats float8[] NOT NULL,
    PRIMARY KEY (sensor_id, bucket)
) PARTITION BY RANGE (bucket);

-- One watermark per level: every bucket that ends at or before it has been computed from all
-- the data that was visible when it was computed. Late data below it is tracked in
-- `rollup_dirty`.
CREATE TABLE rollup_state (
    level text PRIMARY KEY CHECK (level IN ('5m', '1h')),
    watermark timestamptz NOT NULL,
    updated_at timestamptz NOT NULL
);

-- 5-minute buckets whose raw data changed after the watermark had passed them (a probe that
-- replays its buffer, say). `seq` changes on every re-mark, so a rollup pass deletes only the
-- marks it actually processed.
CREATE SEQUENCE rollup_dirty_seq;
CREATE TABLE rollup_dirty (
    sensor_id uuid NOT NULL,
    bucket timestamptz NOT NULL,
    seq bigint NOT NULL,
    PRIMARY KEY (sensor_id, bucket)
);
CREATE INDEX rollup_dirty_bucket ON rollup_dirty (bucket);
