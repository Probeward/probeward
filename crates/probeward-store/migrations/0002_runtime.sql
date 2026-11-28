-- Runtime additions: opaque per-sensor poll state, and the discovery options the scan and the
-- apply step need.

-- What a sensor hands back to itself between polls: counter baselines for rate sensors, the
-- SSH host key learnt on first use. Opaque to everything but the sensor. Removing the row is how
-- an operator accepts a changed SSH host key.
CREATE TABLE sensor_poll_state (
    sensor_id uuid PRIMARY KEY REFERENCES sensors (id) ON DELETE CASCADE,
    state jsonb NOT NULL,
    updated_at timestamptz NOT NULL
);

-- The notification destination chosen for a discovery run (PRD 4.6): applying a result adds it
-- as a notify rule on the target node when that node has none.
ALTER TABLE discovery_jobs
    ADD COLUMN notify_destination_id uuid REFERENCES notification_destinations (id) ON DELETE SET NULL;

-- Scan options beyond the ranges: extra TCP ports, non-standard SNMP and SSH ports.
ALTER TABLE discovery_jobs
    ADD COLUMN options jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(options) = 'object');
