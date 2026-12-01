-- Topology scans: Probeward reads the neighbour and forwarding tables of the devices that answer
-- SNMP and proposes which device each one sits behind. The latest few scans of each scope (a probe,
-- or a group under it) are kept so the page survives a restart. The result holds the proposals and
-- what could not be read; it never holds a credential or a raw table. Proposals are not applied
-- from here: accepting one writes an ordinary dependency.
CREATE TABLE topology_scans (
    id uuid PRIMARY KEY,
    probe_id uuid NOT NULL REFERENCES probes (id) ON DELETE CASCADE,
    -- Null scans every device of the probe.
    group_id uuid REFERENCES groups (id) ON DELETE CASCADE,
    -- The root the operator chose; null lets the scan pick one and say so in the result.
    root_device_id uuid REFERENCES devices (id) ON DELETE SET NULL,
    status text NOT NULL CHECK (status IN ('queued', 'running', 'finished', 'failed')),
    created_by uuid REFERENCES users (id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL,
    started_at timestamptz,
    finished_at timestamptz,
    devices_total integer NOT NULL DEFAULT 0,
    devices_read integer NOT NULL DEFAULT 0,
    error text,
    result jsonb
);

CREATE INDEX topology_scans_by_scope ON topology_scans (probe_id, group_id, created_at DESC);
