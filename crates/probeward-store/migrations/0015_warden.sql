-- The Warden: a process next to a probe that investigates incidents through a coding harness,
-- and, where an administrator allows it, carries out playbook actions. The core queues a
-- maintenance session when an incident opens; the Warden claims it over the API and is handed
-- the credentials of the hosts in scope for that session only.

-- Only a credential an administrator has marked is ever handed to a Warden.
ALTER TABLE credentials ADD COLUMN warden_release boolean NOT NULL DEFAULT false;

-- One Warden per probe, the local probe included. Its token is a random 256-bit value shown
-- once; only its SHA-256 is stored, as for API tokens.
CREATE TABLE wardens (
    id uuid PRIMARY KEY,
    probe_id uuid NOT NULL UNIQUE REFERENCES probes (id) ON DELETE CASCADE,
    name text NOT NULL,
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    -- The first characters of the random part, to tell tokens apart.
    token_prefix text NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL,
    token_rotated_at timestamptz,
    -- What the Warden last said about itself in its hello.
    last_seen_at timestamptz,
    last_seen_ip inet,
    version text,
    hostname text,
    harnesses text[] NOT NULL DEFAULT '{}'
);

-- What a service consists of and what a Warden may do to it, as `probeward_model::Playbook`.
-- Node settings name a playbook by id inside their `warden` policy.
CREATE TABLE warden_playbooks (
    id uuid PRIMARY KEY,
    name text NOT NULL,
    playbook jsonb NOT NULL CHECK (jsonb_typeof(playbook) = 'object'),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    version bigint NOT NULL DEFAULT 1
);
CREATE UNIQUE INDEX warden_playbooks_name ON warden_playbooks (lower(name));

-- One Warden working on one incident. The playbook and the hosts are copied when the session is
-- created, so a later edit changes nothing for a session under way. `deadline_at` is the deadline
-- of the current state: to be claimed, to finish, to be decided on. `releases` records which
-- credential ids were handed out in which step and when, never a value.
CREATE TABLE maintenance_sessions (
    id uuid PRIMARY KEY,
    incident_id uuid NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    sensor_id uuid NOT NULL REFERENCES sensors (id) ON DELETE CASCADE,
    device_id uuid NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    probe_id uuid NOT NULL REFERENCES probes (id) ON DELETE CASCADE,
    warden_id uuid REFERENCES wardens (id) ON DELETE SET NULL,
    state text NOT NULL CHECK (state IN ('queued', 'running', 'awaiting_approval', 'approved',
                                         'executing', 'finished', 'failed', 'expired',
                                         'cancelled', 'rejected')),
    -- The effective mode: already `report` when the policy named no playbook that exists.
    mode text NOT NULL CHECK (mode IN ('report', 'propose', 'fix')),
    harness text CHECK (harness IN ('claude', 'codex')),
    playbook_id uuid,
    playbook jsonb,
    hosts jsonb NOT NULL CHECK (jsonb_typeof(hosts) = 'array'),
    -- The step of the last claim.
    step text CHECK (step IN ('investigate', 'execute')),
    created_at timestamptz NOT NULL,
    claimed_at timestamptz,
    deadline_at timestamptz NOT NULL,
    proposed_at timestamptz,
    finished_at timestamptz,
    outcome text CHECK (outcome IN ('reported', 'proposed', 'fixed', 'not_fixed')),
    report text NOT NULL DEFAULT '',
    proposal jsonb,
    -- Why it failed, expired, was cancelled or rejected.
    reason text,
    decided_by uuid,
    decided_by_name text,
    decided_at timestamptz,
    releases jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(releases) = 'array'),
    -- How often the core replaced a credential value in what the Warden sent.
    redactions integer NOT NULL DEFAULT 0
);
CREATE INDEX maintenance_sessions_incident ON maintenance_sessions (incident_id);
CREATE INDEX maintenance_sessions_device ON maintenance_sessions (device_id, created_at DESC);
CREATE INDEX maintenance_sessions_listing ON maintenance_sessions (created_at DESC, id DESC);
CREATE INDEX maintenance_sessions_waiting ON maintenance_sessions (warden_id, created_at)
    WHERE state IN ('queued', 'approved');
CREATE INDEX maintenance_sessions_open ON maintenance_sessions (deadline_at)
    WHERE state IN ('queued', 'running', 'awaiting_approval', 'approved', 'executing');
CREATE INDEX maintenance_sessions_finished ON maintenance_sessions (finished_at)
    WHERE finished_at IS NOT NULL;

-- The trail of a session, as the Warden reported it (already scrubbed twice) plus what the core
-- itself recorded.
CREATE TABLE maintenance_session_events (
    session_id uuid NOT NULL REFERENCES maintenance_sessions (id) ON DELETE CASCADE,
    seq integer NOT NULL,
    at timestamptz NOT NULL,
    kind text NOT NULL CHECK (kind IN ('harness', 'diagnostic', 'action', 'refused', 'note')),
    summary text NOT NULL,
    role text,
    detail text NOT NULL DEFAULT '',
    PRIMARY KEY (session_id, seq)
);

-- Sessions starting, finishing, failing and proposing show on the sensor's timeline.
ALTER TABLE timeline DROP CONSTRAINT timeline_kind_check;
ALTER TABLE timeline ADD CONSTRAINT timeline_kind_check
    CHECK (kind IN ('state_change', 'suppression', 'control_action', 'delivery', 'discovery',
                    'simulation', 'anomaly', 'warden'));
