-- An incident whose Warden policy has a start delay waits here until the delay is over; the core
-- then decides on a session as it would have when the incident opened. A row is removed when the
-- session is decided on or when the incident closes first. `delay_secs` is the policy's delay
-- when the incident opened, for the timeline line of an incident that closed before it.
CREATE TABLE warden_deferrals (
    incident_id uuid PRIMARY KEY REFERENCES incidents (id) ON DELETE CASCADE,
    due_at timestamptz NOT NULL,
    delay_secs integer NOT NULL CHECK (delay_secs >= 0)
);
CREATE INDEX warden_deferrals_due ON warden_deferrals (due_at);
