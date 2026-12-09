# API

Probeward's REST API is the one the UI uses. It lives under `/api/v1`, takes and returns JSON, and is
described by an OpenAPI 3.1 document at `/api/v1/openapi.json` (a browsable reference is at `/api/docs`).
This page is about calling it from scripts: how to authenticate, and the calls most scripts need.

In the examples `$PW` is the base URL (for example `https://monitor.example.org`) and `$TOKEN` an API token.

## Authentication

There are two ways in, and they never mix on one request.

| | Browser session | API token |
| :--- | :--- | :--- |
| Sent as | the `probeward_session` cookie, set by login | `Authorization: Bearer pwt_...` |
| CSRF header on `POST`, `PUT`, `PATCH`, `DELETE` | required (`X-Probeward-CSRF`, any non-empty value) | not needed |
| Sets a cookie | yes | never |
| Role | the user's | the token's, at most its owner's current role |
| For | people at the UI | scripts and tools |

When a request carries a bearer token the cookie is ignored. A token request that fails answers 401 with the
code `invalid_token`; ten failures from one address make that address wait (HTTP 429 with `Retry-After`,
doubling up to 15 minutes), separately from the login throttle.

### API tokens

Every user can create tokens for themselves under **Account, API tokens** in the UI, or with the API
(from a browser session, since a token cannot create tokens):

```sh
curl -fsS -X POST "$PW/api/v1/tokens" -b cookies.txt -H 'X-Probeward-CSRF: 1' \
  -H 'Content-Type: application/json' \
  -d '{"name": "nightly backup check", "role": "operator", "expires_at": "2027-12-31T23:59:59Z"}'
```

The answer has the token in `secret`. **It is shown once.** Probeward stores only its SHA-256, so it cannot
show it again; lose it and you revoke the token and make another.

- **Name**: 1 to 80 characters. It appears in lists and in the audit log.
- **Role**: `viewer`, `operator` or `admin`, never higher than your own. If the owner is later demoted, the
  token is limited to the new role at once.
- **Expiry** (optional): a time in the future, at most 10 years ahead. An expired token answers 401 with
  "this API token has expired". Without an expiry a token lasts until revoked.
- **Limits**: 50 active tokens per user.
- **Last used**: the time and address of the last request are recorded (at most once a minute) and shown in
  the list.

Administrators list everyone's tokens (`GET /api/v1/tokens?all=true`) and revoke any of them
(`DELETE /api/v1/tokens/{id}`); other users see and revoke only their own. A revoked token stops working at
once. **Disabling a user stops their tokens at once**, and enabling the user brings them back; deleting a
user removes them.

What a token cannot do, whatever its role (answer 403 `token_not_allowed`): create or revoke tokens, change a
password or a two-factor setting, end sessions, reset another user's password or two-factor login, or open
the live event stream. These need a person at a browser.

**What is audited.** Creating, revoking and expiring a token each write an audit record. Every change a token
makes is audited like any other, and the record names the owner and the token, for example
`olga via API token "nightly backup check" (0194…)`. The token itself appears in no log, audit record, event,
export or error message: the request log never contains a header, and the push path is masked.

### Warden tokens

A Warden authenticates with its own token, `Authorization: Bearer pww_...`, made when an administrator
registers the Warden for a probe (`POST /api/v1/wardens`) or rotates its token
(`POST /api/v1/wardens/{id}/token`). The token is shown once, stored as its SHA-256 and compared in constant
time, like an API token. It works only under `/api/v1/warden/`, and nothing else works there: a browser session
or a `pwt_` token answers 401, and so does a Warden token anywhere else. No CSRF header is needed. Failures from
one address are throttled as for API tokens. A disabled Warden, or every Warden while the switch in
`/api/v1/settings/warden` is off, is handed nothing: a claim answers 204 and every open session is ended.

| Method and path | What it does |
| :--- | :--- |
| `POST /api/v1/warden/hello` | Says the Warden's version, hostname and the harnesses it can start; answers whether it may work and how often to poll. |
| `POST /api/v1/warden/sessions/claim` | Hands over the oldest waiting session (the incident, the playbook as it was, and the hosts with their addresses and credential ids), or 204 when none waits. |
| `POST /api/v1/warden/sessions/{id}/credentials` | Takes an X25519 public key (base64, 32 bytes) and answers the credentials of the session's hosts that are marked for release, sealed to that key for that session. Once per step; 409 `already_released`, `session_not_held` or `session_over` otherwise. Every release and refused second release is audited with the credential ids, never a value. A credential kept in OpenBao is read by the core at release time; when it cannot be read the answer is 503 `runtime_unavailable` naming the location, nothing is handed out and the Warden may ask again in the same step. |
| `POST /api/v1/warden/sessions/{id}/events` | Appends to the session's trail. Every credential value of the session is replaced by `[redacted]` before anything is stored. The answer's `stop` says the session is over. |
| `POST /api/v1/warden/sessions/{id}/recovery` | Scans the incident's sensor now, waits up to 30 seconds, and says whether the incident is still open. |
| `POST /api/v1/warden/sessions/{id}/finish` | Ends the step: a report, a proposal (propose mode), a fix (fix mode, or the execute step of an approved proposal), or a failure. What the mode does not allow is refused, recorded and turned into a report. |

A session of another Warden answers 404. Administrators manage Wardens, playbooks and the switch, and approve,
reject or cancel sessions, under `/api/v1/wardens`, `/api/v1/playbooks`, `/api/v1/settings/warden` and
`/api/v1/maintenance-sessions`; whoever may read a sensor may read its sessions.

### Choosing the hash

A token is 256 random bits. A password hash is slow and salted because people choose passwords from a small
space that can be searched offline; there is nothing to search in a random 256-bit value, so a slow hash would
only cost time on every request. SHA-256 keeps a copy of the table from being usable as credentials. A keyed
hash would add protection only if the table leaked without the server's configuration, at the price of one more
secret to back up. The lookup is by hash and the stored hash is compared in constant time.

## Common tasks

Each example sends the token in a header. Roles needed are in brackets. Ids are UUIDs from `GET /api/v1/tree`.

### List sensors and their state [viewer]

```sh
curl -fsS -H "Authorization: Bearer $TOKEN" "$PW/api/v1/tree" \
  | jq -r '.sensors[] | [.id, .name, (.status.health // "none"), (.status.freshness // "none")] | @tsv'
```

One sensor, with its channels, limits and last values:

```sh
curl -fsS -H "Authorization: Bearer $TOKEN" "$PW/api/v1/sensors/$SENSOR"
```

### Pause and resume [operator]

Pausing takes the node's current `version` (so two people cannot overwrite each other) and an optional
duration or end time and reason. Nodes are `probe`, `group`, `device` or `sensor`.

```sh
VERSION=$(curl -fsS -H "Authorization: Bearer $TOKEN" "$PW/api/v1/sensors/$SENSOR" | jq .sensor.version)
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"version\": $VERSION, \"duration_minutes\": 60, \"reason\": \"firmware upgrade\"}" \
  "$PW/api/v1/nodes/sensor/$SENSOR/pause"
```

Resume the same way with `POST /api/v1/nodes/sensor/$SENSOR/resume` and the current version.

### Acknowledge [operator]

```sh
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"note": "looking into it"}' "$PW/api/v1/sensors/$SENSOR/acknowledge"
```

An incident can be acknowledged by id with `POST /api/v1/incidents/{id}/acknowledge`; open incidents are in
`GET /api/v1/incidents`.

### Scan now [operator]

```sh
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" "$PW/api/v1/sensors/$SENSOR/scan-now"
```

The answer is `{"accepted": true}` once the engine has taken the request. A sensor that is paused answers
409. A push sensor is never polled and answers 409 `not_pollable`.

### History and availability [viewer]

```sh
# Seven days, 300 points per channel: min, avg and max of each bucket, and which level served it.
curl -fsS -H "Authorization: Bearer $TOKEN" \
  "$PW/api/v1/sensors/$SENSOR/series?from=2026-11-21T00:00:00Z&to=2026-11-28T00:00:00Z&max_points=300"

# Availability over 30 days.
curl -fsS -H "Authorization: Bearer $TOKEN" \
  "$PW/api/v1/sensors/$SENSOR/availability?from=2026-10-29T00:00:00Z&to=2026-11-28T00:00:00Z"
```

The series response has `level` (`raw`, `5m` or `1h`), `bucket_secs`, the channels with `min`, `avg`, `max`
and `count` per bucket, `failures` (the failed polls that raw scans still show) and `outcome_buckets` (poll
counts by health per bucket, for rolled-up levels). `level=` forces a level. The availability response has
poll counts by health and `availability_percent`, the share of polls that found the sensor up or warning. See
[storage](storage.md#rollups) for how the level is chosen and what the percentage means.

### Anomalies [viewer, operator to change]

An [anomaly](anomaly-detection.md) is a channel outside its learnt usual range. It is shown and never paged.

```sh
# The anomalies active now on the devices you can see, grouped by device, the busiest device first.
curl -fsS -H "Authorization: Bearer $TOKEN" "$PW/api/v1/anomalies"

# The usual range of one channel for a graph: one point per 5-minute slot, at most 31 days.
curl -fsS -H "Authorization: Bearer $TOKEN" \
  "$PW/api/v1/sensors/$SENSOR/band?channel=in_bps&from=2026-11-27T00:00:00Z&to=2026-11-28T00:00:00Z"

# Override the settings of a channel (replaces all overrides of the sensor) and learn afresh.
curl -fsS -X PATCH -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"version": 4, "channel_anomaly": {"in_bps": {"direction": "both", "sensitivity": "high", "min_deviation": 5000000, "persist_n": 3, "persist_m": 5}}}' \
  "$PW/api/v1/sensors/$SENSOR"
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" "$PW/api/v1/sensors/$SENSOR/rebaseline"
```

- `GET /api/v1/anomalies` answers `{"devices": [{"device_id", "device_name", "group_path", "anomalies": [...]}]}`.
  `group_path` is the names of the groups the device is in, outermost first. Each anomaly has `sensor_id`,
  `sensor_name`, `channel`, `channel_name`, `unit`, `breach` (`above` or `below`), `since`, `value` (the value that
  started it) and the band it was measured against, `lower`, `usual` and `upper`. The list is kept by the running
  server; it holds only what the caller may read.
- `GET /api/v1/sensors/{id}/band` takes `channel`, and `from` and `to` (default: the last 24 hours; at most 31 days,
  else 400). It answers `{"channel", "mode", "learned_days", "points": [{"t", "lower", "usual", "upper"}]}`. `mode` is
  `weekly`, `daily` or `learning`; a learning channel has no points. A channel that is not watched is 404.
- `channel_anomaly` on a sensor is the operator's overrides by channel key: `direction` (`off`, `above`, `below`,
  `both`), `sensitivity` (`low`, `medium`, `high`), `min_deviation` (zero or more, in the channel's unit), `persist_n`
  and `persist_m` (`1 <= n <= m <= 20`). An entry replaces the kind's default for that channel as a whole. Settings that
  make no sense answer 422 `validation_failed` and name the channel, for example `channel_anomaly.in_bps`. `GET`,
  `POST` and `PATCH` of a sensor answer with `channel_anomaly`, `effective_anomaly` (the defaults with the overrides
  applied) and `anomaly_rebaseline_at` inside the `sensor` object.
- `POST /api/v1/sensors/{id}/rebaseline` answers 204 and needs the right to configure the sensor. It is audited
  as `sensor.rebaseline`.
- A sensor's `status` in the tree and in the sensor answer has `anomalies`, a list of `{"channel", "breach",
  "since"}`. A sensor kind's channels in `GET /api/v1/sensor-kinds` have `default_anomaly`, `null` when it is off.

### Settings and retention [admin]

```sh
curl -fsS -X PATCH -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"raw_retention_days": 30, "rollup_5m_retention_days": 90, "rollup_1h_retention_days": 730}' \
  "$PW/api/v1/settings"
```

### Configuration as files

An administrator can export the tree as files and import files back, as a plan first and then an apply
that must name the plan it was shown. See [export and import](export-import.md) for the format and the
rules.

```sh
# Export the whole tree as a tar archive of one YAML file per site, group and device.
curl -fsS -H "Authorization: Bearer $TOKEN" \
  "$PW/api/v1/config/export?scope=tree&layout=directory&format=tar" -o config.tar
# Plan an import (nothing changes), then apply the plan whose id came back.
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"files": {"probeward.yaml": "..."}}' "$PW/api/v1/config/import/plan"
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"files": {"probeward.yaml": "..."}, "plan_id": "3f2a..."}' "$PW/api/v1/config/import/apply"
```

### Sensors from a MIB file [operator]

Read a MIB file, list its scalars and tables, and have the sensors for the ones you pick drafted, then create them
with the ordinary sensor route. The two MIB routes store nothing. See [importing a MIB](mib-import.md).

```sh
# The scalars and tables in the file (jq builds the JSON so the file's text is escaped).
jq -n --rawfile t EXAMPLE-MIB.mib '{files: [{name: "EXAMPLE-MIB.mib", text: $t}]}' |
  curl -fsS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    --data-binary @- "$PW/api/v1/devices/$DEVICE/mib/inspect"
# Drafts for a scalar and one row of a table, found by name; each draft goes to POST /api/v1/sensors as it is.
jq -n --rawfile t EXAMPLE-MIB.mib '{files: [{text: $t}], selections: [
    {type: "scalar", name: "exTemperature"},
    {type: "table", table: "exProbeTable", columns: ["exProbeValue"], row: {by: "name", name: "intake"}}]}' |
  curl -fsS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    --data-binary @- "$PW/api/v1/devices/$DEVICE/mib/drafts"
```

### Messages a receiver sensor matched [viewer]

```sh
# The newest 50 traps or syslog messages a sensor matched; add n=200 and before=<id of the last one> for more.
curl -fsS -H "Authorization: Bearer $TOKEN" "$PW/api/v1/sensors/$SENSOR/events?n=50"
```

Each event has an `id` (to page with), `at` (when the probe received it), `level` (for syslog, from the severity),
`summary` and `detail` (the parsed message). For a `netflow` or `sflow` sensor an event is a summary of who talked in
the intervals since the last poll, and `detail` holds the totals and the top sources, destinations, conversations and
services (see [the NetFlow sensor](sensors/netflow.md#who-talked)). A sensor of another kind answers with an empty list.
See [receivers](receivers.md#what-is-kept-and-for-how-long).

## Pushing values in

A [push sensor](sensors/http-push.md) takes reports from jobs and scripts at its own URL,
`POST /api/v1/push/{token}` (or `GET` with query parameters). That endpoint takes no session and no API token;
its secret is the last path segment.

## Errors

Every error has the body `{"error": {"code": "...", "message": "...", "fields": [...]}}`. Codes you will meet in
scripts: `unauthenticated` (401), `invalid_token` (401), `forbidden` (403), `token_not_allowed` (403),
`csrf_header_missing` (403, cookie sessions only), `not_found` (404), `validation_failed` (400, with `fields`),
`version_conflict` (409, with `current_version`), `too_many_attempts` (429, with `retry_after_secs`) and
`runtime_unavailable` (503).
