# Architecture

How the code is cut up and which crate owns what.

## Crates

| Crate | Owns | Depends on | I/O |
| :--- | :--- | :--- | :--- |
| `probeward-model` | Shared domain types: ids, health, freshness, poll outcome, limits, credentials. | — | none |
| `probeward-engine` | The state, scheduling and alert engine. Pure and deterministic. | model | none |
| `probeward-sensors` | Sensor implementations, sensor and device templates, discovery fingerprinting. | model | network, behind traits |
| `probeward-librenms` | Converts the device definitions of a LibreNMS checkout into device templates, with a report of what could not be converted. Ships no LibreNMS files. See [LibreNMS import](librenms-import.md). | sensors | reads files only |
| `probeward-store` | PostgreSQL schema, migrations, repositories, metrics storage and retention, credential vault. | model | PostgreSQL |
| `probeward-server` | The `probeward` binary: HTTP API, auth, audit, live push, runtime (drives engine and sensors), notification delivery, heartbeat, discovery jobs, embedded UI. | all of the above | everything |
| `ui/` | Vue 3 + TypeScript + Vite + Pinia + ECharts single-page app, embedded into the binary. | the HTTP API only | — |

Rules:

- `model` is the contract. It changes rarely and deliberately.
- `engine` never touches a socket, a file, the database or the system clock. Every entry point takes
  `now` as an argument. This is how "time is injectable" is met.
- `sensors` never touches the database. A sensor is given a target, parameters and a credential and
  returns a `PollOutcome`.
- `store` knows nothing about HTTP.
- `server` is the only place where these meet.

## The engine

The engine holds the runtime state of every sensor and decides what happens next. It is a
synchronous state machine:

```
Engine::handle(now, Input) -> Vec<Effect>
Engine::next_wakeup() -> Option<Timestamp>
```

- **Inputs:** a configuration snapshot (the resolved tree: sensors with effective interval, timeout,
  failure count, limits per channel, pause, device, master check, explicit dependencies,
  notification rules with their schedules, monitoring schedule, per-device concurrency; plus the
  schedules and maintenance windows themselves), a clock tick, a finished poll, and the control
  actions (scan now, acknowledge, timed pause and resume, simulate error and clear), plus probe
  connected/disconnected.
- **Effects:** start a poll, record a sample, a sensor state change, an incident opened / repeated /
  recovered, a notification event to deliver, a timeline entry (state change, suppression with its
  reason, control action).
- The engine also owns poll scheduling: the stable per-sensor offset, timeouts, the
  per-device concurrency limit, never starting a poll twice, and counting missed intervals.
- State is serialisable so the runtime can persist it and restore it after a restart without
  re-paging for incidents that are already open.

The runtime in `server` is a thin loop: sleep until `next_wakeup`, feed inputs, carry out effects.
Scenario tests drive the same engine with a simulated clock and scripted poll results.

Inheritance resolution (credentials, interval, notification rules, pause, concurrency limit,
flowing `Probe → Group → Device → Sensor`, with the source of each effective value) is a pure
function in the engine crate, used by both the runtime and the API.

### Schedules and maintenance windows

The engine evaluates calendars itself (`probeward-engine/src/calendar.rs`): the configuration
carries each schedule and window as defined (zone, ranges, exception dates, timing), and the
engine turns them into instants, keeps per calendar whether it is in force and when that next
changes, and arms a wake there, so `next_wakeup` covers every transition. The rules, including
the daylight saving rule, are in [schedules and maintenance](schedules-and-maintenance.md).

The alternative was for the server to resolve calendars into a list of transitions and feed them
to the engine as inputs. It was not chosen because:

- The behaviour that matters (no page during a window, a burst-free page after it, a delayed
  page when a schedule opens, nothing lost across a restart) is alerting behaviour. With the
  calendars inside the engine, the scenario tests drive it with the simulated clock like every
  other rule; resolved transitions would split it between a server component and the engine,
  with the join tested only against the database.
- A restart needs no stored transition list and no catching up: the engine recomputes every
  calendar from the configuration and the clock, and only per-sensor consequences (halted, in
  maintenance, destinations still waiting) live in the snapshot. Snapshots from before this
  change load with those fields empty.
- Ending a window early or extending it is a configuration change like any other, applied at
  once.

The cost is a time zone database in the engine. It uses [jiff](https://crates.io/crates/jiff)
1.0 with its bundled copy of the IANA database (`jiff-tzdb`), so results do not depend on the
host's `/usr/share/zoneinfo` and every installation of one version agrees. Both crates are
`Unlicense OR MIT`. Measured on a minimal release binary that resolves one local time in one
zone: 330,800 bytes with no zone support, 886,776 bytes with jiff and its bundled database, and
2,237,008 bytes with the chrono-tz alternative, which was therefore not used. The rest of the
code keeps `chrono` for instants; jiff is used only inside the calendar module.

The server only presents calendars: the API computes `open_now`, `next_change` and upcoming
occurrences with the same engine functions, so what the UI says and what the engine does cannot
drift apart.

## Observation model

Three aspects, kept apart:

- **Health** — `Up`, `Warning`, `Down`, from the last successful poll: the worst of the per-channel
  limit evaluations and the sensor's own verdict.
- **Freshness** — `Fresh`, `CollectionFailure` (the last poll failed), `Unknown` (never sampled,
  stale, or the probe is not reporting), with a reason. The last good sample stays visible.
- **Handling** — acknowledged, paused, suppressed by dependency, simulated. Never changes health.

A sensor is *failing* when its last poll failed or its health is `Down`. Consecutive failing polls
up to the configured count open an incident. `Warning` is visible but does not page unless a
notification rule opts in.

## Sensors

```rust
#[async_trait]
pub trait Sensor: Send + Sync {
    async fn poll(&self, ctx: &PollContext, previous: Option<serde_json::Value>) -> PollOutput;
}
pub struct PollOutput { pub outcome: PollOutcome, pub state: Option<serde_json::Value> }
```

- `PollContext` carries the target, the credential, the timeout and the protocol clients (traits),
  so tests can script responses.
- `previous`/`state` is an opaque per-sensor blob the runtime hands back on the next poll. Counter
  sensors use it to compute rates; a counter reset or a first sample yields an unknown rate.
- A sensor is identified by a `kind` string (`ping`, `snmp_interface`, `win_cpu`, `proxmox_backup` and so
  on; the full list is the [sensor reference](sensors/README.md)) plus a JSON parameter object. The registry
  validates parameters and builds the sensor. A kind can need an SNMP, SSH, Windows or generic `secret`
  credential, required or optional, and can be marked admin-only (the kinds that run programs).
- Besides the network clients, `Clients` holds a DNS client, an HTTP client that returns headers and a
  bounded body, and the one place that starts local programs (`proto/exec.rs`), which only runs files
  from the directory named by `PROBEWARD_SCRIPT_DIR`. See [scripts](scripts.md).
- Each kind has a **sensor template** (YAML, embedded in the binary): display name, description of
  what failure means, suggested interval, and channels with stable key, name, unit and default
  limits. **Device templates** say which sensors attach when a fingerprint matches.
- Discovery fingerprinting (ICMP, TCP banners, SNMP `sysObjectID`) lives here too, behind the same
  protocol traits.

## Derived sensors

The `combined` and `business_process` kinds take their result from other sensors. They are never
polled and never leave the core: no probe is involved, and nothing is sent over the network. The
[combined](sensors/combined.md) and [business process](sensors/business-process.md) pages describe what an
operator sees; this section says how the engine does it.

**Where evaluation happens.** In the engine. A derived sensor carries a `DerivedConfig` in its
`SensorConfig` (the way a push sensor carries a `PushConfig`): the sources it reads and the rules or
functions to apply. The engine evaluates it and feeds the result through the same path as a finished
poll (`apply_result`), so the sample, the limits, the failure count, suppression by dependencies,
maintenance windows, incidents and notifications all behave as for any sensor. Evaluating in the server
instead and injecting the result as a push would have split the alerting behaviour between two
components, and the scenario tests could not have driven it with the simulated clock.

**Inputs.** Only what the engine already holds: for each source its current status (health, freshness,
handling, failure streak against its failure count) and the channel values of its last good sample. The
evaluation is a pure function from those readings and the configured rules to a `PollOutcome`
(`derived.rs`); it reads no clock and no store. A source is read as one of:

- `Up`, `Warning`, `Down`: fresh and healthy, fresh with limits crossed, or fresh with a `Down` health. A source whose
  last poll failed counts as `Down` once it has reached its own failure count (it is confirmed failing, the
  same test dependencies use) and as `Warning` before that, so one lost poll does not turn a process red.
- `Unknown`, with a reason: the source no longer exists, is paused, outside its monitoring schedule or in a
  window that stops polling, has never been sampled, is stale, or its probe is not reporting. An unknown source
  has no value either: values are taken only from a fresh sample, never from the last good sample of a failing
  or silent source.

Maintenance windows that keep polling, acknowledgements, suppression and simulation do not change how a source is read:
they are handling, not health.

**Unknown, paused, stale and deleted sources.** The sensor's `unknown_as` setting says how an unreadable source
counts towards a rule: as `warning` (the default, so it is visible and pages nobody unless a notify rule opts
in), as `down`, or not at all (`ignore`). A source that is only settling (not sampled yet, or being polled again after
a pause or a reconnect) is always left out, so a new sensor or a restart cannot turn a process red while its sources
report in. A deleted source is an unknown source with the reason "no longer
exists"; the sensor keeps working on the rest and says so in its message. A combined channel with an
unavailable input is an unknown value by default (`missing: unknown`) or is calculated from the inputs that
are there (`missing: skip`). When nothing can be read (every source is unknown, whatever `unknown_as` says) the sensor becomes
`Unknown` with the reason `SourcesUnknown`: it does not invent a failure, does not count towards its failure
count, and neither opens nor recovers an incident. That is also what happens after a restart, when every source
is briefly stale at once: a gap in monitoring is not a verdict. It evaluates again as soon as a source is readable.

**Cycles.** A derived sensor may read another derived sensor, so the sources form a graph.
`validate_config` rejects a cycle among derived sensors (`ConfigError::DerivedCycle`, a sensor naming itself
included), and the API runs the same validation when a derived sensor is created or changed, before it is saved.
A derived sensor cannot be a master check or a dependency (`ConfigError::DerivedNotPollable`): nothing can ask
it to confirm its state. The engine evaluates in source order and a pass over the sensors is bounded by their
number, so a configuration that somehow slipped through cannot spin.

**Time.** Evaluation takes `now` like every engine entry point. A derived sensor is evaluated on its own
interval grid, which counts as a poll towards its failure count, and once more straight away whenever the reading of one of
its sources changes class (up, warning, down, unknown), so a business process does not wait a whole interval to learn that a
source went down. Value-only changes of a source wait for the next slot: the sensor does not write a sample for every
sample of every source. Scan now evaluates at once; a pause, a closed monitoring schedule or a stop-polling window halts
it as it halts a poll. The last class of each source is kept in memory only: after a restart or a configuration change that
alters the sources the sensor evaluates once, and otherwise nothing is recomputed that did not change.

**Access.** The source ids are parameters of the sensor. The API refuses a source the caller cannot read, so a branch
operator cannot make a sensor in their branch report the state or the values of sensors outside it.

## Storage

- Plain PostgreSQL 18+, no required extensions, native range partitioning by day for scan rows.
- One row per sensor scan; channel values keyed by `ChannelKey`.
- Raw retention is enforced by dropping whole partitions. Default 30 days.
- 5-minute and hourly rollups (min, max, sum, count per channel, and poll counts by health) are computed
  incrementally by the housekeeping task, with a watermark per level and a mark for late scans, and have
  their own partitions and retention (90 days and 730 days). See [storage](storage.md#rollups).
- The credential vault uses envelope encryption: a data key per credential, wrapped by a master
  key that is read from a file outside PostgreSQL.
- Metrics storage is behind a trait so another backend can be added.

## Server

- REST API under `/api/v1`, described by an OpenAPI document served at `/api/v1/openapi.json`. The
  UI uses only this API.
- Session-cookie authentication for the UI (local users with Argon2id and optional TOTP, or OpenID Connect).
  State-changing requests need the `X-Probeward-CSRF` header. One authorisation layer (`authz/`) decides
  every request from tree-scoped grants; see [access control](access-control.md).
- Every configuration change and control action writes an audit record: actor, action, object. Scripts
  authenticate with personal API tokens (`Authorization: Bearer`), which need no CSRF header and set no cookie;
  the audit record of a change made with one names the token and its owner. See [API](api.md).
- Push sensors take their results from an inbound HTTP request (`POST /api/v1/push/{token}`). The engine treats
  the report as the poll result of a sensor that is never polled (`Input::Pushed`), and silence as staleness.
  See [HTTP push](sensors/http-push.md).
- Receiver sensors (`snmp_trap`, `syslog`) are polled like any sensor, but what they count is what a device sent to the
  probe. One receiver per probe process (`probeward-sensors/src/proto/receiver/`) opens UDP 162 and UDP and TCP 514 when the
  first such sensor is polled and keeps a bounded in-memory store of the messages of the devices the sensors watch, with a
  token bucket per source. A poll counts the matches in a sliding window and hands the newest matches to the core as
  `SensorEvent`s in its result; the journal writes them to `sensor_events`, which the sensor's page reads. The engine is
  unchanged and never sees a message. The design, the limits and what a probe needs are in
  [receivers](receivers.md).
- The tree can be exported as files and imported from files (`configfiles/`). The pieces are separate on
  purpose: `yaml` (a strict reader and a deterministic writer), `doc` and `layout` (the document model and its
  two file layouts), `export` (tree to document, reading settings generically so a new setting is exported
  without changes there), `import` (document to tree, with the API's own validation, and the comparison that
  becomes the plan), `service` (loading and applying) and `cli`. The writes are one transaction in
  `probeward-store::config_apply`, which compares the configuration revision under its lock. See
  [export and import](export-import.md).
- Live updates are pushed to the UI over Server-Sent Events at `/api/v1/events`.
- Notification delivery is its own pipeline with an injectable clock and a transport trait:
  per-destination delivery records, retries that reuse the event id, and a visible final state.
- The heartbeat is sent only while scheduler, database and notification pipeline are healthy.
- The local probe is the in-process executor that carries out the engine's "start poll" effects.
  The tree always contains one probe node for it.
- Remote probes (`probeward probe`) dial out to a dedicated mutual-TLS listener and carry out the polls
  of their sensors that the engine starts, through the probe hub (`runtime/probes.rs`). While
  disconnected they poll on the engine's schedule and buffer; replayed samples go to history only, so
  the engine stays the single decider. See [probes](probes.md) and the [protocol](probe-protocol.md).
- Self-observability (`telemetry/`) is optional and off unless an OTLP endpoint is configured. A `tracing`
  layer turns the spans this crate creates with the target `probeward_otel` (the `otel_span!` macro) and
  the events the log filter lets through into OTLP messages and pushes them on bounded queues, dropping the
  oldest when full; exporter tasks, one per signal, post them over HTTP and back off when the collector
  fails; a metrics task reads the runtime's health counters, the live sensor statuses, the database pool and
  the probes' stored status at each interval, plus the few histograms the poller, the HTTP middleware, the
  delivery worker and the loop feed. Nothing touches the engine: it stays pure and takes no trace context,
  which is why a delivery is linked to its incident by ids and not as a child span. When it is off, no layer
  is installed, so the exported spans are disabled at their callsites. See [telemetry](telemetry.md).

## Configuration

Environment variables, prefixed `PROBEWARD_` except the standard `OTEL_*` ones of telemetry export. The main
ones are below; [configuration](configuration.md) lists every one.

| Variable | Meaning | Default |
| :--- | :--- | :--- |
| `PROBEWARD_DATABASE_URL` | PostgreSQL connection string | required |
| `PROBEWARD_LISTEN` | HTTP listen address | `127.0.0.1:8080` |
| `PROBEWARD_VAULT_KEY_FILE` | Path to the vault master key (created on first start if absent) | `./data/vault.key` |
| `PROBEWARD_PUBLIC_URL` | Base URL used for links in notifications | `http://localhost:8080` |
| `PROBEWARD_LOG` | Log level / filter | `info,sqlx::postgres::notice=warn` |
| `PROBEWARD_SCRIPT_DIR` | Directory of programs the `script` and `nagios_plugin` sensors may run | unset (no programs run) |
| `OTEL_EXPORTER_OTLP_ENDPOINT` and the other [telemetry](telemetry.md) variables | Where to send Probeward's own logs, metrics and traces | unset (nothing is sent) |

## Development

`just` lists the recipes. `just dev-up` starts PostgreSQL (port 54329) and Mailpit (SMTP 54325,
web 54326). `just test` runs everything except the capacity test.
