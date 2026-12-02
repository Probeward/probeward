# Anomaly detection

Fixed limits say "warn above 800 Mbit/s". Anomaly detection says "this port usually carries 30 to 70 Mbit/s on a
Tuesday at 14:00, and now it carries 400", or "this port is usually busy now, and it has gone quiet while the link is
still up". It learns the usual range of a channel from its own history and flags values outside it.

An anomaly is shown, never paged. It shows the sensor as a warning in orange (the limit warning stays yellow), puts an
entry on the timeline and lists the channel on the Anomalies page, grouped by device. It never opens an incident, never
sends a notification (not even to a destination that opts in to warnings), never counts towards the failure count and
is never seen by combined sensors or business processes.

## What is learnt

- **Source.** The 5-minute rollups (`rollup_5m`, kept 90 days by default). The value of a bucket is its mean
  (sum over count). No new raw data is stored.
- **Slots.** 2016 five-minute slots of the UTC week; slot 0 is Monday 00:00 UTC. Everything is stored and computed in
  UTC; the browser shows times in the viewer's timezone. Office-hours traffic in a zone with summer time is one hour
  off for the first weeks after a change; this is accepted.
- **Samples of a slot.** The bucket means of that slot and the two slots either side (plus or minus 10 minutes,
  wrapping around the week) over the last 8 weeks: up to 40 values.
- **Excluded buckets.** A bucket with no poll, with a failed poll (`failed > 0`) or a `Down` poll (`down > 0`), one
  that overlaps a maintenance window that applied to the sensor, or one that starts before the sensor's
  `anomaly_rebaseline_at`.
- **Scale.** When every learning value of the channel is zero or more, statistics are computed on `ln(1 + x)`, so a
  rise from 10 to 20 counts like one from 100 to 200. Otherwise on the values themselves.
- **Statistics.** Per slot, the median `m` and the median absolute deviation scaled by 1.4826 (`d`) of the
  transformed samples. With `k` from the sensitivity (low 6, medium 4.5, high 3):
  `lower = inv(m - k·d)`, `usual = inv(m)`, `upper = inv(m + k·d)`, then widened so that
  `lower <= usual - min_deviation` and `upper >= usual + min_deviation`. On the log scale `lower` is never below 0.
- **Modes.** *Weekly* when there are at least 21 days of usable history and every slot has at least 10 samples.
  Otherwise *daily*: the same per 5-minute slot of the UTC day, samples pooled over every day (plus or minus
  10 minutes), when there are at least 7 days. Otherwise *learning*: no band, not evaluated, and the UI says how many
  days are learnt. A daily profile is stored as 2016 values that repeat every 288.
- **When.** A housekeeping job recomputes each watched channel once a day, spread over the day by sensor, and at once
  (within a minute) after its settings change or after a re-baseline. Rows of channels no longer watched are deleted.
  Results go to `channel_baselines` (migration `0014`).

Cost: a watched channel reads at most 8 weeks of 5-minute rows once a day (16 128 rows) and stores three arrays of
2016 `real` values (about 24 KB before compression).

## Settings

Per channel, next to the limits, as `AnomalySettings` (`probeward_model::anomaly`):

| Field | Values | Default |
| :--- | :--- | :--- |
| `direction` | `off`, `above`, `below`, `both` | `off` |
| `sensitivity` | `low`, `medium`, `high` | `medium` |
| `min_deviation` | a number, zero or more, in the channel's unit | `0` |
| `persist_n`, `persist_m` | an anomaly starts when `persist_n` of the last `persist_m` evaluated polls were outside the band; `1 <= n <= m <= 20` | 3 of 5 |

The sensor kind's catalogue gives defaults; the sensor's `channel_anomaly` column overrides a channel as a whole, like
`channel_limits`. Defaults shipped: `snmp_interface` `in_bps` and `out_bps`: `both`, `medium`, `min_deviation`
1 000 000 (1 Mbit/s), 3 of 5. Every other channel is `off`.

**Re-baseline** (`POST /api/v1/sensors/{id}/rebaseline`) sets `anomaly_rebaseline_at` to now: history before it is
forgotten and the sensor's watched channels go back to learning. Use it after a planned change that makes the old
pattern meaningless (a server moved to another port).

## Evaluation (engine)

The runtime sends `Input::Bands` at every 5-minute slot boundary (and after a restart) with the band of every watched
channel for that slot. On each successful poll or push, for each channel with settings that are not `off`, a `Band`
(not `Learning`) and a finite value in the sample, the engine records whether the value breaches the band
(`probeward_model::breach`). Bounds are exclusive.

- The anomaly starts when `persist_n` of the last `persist_m` evaluations breached: `Effect::AnomalyStarted` and a
  timeline entry `AnomalyStarted` with the value and band.
- It ends when fewer do: `Effect::AnomalyEnded` and a timeline entry with the reason `back in range`.
- It also ends, and the window is cleared, when the channel stops being evaluated: settings turned off or the channel
  removed (`settings changed`), its band is missing or learning (`learning again`), the sensor is paused
  (`paused`), its maintenance window starts (`maintenance`), or it is removed. No evaluation happens while the
  sensor is paused or in maintenance.
- A failed poll and a sample without the channel leave the window as it is.
- Health, freshness, the failure count, incidents, notifications, sensor state changes and derived sensors do not
  see anomalies. Active anomalies and their windows are part of the engine snapshot; old snapshots load with none.

## API

- `GET /api/v1/sensors/{id}` and `PATCH /api/v1/sensors/{id}`: `channel_anomaly` (overrides, an object of
  `AnomalySettings` by channel key) next to `channel_limits`; the GET also has `effective_anomaly` (defaults
  overlaid) and `anomaly_rebaseline_at`. Invalid settings are a 422 naming the channel.
- `POST /api/v1/sensors/{id}/rebaseline`: 204. Needs the right to edit the sensor.
- `GET /api/v1/sensors/{id}/band?channel=<key>&from=<rfc3339>&to=<rfc3339>`: the band over a time range for the graph:
  `{ "channel", "mode", "learned_days", "points": [{ "t", "lower", "usual", "upper" }] }`, one point per
  5-minute slot, at most 31 days. `mode` `learning` has no points. 404 when the channel is not watched.
- `GET /api/v1/anomalies`: the active anomalies the caller may see, grouped by device:
  `{ "devices": [{ "device_id", "device_name", "group_path", "anomalies": [{ "sensor_id", "sensor_name",
  "channel", "channel_name", "unit", "breach", "since", "value", "lower", "usual", "upper" }] }] }`, devices with
  the most anomalies first.
- Sensor state in tree and sensor responses carries `anomalies`: a list of `{ "channel", "breach", "since" }`.
- Export and import carry `channel_anomaly` per sensor (`docs/export-import.schema.json`).

## UI

- Status token `--status-anomaly` (orange, distinct from the amber accent and from the yellow warning), in both
  themes. A sensor whose health is `Up` with active anomalies shows "Warning" in orange with an "anomaly" marker; a
  limit warning or worse keeps its own colour and the marker is added.
- Tree and sunburst: anomalies roll up as their own level, "Anomaly", in orange with a trend glyph, ranked below a
  limit warning and above unknown. Groups and devices show an anomaly count, the tree can be filtered to anomalies,
  and the sunburst draws them as their own segment, listed under "needs attention" and in the legend.
- Channel graph: the band as a shaded area between `lower` and `upper` with `usual` as a faint line; learning
  channels say "learning, N of 7 days".
- Sensor settings: per channel, the anomaly fields beside the limits, the source (default or override), and the
  Re-baseline button with a confirmation.
- Anomalies page (navigation entry, count badge): grouped by device, each device folded to "N channels on
  &lt;device&gt;" with its anomalies listed under it; each line names the channel, above or below, the value against
  the usual range and since when, in the viewer's timezone.
- Timeline: `anomaly` entries in orange.

## Flapping

Separate from anomalies: `snmp_interface` gains a `status_changes` channel, the number of operational status changes
in the last 15 minutes, counted from `ifLastChange` moving (so changes between polls count too) as well as from
`ifOperStatus` changing. A device restart (uptime going back) is not counted. Default limit: warning above 3. It is an
ordinary limit, so it pages only destinations that opt in to warnings. See [SNMP interface](sensors/snmp-interface.md).
