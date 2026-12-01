//! The Probeward state, scheduling and alert engine.
//!
//! The engine is a synchronous, deterministic state machine. It does no I/O, never reads the
//! system clock and uses no randomness: every entry point takes `now`, and identifiers it mints
//! (incident and event ids) are derived from `now` and a counter that is part of its snapshot.
//! The server's runtime is a thin loop around it — sleep until [`Engine::next_wakeup`], feed
//! inputs, carry out the effects in order — and tests drive the very same engine with a
//! simulated clock and scripted poll results (see the `testkit` feature).
//!
//! # Entry points
//!
//! ```text
//! validate_config(&EngineConfig) -> Result<(), Vec<ConfigError>>        // at save time
//! resolve_settings(&[(NodeRef, &NodeSettings)], now) -> EffectiveSettings // inheritance
//! Engine::new(EngineConfig, Option<EngineState>, now) -> Result<(Engine, Vec<Effect>), EngineError>
//! Engine::handle(&mut self, now, Input) -> Vec<Effect>
//! Engine::apply_config(&mut self, now, EngineConfig) -> Result<Vec<Effect>, Vec<ConfigError>>
//! Engine::next_wakeup(&self) -> Option<Timestamp>
//! Engine::snapshot(&self) -> EngineState                                   // serde, versioned
//! Engine::sensor(&self, SensorId) -> Option<SensorView>                    // and other readers
//! ```
//!
//! Timers that are due at or before `now` run on every call to `handle`, after the input
//! itself, so a [`Input::Tick`] is needed only when nothing else arrives.
//!
//! # Observation
//!
//! Three aspects are kept apart. *Health* (`Up`, `Warning`, `Down`) comes only from a
//! successful poll: the worst of every channel's limit evaluation and the sensor's own verdict.
//! *Freshness* is `Fresh` after a successful poll, `CollectionFailure` after a failed one (the
//! last good sample stays available with its time), and `Unknown` with an [`UnknownReason`]:
//! never sampled, stale, probe not reporting, or awaiting the first poll after a pause or a
//! reconnect. *Handling* (acknowledged, paused, suppressed by which check, awaiting which
//! dependency, simulated) never changes measured health.
//!
//! **Staleness rule.** A sensor whose last completed poll finished more than
//! [`STALE_AFTER_INTERVALS`] intervals plus its timeout ago becomes `Unknown` / `Stale`. Because
//! a poll that overruns its deadline counts as failed, results normally always arrive;
//! staleness means polls are not getting to run (a starved device queue, for example).
//!
//! A sensor is *failing* when its last poll failed or its health is `Down`.
//!
//! # Incidents
//!
//! Consecutive failing polls reaching the sensor's failure count open one incident and send
//! one opening notification; the first failure is already a visible state change. Repeats go
//! out every repeat interval while the incident is open and unacknowledged (0 disables them).
//! Acknowledge records the owner and stops repeats. The first good scan closes the incident and
//! sends exactly one recovery, to the destinations that received the opening. A notify rule
//! changed while the incident is open takes effect at once: a destination it no longer names
//! gets no further repeats and no recovery, and a destination it adds is not told about the
//! incident already open, only about the next one. Every
//! notification carries a fresh [`probeward_model::EventId`]; the engine never emits the same
//! id twice, and delivery retries are the server's business.
//!
//! **Warning paging.** `Warning` is visible but does not page. If, and only if, at least one of
//! the sensor's notify rules has `on_warning`, a *warning-severity* incident opens after the
//! failure count of consecutive polls at `Warning` or worse, and it notifies only the opted-in
//! destinations. It closes with a recovery when health returns to `Up`. If the sensor goes on
//! to fail, the warning incident is closed without a recovery ([`CloseReason::Escalated`]) and
//! a down incident opens to all destinations. When a down incident recovers to `Warning`, a
//! warning incident may open straight away for opted-in destinations, because the sensor is
//! still in warning.
//!
//! # Push sensors
//!
//! A sensor with a [`PushConfig`] is never polled. Its sender reports by an inbound request, and
//! the runtime hands each report to [`Input::Pushed`]: the report *is* the poll result, and goes
//! through the same path as a finished poll (sample, limits, health, failure streak, suppression,
//! incident). The sensor's interval is the interval the sender is expected to report at.
//!
//! * **Silence.** One interval plus the sensor's grace after its last report (or after it was
//!   installed, resumed, or its probe reconnected) the sensor is silent. By default it only becomes
//!   `Unknown` / `Stale`, with the time of its last result, and nobody is paged. With
//!   `stale_is_failure` the silent interval is a failed poll (a timeout, recorded as a sample), and
//!   the next one is counted one interval later, so the failure count opens an incident after that
//!   many silent intervals in a row. A report ends it like a good poll.
//! * **Pause.** A report while the sensor is paused, or while its probe is not reporting, is kept as
//!   history only, like a replayed sample. Silence while paused counts for nothing; when the pause
//!   ends the sender gets a full window.
//! * **Dependencies.** A failing report is suppressed by a failing master check or dependency like
//!   any failure. A push sensor cannot itself be a master check or a dependency
//!   ([`ConfigError::PushNotPollable`]), because nothing can ask it for its state.
//! * **Restart.** The silence timer is not persisted: after a restart the sender gets a full window.
//!
//! # Derived sensors
//!
//! A sensor with a [`probeward_model::DerivedSpec`] (a combined sensor or a business process) is
//! never polled and never runs on a probe. The engine computes its result from the status and the
//! channel values of the sensors it reads ([`evaluate`], a pure function of the readings) and takes
//! it in like a poll result, so limits, the failure count, suppression, windows and incidents are
//! the ordinary machinery. It is evaluated on its own interval grid and straight away when the class
//! of one of its sources changes. A source that is unreadable (deleted, paused, stale, its probe not
//! reporting) counts as the sensor's `unknown_as` says; one that is only settling is left out; when
//! every source is unreadable the sensor becomes `Unknown` / [`UnknownReason::SourcesUnknown`] and
//! decides nothing. Derived sensors reading each other in a circle are refused by
//! [`validate_config`], and a derived sensor cannot be a master check or a dependency.
//!
//! # Dependencies and suppression
//!
//! A sensor depends on its device's master check (unless it is the master check), on every
//! sensor its device explicitly depends on, and on every sensor it explicitly depends on
//! itself. Groups never imply a dependency. Cycles are rejected by [`validate_config`].
//!
//! A dependency *blocks* when it has reached its own failure count of consecutive failing
//! polls (whether it then opened an incident, was itself suppressed, or is waiting on its own
//! dependency). The rules:
//!
//! * A failing sensor with a blocking dependency is **suppressed**: no incident, no page, and
//!   one timeline entry with the reason (for example "master check Ping on web1 is failing").
//!   Suppressed sensors **keep being polled** on their normal schedule, so history continues and
//!   a sensor that recovers on its own is seen to recover.
//! * **The dead-host race.** A sensor that reaches its failure count does not open an incident
//!   until every dependency has been polled *since the sensor's failing streak began* and found
//!   not failing. Until then it is "awaiting dependency" and the engine polls the dependency
//!   immediately (a [`PollReason::Verification`] poll that jumps the device queue). If the
//!   dependency fails too, it is polled again immediately until it either recovers or reaches
//!   its own count and blocks. So on a dead host, whichever sensor happens to be polled first,
//!   the master check is confirmed first and pages once; the siblings are suppressed under it.
//!   A sibling whose dependency is verified healthy pages normally: that is an independent
//!   failure. A dependency that is paused or whose probe is not reporting cannot be verified
//!   and does not hold a sensor back.
//! * When a dependency stops blocking (it recovered or was paused), each sensor suppressed by
//!   it is polled again promptly ([`PollReason::DependencyRecovered`]) with its failure count
//!   starting afresh; a persistent independent failure pages after its own confirmation count.
//! * An incident that was already open when its sensor became suppressed stays open but sends
//!   no repeats while suppressed; it still recovers normally.
//! * A simulated error does not make a sensor block its dependents.
//!
//! # Pause
//!
//! A paused sensor is not polled and sends nothing. Pausing abandons any running poll (a late
//! result is ignored) and resets the failure counters, so nothing from before the pause counts
//! afterwards. **An incident open at pause time stays open** and silent: no repeats and no
//! recovery merely because of the pause. When the pause ends (a timed pause expires, or the
//! configuration lifts it) the sensor's freshness becomes `Unknown` / `AwaitingPollAfterPause`
//! and it is polled immediately; health is decided by that poll. If it is good, an incident
//! still open recovers with one recovery; if it fails, the incident continues and its repeats
//! resume one repeat interval later.
//!
//! # Simulate Error
//!
//! [`Input::SimulateError`] opens a down incident for the sensor immediately (no confirmation
//! count, so the operator sees the result at once) through the normal incident path: the same
//! opening, repeat, acknowledge and recovery code and the same destinations, with the incident,
//! its notifications, state changes and timeline entries marked simulated.
//! [`Input::ClearSimulation`] recovers it with a simulated recovery and polls the sensor to
//! reconcile. Real polling continues during a simulation and keeps measured state current; if
//! a real failure is confirmed meanwhile, the simulation ends, the simulated incident closes
//! without a recovery ([`CloseReason::SupersededByRealFailure`]) and the real incident opens
//! and pages. Simulate Error is refused for a paused sensor, a sensor whose probe is not
//! reporting, or a sensor with a real incident open.
//!
//! # Scheduling
//!
//! Each sensor's offset within its interval is a fixed hash of its id ([`poll_offset_ms`]), so
//! it is stable across restarts and evenly spread. Regular polls fall on the grid
//! `offset + k * interval`. Every poll has a deadline of start plus timeout (the timeout is
//! clamped below the interval); a poll still running at its deadline is a failed poll with
//! [`probeward_model::FailureKind::Timeout`], its device slot is freed, and a late result for
//! it is ignored. Each device allows its configured number of concurrent polls; others wait in
//! a FIFO queue per device, with scan-now, verification and dependency-recovered polls at the
//! front. A regular slot that arrives while the previous regular poll is still running or
//! queued is skipped and counted as missed ([`Effect::IntervalMissed`]); a slot that arrives
//! while an extra poll (scan now, verification, catch-up) is running is covered by that poll
//! and not counted. Scan Now starts an extra poll immediately and leaves the grid untouched.
//!
//! **Overdue sensors** — new sensors, sensors restored after a restart whose slot passed during
//! the downtime, and sensors of a reconnected probe — are polled at their next regular slot if
//! it is within 30 seconds, otherwise once at `now + (offset mod 30 s)` and then on the grid.
//! A burst after a restart is therefore spread over 30 seconds rather than fired at once.
//!
//! The due-time queue is a binary heap with lazy invalidation, so [`Engine::next_wakeup`] is
//! O(1) and each timer costs O(log n); nothing scans every sensor per event.
//!
//! # Probes
//!
//! [`Input::ProbeDisconnected`] opens one probe incident (one notification to the probe's notify
//! rules), abandons the probe's running polls, makes its sensors `Unknown` /
//! `ProbeNotReporting` without touching their health, and starts no polls for them; sensor
//! incidents send no repeats meanwhile. [`Input::ProbeConnected`] recovers the probe incident,
//! resets the sensors' failure counters and polls them afresh (as overdue sensors), so current
//! state is reconciled from fresh scans. [`Input::ReplayedSample`] records buffered history
//! only; it never changes current state, never opens and never closes an incident.
//!
//! A remote probe's connection can drop for a moment without the probe being lost; the runtime
//! waits a grace period before it reports [`Input::ProbeDisconnected`]. Polls the engine starts
//! for such a probe in between cannot be carried out, and [`Input::PollAbandoned`] hands them
//! back: the poll is forgotten without a sample and without counting as a failure, so a short
//! gap in the connection is never mistaken for a failing target. If the gap lasts, the
//! staleness rule makes the sensor `Unknown` / `Stale`, and the probe incident follows.
//!
//! # Restart
//!
//! [`Engine::snapshot`] returns a versioned, serde-serialisable [`EngineState`]. Restoring it
//! keeps open incidents (never re-paged), acknowledgements, repeat timers (a repeat that fell
//! due during the downtime is sent once, straight away), failure counters, suppressions,
//! pauses and simulations. Sensors whose slot is still ahead keep it; overdue ones are spread
//! as above. Polls that were running at snapshot time are forgotten, not counted as failures.
//! State of sensors no longer in the configuration is dropped and their incidents closed
//! without a recovery page.
//!
//! # Schedules and maintenance windows
//!
//! The configuration carries schedules and windows as defined; the engine evaluates them itself
//! ([`calendar`], with the daylight saving rule) and arms a wake at every transition, so
//! [`Engine::next_wakeup`] covers them. Per sensor:
//!
//! * **Halted** — paused, outside its monitoring schedule, or in a window with `stop_polling`.
//!   Behaves like a pause: no polls, a running poll abandoned, failure counters reset, an open
//!   incident kept and silent, and a poll before health is decided when it lifts
//!   ([`UnknownReason::AwaitingPollAfterSchedule`], [`UnknownReason::AwaitingPollAfterMaintenance`]).
//! * **Quiet** — in any maintenance window. Polling and history go on, but no incident opens,
//!   repeats are held, and a recovery closes the incident without a notification. When the
//!   window ends, failure counters start afresh, so a persistent failure pages after its own
//!   count and never as a burst. A failing sensor in a window still blocks its dependents unless
//!   the window stops polling.
//! * **Notification schedules** — a notify rule's schedule holds its destination back: an
//!   opening while it is closed is not sent there, and if the incident is still open and
//!   unacknowledged when it opens, the destination is told once, marked delayed, with repeats
//!   counted from then. Repeats and recoveries while it is closed are not sent there.
//!
//! Calendars are recomputed from the configuration and `now` on start, so a restart needs no
//! stored transitions; the snapshot keeps only the per-sensor consequences, and snapshots from
//! before schedules existed load with them empty.
//!
//! # Configuration changes
//!
//! [`Engine::apply_config`] validates first and changes nothing on error. Existing sensors keep
//! their state; a changed interval moves the sensor onto its new grid; removed sensors' open
//! incidents are closed without a recovery ([`CloseReason::SensorRemoved`]) and a timeline entry
//! is written; pause changes take effect at once. Open incidents keep the destinations they
//! were opened with.

pub mod calendar;
mod config;
mod derived;
mod engine;
mod inherit;
mod schedule;
mod state;
mod types;

#[cfg(feature = "testkit")]
pub mod testkit;

pub use config::{
    ConfigError, DependencyKind, DeviceConfig, EngineConfig, GroupConfig, GroupParent, ProbeConfig,
    PushConfig, ScheduleConfig, SensorConfig, WindowConfig, validate_config,
};
pub use derived::{Evaluation, Reading, SourceState, UnreadableSource, evaluate};
pub use engine::{
    CAUSE_WINDOW, Engine, EngineError, RECENT_CHANGES_PER_DEVICE, STALE_AFTER_INTERVALS, SensorView,
};
pub use inherit::{EffectiveSettings, NodeRef, Source, Sourced, resolve_settings};
pub use schedule::poll_offset_ms;
pub use state::{EngineState, STATE_VERSION};
pub use types::*;
