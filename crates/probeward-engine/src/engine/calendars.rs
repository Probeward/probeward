//! Monitoring schedules, maintenance windows and notification schedules inside the engine.
//!
//! The engine evaluates calendars itself (see [`crate::calendar`]) and keeps, per calendar,
//! whether it is active now and when that next changes. A wake is armed at every change, so
//! [`Engine::next_wakeup`] always covers the next transition and a restart recomputes
//! everything from the configuration and the clock.

use super::{Engine, Owner, SensorRt, WakeKind};
use crate::calendar::{CalendarState, CompiledSchedule, CompiledWindow};
use crate::config::{GroupParent, ScheduleConfig, WindowConfig};
use crate::inherit::NodeRef;
use crate::schedule::{add_ms, duration_ms};
use crate::state::ScheduledDelivery;
use crate::types::*;
use probeward_model::{
    DestinationId, Freshness, IncidentId, MaintenanceWindowId, NotifyRule, ProbeId, ScheduleId,
    SensorId, Timestamp,
};
use std::collections::{BTreeMap, HashMap};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) enum CalKey {
    Schedule(ScheduleId),
    Window(MaintenanceWindowId),
}

#[derive(Default)]
pub(super) struct CalendarRt {
    schedules: HashMap<ScheduleId, (String, CompiledSchedule)>,
    windows: HashMap<MaintenanceWindowId, (WindowConfig, CompiledWindow)>,
    /// Window ids in configuration order, so overlapping windows resolve the same way every
    /// time.
    window_order: Vec<MaintenanceWindowId>,
    state: HashMap<CalKey, CalendarState>,
    /// Windows covering each sensor, through the sensor itself or any node above it.
    covering: HashMap<SensorId, Vec<MaintenanceWindowId>>,
}

impl CalendarRt {
    fn schedule_name(&self, id: ScheduleId) -> String {
        self.schedules
            .get(&id)
            .map(|(n, _)| n.clone())
            .unwrap_or_else(|| id.to_string())
    }
}

/// Destinations of a set of notify rules that have a notification schedule. The first rule
/// that names a destination decides its schedule.
pub(super) fn scheduled_destinations<'a>(
    rules: impl Iterator<Item = &'a NotifyRule>,
) -> Vec<(DestinationId, ScheduleId)> {
    let mut seen: Vec<DestinationId> = Vec::new();
    let mut out = Vec::new();
    for r in rules {
        if seen.contains(&r.destination) {
            continue;
        }
        seen.push(r.destination);
        if let Some(s) = r.schedule {
            out.push((r.destination, s));
        }
    }
    out
}

impl Engine {
    // ----- configuration -------------------------------------------------------------

    /// Compile the calendars of a new configuration and arm a wake at each one's next change.
    pub(super) fn install_calendars(
        &mut self,
        now: Timestamp,
        schedules: Vec<ScheduleConfig>,
        windows: Vec<WindowConfig>,
    ) {
        let mut rt = CalendarRt::default();
        for sc in schedules {
            // Validated before install; an invalid one is simply never in force.
            if let Ok(c) = CompiledSchedule::compile(&sc.spec) {
                rt.schedules.insert(sc.id, (sc.name, c));
            }
        }
        for w in windows {
            if let Ok(c) = CompiledWindow::compile(&w.timing, w.adjustment) {
                rt.window_order.push(w.id);
                rt.windows.insert(w.id, (w, c));
            }
        }
        self.cal = rt;
        let mut keys: Vec<CalKey> = self
            .cal
            .schedules
            .keys()
            .map(|k| CalKey::Schedule(*k))
            .chain(self.cal.windows.keys().map(|k| CalKey::Window(*k)))
            .collect();
        keys.sort();
        for k in keys {
            self.refresh_calendar(now, k);
        }
    }

    /// Which windows cover which sensors. Needs the tree installed.
    pub(super) fn index_coverage(&mut self) {
        let mut by_node: HashMap<NodeRef, Vec<MaintenanceWindowId>> = HashMap::new();
        for id in &self.cal.window_order {
            if let Some((w, _)) = self.cal.windows.get(id) {
                by_node.entry(w.node).or_default().push(*id);
            }
        }
        let mut covering = HashMap::new();
        if !by_node.is_empty() {
            for sid in &self.sensor_order {
                let Some(s) = self.sensors.get(sid) else {
                    continue;
                };
                let mut path = vec![NodeRef::Sensor(*sid), NodeRef::Device(s.cfg.device)];
                let mut group = self.devices.get(&s.cfg.device).and_then(|d| d.cfg.group);
                for _ in 0..=self.groups.len() {
                    let Some(g) = group.and_then(|g| self.groups.get(&g)) else {
                        break;
                    };
                    path.push(NodeRef::Group(g.id));
                    group = match g.parent {
                        GroupParent::Group(p) => Some(p),
                        GroupParent::Probe(_) => None,
                    };
                }
                path.push(NodeRef::Probe(s.probe));
                let ws: Vec<MaintenanceWindowId> = path
                    .iter()
                    .filter_map(|n| by_node.get(n))
                    .flatten()
                    .copied()
                    .collect();
                if !ws.is_empty() {
                    covering.insert(*sid, ws);
                }
            }
        }
        self.cal.covering = covering;
    }

    /// After install: bring every sensor's schedule and maintenance state in line with the
    /// calendars, re-arm scheduled repeats restored from a snapshot and deliver notifications
    /// whose schedule opened while the engine was not running.
    pub(super) fn sync_all_calendars(&mut self, now: Timestamp, out: &mut Vec<Effect>) {
        for id in self.sensor_order.clone() {
            self.sync_gates(now, id, out);
        }
        for id in self.sensor_order.clone() {
            let mut wakes = Vec::new();
            if let Some(s) = self.sensors.get_mut(&id) {
                let current = s.st.incident.as_ref().map(|i| i.id);
                s.st.scheduled.retain(|d| Some(d.incident) == current);
                for sd in &mut s.st.scheduled {
                    if let Some(at) = sd.next_repeat {
                        // A repeat that fell due during downtime is sent once, now.
                        let at = at.max(now);
                        sd.next_repeat = Some(at);
                        wakes.push((at, sd.schedule, sd.incident));
                    }
                }
            }
            for (at, sched, inc) in wakes {
                self.push_wake(at, WakeKind::ScheduledRepeat(id, inc, sched));
            }
            self.release_scheduled(now, id, out);
        }
        for p in self.probes.keys().copied().collect::<Vec<_>>() {
            let mut wakes = Vec::new();
            if let Some(rt) = self.probes.get_mut(&p) {
                for sd in &mut rt.scheduled {
                    if let Some(at) = sd.next_repeat {
                        let at = at.max(now);
                        sd.next_repeat = Some(at);
                        wakes.push((at, sd.schedule, sd.incident));
                    }
                }
            }
            for (at, sched, inc) in wakes {
                self.push_wake(at, WakeKind::ProbeScheduledRepeat(p, inc, sched));
            }
            // A window that ended while the engine was not running: the probe pages now.
            self.sync_probe_window(now, p, false, out);
            self.release_probe_scheduled(now, p, out);
        }
    }

    fn refresh_calendar(&mut self, now: Timestamp, key: CalKey) {
        let st = match key {
            CalKey::Schedule(id) => self.cal.schedules.get(&id).map(|(_, c)| c.state_at(now)),
            CalKey::Window(id) => self.cal.windows.get(&id).map(|(_, c)| c.state_at(now)),
        };
        let Some(st) = st else {
            self.cal.state.remove(&key);
            return;
        };
        if let Some(at) = st.next_change {
            self.push_wake(at, WakeKind::Calendar(key));
        }
        self.cal.state.insert(key, st);
    }

    pub(super) fn schedule_open(&self, id: ScheduleId) -> bool {
        // A schedule the configuration no longer has never holds anything back.
        self.cal
            .state
            .get(&CalKey::Schedule(id))
            .is_none_or(|s| s.active)
    }

    // ----- transitions ----------------------------------------------------------------

    pub(super) fn on_calendar(
        &mut self,
        now: Timestamp,
        key: CalKey,
        at: Timestamp,
        out: &mut Vec<Effect>,
    ) {
        if self.cal.state.get(&key).and_then(|s| s.next_change) != Some(at) {
            return;
        }
        self.refresh_calendar(now, key);
        match key {
            CalKey::Schedule(sched) => {
                for id in self.sensor_order.clone() {
                    let Some(s) = self.sensors.get(&id) else {
                        continue;
                    };
                    if s.cfg.monitoring_schedule == Some(sched) {
                        self.sync_gates(now, id, out);
                    }
                    let waiting = self.sensors.get(&id).is_some_and(|s| {
                        s.st.incident.is_some()
                            && s.st.scheduled.iter().any(|d| d.schedule == sched)
                    });
                    if waiting {
                        self.release_scheduled(now, id, out);
                    }
                }
                let probes: Vec<ProbeId> = self
                    .probes
                    .iter()
                    .filter(|(_, p)| p.scheduled.iter().any(|d| d.schedule == sched))
                    .map(|(id, _)| *id)
                    .collect();
                for p in probes {
                    self.release_probe_scheduled(now, p, out);
                }
            }
            CalKey::Window(w) => {
                if let Some((cfg, _)) = self.cal.windows.get(&w)
                    && let NodeRef::Probe(p) = cfg.node
                {
                    self.sync_probe_window(now, p, true, out);
                }
                let ids: Vec<SensorId> = self
                    .sensor_order
                    .iter()
                    .copied()
                    .filter(|id| self.cal.covering.get(id).is_some_and(|v| v.contains(&w)))
                    .collect();
                for id in ids {
                    self.sync_gates(now, id, out);
                }
            }
        }
    }

    /// Run calendar changes that are already due, so an input arriving at the same instant
    /// as a transition is judged under the new state.
    pub(super) fn calendar_catch_up(&mut self, now: Timestamp, out: &mut Vec<Effect>) {
        loop {
            let due = self
                .cal
                .state
                .iter()
                .filter_map(|(k, s)| s.next_change.filter(|t| *t <= now).map(|t| (t, *k)))
                .min();
            let Some((at, key)) = due else { return };
            self.on_calendar(now, key, at, out);
            self.flush(now, out);
        }
    }

    /// Paused, outside its monitoring schedule, or in a window that stops polling.
    pub(super) fn halted(s: &SensorRt) -> bool {
        s.st.paused.is_some()
            || s.st.outside_schedule.is_some()
            || s.st.maintenance.as_ref().is_some_and(|m| m.stop_polling)
    }

    /// In a maintenance window: nothing opens and nothing is notified.
    pub(super) fn quiet(s: &SensorRt) -> bool {
        s.st.maintenance.is_some()
    }

    fn desired_maintenance(&self, id: SensorId) -> Option<MaintenanceHandling> {
        let ws = self.cal.covering.get(&id)?;
        let mut best: Option<MaintenanceHandling> = None;
        let mut stop = false;
        for w in ws {
            let key = CalKey::Window(*w);
            let Some(st) = self.cal.state.get(&key).filter(|s| s.active) else {
                continue;
            };
            let Some((cfg, compiled)) = self.cal.windows.get(w) else {
                continue;
            };
            let Some(until) = st
                .next_change
                .or_else(|| compiled.current(self.now).map(|(_, e)| e))
            else {
                continue;
            };
            stop |= cfg.stop_polling;
            if best.as_ref().is_none_or(|b| until > b.until) {
                best = Some(MaintenanceHandling {
                    window: *w,
                    name: cfg.name.clone(),
                    until,
                    stop_polling: false,
                });
            }
        }
        best.map(|mut b| {
            b.stop_polling = stop;
            b
        })
    }

    pub(super) fn schedule_name(&self, id: ScheduleId) -> String {
        self.cal.schedule_name(id)
    }

    /// The window in force on the probe node itself, the one that ends last.
    pub(super) fn probe_quiet(&self, probe: ProbeId) -> Option<MaintenanceHandling> {
        let mut best: Option<MaintenanceHandling> = None;
        for w in &self.cal.window_order {
            let Some((cfg, compiled)) = self.cal.windows.get(w) else {
                continue;
            };
            if cfg.node != NodeRef::Probe(probe) {
                continue;
            }
            let Some(st) = self.cal.state.get(&CalKey::Window(*w)).filter(|s| s.active) else {
                continue;
            };
            let Some(until) = st
                .next_change
                .or_else(|| compiled.current(self.now).map(|(_, e)| e))
            else {
                continue;
            };
            if best.as_ref().is_none_or(|b| until > b.until) {
                best = Some(MaintenanceHandling {
                    window: *w,
                    name: cfg.name.clone(),
                    until,
                    stop_polling: cfg.stop_polling,
                });
            }
        }
        best
    }

    /// A window on a probe started or ended, or the engine started. Outside any window, a probe
    /// lost during one and still away pages now, once. When `window_ended`, an open probe
    /// incident's held repeats resume, counted from now.
    fn sync_probe_window(
        &mut self,
        now: Timestamp,
        probe: ProbeId,
        window_ended: bool,
        out: &mut Vec<Effect>,
    ) {
        if self.probe_quiet(probe).is_some() {
            return;
        }
        let Some(p) = self.probes.get_mut(&probe) else {
            return;
        };
        if p.connected {
            return;
        }
        let repeat_ms = duration_ms(p.cfg.repeat_interval);
        let Some(inc) = p.incident.as_mut() else {
            self.open_probe_incident(now, probe, out);
            return;
        };
        if window_ended && inc.acknowledged.is_none() && repeat_ms > 0 {
            let at = add_ms(now, repeat_ms);
            if inc.next_repeat.is_some_and(|r| r < at) {
                inc.next_repeat = Some(at);
                let id = inc.id;
                self.push_wake(at, WakeKind::Repeat(Owner::Probe(probe), id));
            }
        }
        self.release_probe_scheduled(now, probe, out);
    }

    /// Tell a probe incident's destinations that waited for their notification schedule, once,
    /// marked as delayed, with repeats counted from now.
    pub(super) fn release_probe_scheduled(
        &mut self,
        now: Timestamp,
        probe: ProbeId,
        out: &mut Vec<Effect>,
    ) {
        if self.probe_quiet(probe).is_some() {
            return;
        }
        let Some(p) = self.probes.get(&probe) else {
            return;
        };
        let Some(inc) = &p.incident else { return };
        if inc.acknowledged.is_some() {
            return;
        }
        let inc_id = inc.id;
        let mut groups: BTreeMap<ScheduleId, Vec<DestinationId>> = BTreeMap::new();
        for sd in &p.scheduled {
            if sd.incident == inc_id && sd.told_at.is_none() && self.schedule_open(sd.schedule) {
                groups.entry(sd.schedule).or_default().push(sd.destination);
            }
        }
        if groups.is_empty() {
            return;
        }
        let repeat_ms = duration_ms(p.cfg.repeat_interval);
        let next = (repeat_ms > 0).then(|| add_ms(now, repeat_ms));
        let Some(p) = self.probes.get_mut(&probe) else {
            return;
        };
        for sd in &mut p.scheduled {
            if sd.incident == inc_id && groups.contains_key(&sd.schedule) && sd.told_at.is_none() {
                sd.told_at = Some(now);
                sd.delayed = true;
                sd.repeats_sent = 0;
                sd.next_repeat = next;
            }
        }
        let Some(snapshot) = p.incident.clone() else {
            return;
        };
        for (sched, dests) in groups {
            if let Some(at) = next {
                self.push_wake(at, WakeKind::ProbeScheduledRepeat(probe, inc_id, sched));
            }
            out.push(self.probe_timeline(
                now,
                probe,
                TimelineKind::DelayedNotificationSent {
                    destinations: dests.clone(),
                    schedule: sched,
                    name: self.cal.schedule_name(sched),
                },
            ));
            self.notify_to(now, &snapshot, EventKind::Opened, dests, true, None, out);
        }
    }

    /// The own repeat cadence of a probe incident's destinations that were told late.
    pub(super) fn on_probe_scheduled_repeat(
        &mut self,
        now: Timestamp,
        probe: ProbeId,
        inc_id: IncidentId,
        sched: ScheduleId,
        at: Timestamp,
        out: &mut Vec<Effect>,
    ) {
        let hold = self.probe_quiet(probe).is_some() || !self.schedule_open(sched);
        let Some(p) = self.probes.get_mut(&probe) else {
            return;
        };
        let interval_ms = duration_ms(p.cfg.repeat_interval);
        let Some(inc) = p.incident.as_ref() else {
            return;
        };
        if inc.id != inc_id || inc.acknowledged.is_some() || interval_ms <= 0 {
            return;
        }
        let mut next = add_ms(at, interval_ms);
        if next <= now {
            next = add_ms(now, interval_ms);
        }
        let mut dests = Vec::new();
        let mut number = 0;
        let mut armed = false;
        for sd in &mut p.scheduled {
            if sd.incident != inc_id
                || sd.schedule != sched
                || !sd.delayed
                || sd.next_repeat != Some(at)
            {
                continue;
            }
            sd.next_repeat = Some(next);
            armed = true;
            if !hold {
                sd.repeats_sent += 1;
                number = number.max(sd.repeats_sent);
                dests.push(sd.destination);
            }
        }
        if !armed {
            return;
        }
        let Some(snapshot) = p.incident.clone() else {
            return;
        };
        self.push_wake(next, WakeKind::ProbeScheduledRepeat(probe, inc_id, sched));
        if !dests.is_empty() {
            self.notify_to(
                now,
                &snapshot,
                EventKind::Repeated,
                dests,
                false,
                Some(number),
                out,
            );
        }
    }

    fn desired_outside(&self, s: &SensorRt) -> Option<OutsideScheduleHandling> {
        let sched = s.cfg.monitoring_schedule?;
        let st = self.cal.state.get(&CalKey::Schedule(sched))?;
        (!st.active).then(|| OutsideScheduleHandling {
            schedule: sched,
            name: self.cal.schedule_name(sched),
            until: st.next_change,
        })
    }

    /// Bring one sensor's schedule and maintenance state in line with the calendars.
    pub(super) fn sync_gates(&mut self, now: Timestamp, id: SensorId, out: &mut Vec<Effect>) {
        let Some(s) = self.sensors.get(&id) else {
            return;
        };
        let want_out = self.desired_outside(s);
        let want_maint = self.desired_maintenance(id);
        if s.st.outside_schedule == want_out && s.st.maintenance == want_maint {
            return;
        }
        let was_halted = Self::halted(s);
        let was_quiet = Self::quiet(s);
        let was_blocking = self.blocks(id);
        let prev_out = s.st.outside_schedule.clone();
        let prev_maint = s.st.maintenance.clone();
        self.touch(id);
        if let Some(s) = self.sensors.get_mut(&id) {
            s.st.outside_schedule = want_out.clone();
            s.st.maintenance = want_maint.clone();
        }
        match (&prev_out, &want_out) {
            (None, Some(o)) => out.push(self.timeline(
                now,
                id,
                TimelineKind::ScheduleClosed {
                    schedule: o.schedule,
                    name: o.name.clone(),
                    until: o.until,
                },
            )),
            (Some(o), None) => out.push(self.timeline(
                now,
                id,
                TimelineKind::ScheduleOpened {
                    schedule: o.schedule,
                    name: o.name.clone(),
                },
            )),
            _ => {}
        }
        match (&prev_maint, &want_maint) {
            (None, Some(m)) => out.push(self.timeline(
                now,
                id,
                TimelineKind::MaintenanceStarted {
                    window: m.window,
                    name: m.name.clone(),
                    until: m.until,
                    stop_polling: m.stop_polling,
                },
            )),
            (Some(a), Some(b)) if a.window != b.window || a.stop_polling != b.stop_polling => out
                .push(self.timeline(
                    now,
                    id,
                    TimelineKind::MaintenanceStarted {
                        window: b.window,
                        name: b.name.clone(),
                        until: b.until,
                        stop_polling: b.stop_polling,
                    },
                )),
            (Some(m), None) => out.push(self.timeline(
                now,
                id,
                TimelineKind::MaintenanceEnded {
                    window: m.window,
                    name: m.name.clone(),
                },
            )),
            _ => {}
        }
        let Some(s) = self.sensors.get(&id) else {
            return;
        };
        let now_halted = Self::halted(s);
        let now_quiet = Self::quiet(s);
        if !was_halted && now_halted {
            self.halt(now, id, out);
            if was_blocking {
                self.queue_dependents(id);
            }
        }
        if !was_quiet && now_quiet {
            self.clear_anomalies(now, id, "maintenance", |_| true, out);
            self.set_awaiting(now, id, None, out);
        }
        if was_quiet && !now_quiet {
            // A failure that persists after the window pages after its own failure count,
            // counted from the end of the window, never as a burst.
            if let Some(s) = self.sensors.get_mut(&id) {
                s.st.fail_streak = 0;
                s.st.streak_started = None;
                s.st.warn_streak = 0;
            }
        }
        let lifted = was_halted && !now_halted;
        let maintenance_over = was_quiet && !now_quiet && !now_halted;
        if lifted || maintenance_over {
            let schedule_opened = prev_out.is_some() && want_out.is_none();
            let (reason, poll_reason) = if schedule_opened {
                (
                    UnknownReason::AwaitingPollAfterSchedule,
                    PollReason::ScheduleOpened,
                )
            } else {
                (
                    UnknownReason::AwaitingPollAfterMaintenance,
                    PollReason::MaintenanceEnded,
                )
            };
            self.resume(now, id, lifted.then_some(reason), poll_reason, out);
        }
        if was_quiet && !now_quiet && !now_halted {
            self.open_held_simulation(now, id, out);
        }
    }

    /// Polling stops: as at the start of a pause.
    fn halt(&mut self, now: Timestamp, id: SensorId, out: &mut Vec<Effect>) {
        self.cancel_poll(now, id, out);
        if let Some(s) = self.sensors.get_mut(&id) {
            // Failures before the stop do not count towards anything after it.
            s.st.fail_streak = 0;
            s.st.streak_started = None;
            s.st.outage_started = None;
            s.st.warn_streak = 0;
            s.st.awaiting = None;
            s.st.suppressed_by = None;
        }
    }

    /// Polling or paging resumes: poll before deciding health, as when a timed pause ends.
    fn resume(
        &mut self,
        now: Timestamp,
        id: SensorId,
        unknown: Option<UnknownReason>,
        poll_reason: PollReason,
        out: &mut Vec<Effect>,
    ) {
        let mut wakes = Vec::new();
        // A probe that is away decides why the sensor is unknown, whatever the calendar did.
        let probe_away = self.sensors.get(&id).is_some_and(|s| !self.probe_ok(s));
        let unknown = match (unknown, probe_away) {
            (Some(_), true) => self
                .sensors
                .get(&id)
                .map(|s| UnknownReason::ProbeNotReporting { probe: s.probe }),
            (u, _) => u,
        };
        if let Some(s) = self.sensors.get_mut(&id) {
            if let Some(r) = unknown
                && s.st.last_result.is_some()
            {
                s.st.freshness = Freshness::Unknown;
                s.st.unknown_reason = Some(r);
            }
            let repeat_ms = duration_ms(s.cfg.repeat_interval);
            if let Some(inc) = s.st.incident.as_mut()
                && inc.acknowledged.is_none()
                && repeat_ms > 0
            {
                let at = add_ms(now, repeat_ms);
                inc.next_repeat = Some(at);
                let inc_id = inc.id;
                wakes.push((at, WakeKind::Repeat(Owner::Sensor(id), inc_id)));
                for sd in &mut s.st.scheduled {
                    if sd.incident == inc_id && sd.delayed && sd.next_repeat.is_some() {
                        sd.next_repeat = Some(at);
                        wakes.push((at, WakeKind::ScheduledRepeat(id, inc_id, sd.schedule)));
                    }
                }
            }
            if unknown.is_some() && s.cfg.push.is_some() {
                // Nothing is polled after a stop: the sender gets a full window to report.
                s.push_anchor = now;
                s.stale_check = None;
            }
        }
        wakes.dedup();
        for (at, k) in wakes {
            self.push_wake(at, k);
        }
        self.arm_stale(id);
        self.request_poll(now, id, poll_reason, out);
        self.release_scheduled(now, id, out);
    }

    /// A simulation started during a window opens its simulated incident once the window is
    /// over, so the paging path it tests is still exercised.
    fn open_held_simulation(&mut self, now: Timestamp, id: SensorId, out: &mut Vec<Effect>) {
        let Some(s) = self.sensors.get(&id) else {
            return;
        };
        if s.st.simulation.is_some() && s.st.incident.is_none() && self.active(s) {
            self.open_sensor_incident(now, id, Severity::Down, true, out);
        }
    }

    // ----- notification schedules -----------------------------------------------------

    /// Prepare an opening incident's scheduled destinations: those whose schedule is open
    /// are told now, the others wait. Returns the waiting ones grouped by schedule.
    pub(super) fn plan_scheduled(
        &self,
        now: Timestamp,
        incident: IncidentId,
        rules: &[NotifyRule],
        destinations: &[DestinationId],
    ) -> (
        Vec<ScheduledDelivery>,
        BTreeMap<ScheduleId, Vec<DestinationId>>,
    ) {
        let mut v = Vec::new();
        let mut waiting: BTreeMap<ScheduleId, Vec<DestinationId>> = BTreeMap::new();
        for (dest, sched) in scheduled_destinations(rules.iter()) {
            if !destinations.contains(&dest) {
                continue;
            }
            let open = self.schedule_open(sched);
            if !open {
                waiting.entry(sched).or_default().push(dest);
            }
            v.push(ScheduledDelivery {
                incident,
                destination: dest,
                schedule: sched,
                told_at: open.then_some(now),
                delayed: false,
                repeats_sent: 0,
                next_repeat: None,
            });
        }
        (v, waiting)
    }

    pub(super) fn held_entries(
        &self,
        now: Timestamp,
        id: SensorId,
        waiting: BTreeMap<ScheduleId, Vec<DestinationId>>,
        out: &mut Vec<Effect>,
    ) {
        for (sched, destinations) in waiting {
            out.push(self.timeline(
                now,
                id,
                TimelineKind::NotificationHeld {
                    destinations,
                    schedule: sched,
                    name: self.cal.schedule_name(sched),
                },
            ));
        }
    }

    /// Who an incident's event goes to now.
    pub(super) fn recipients(&self, inc: &Incident, kind: EventKind) -> Vec<DestinationId> {
        let scheduled: &[ScheduledDelivery] = match inc.subject {
            IncidentSubject::Sensor { sensor, .. } => self
                .sensors
                .get(&sensor)
                .map(|s| s.st.scheduled.as_slice())
                .unwrap_or(&[]),
            IncidentSubject::Probe { probe } => self
                .probes
                .get(&probe)
                .map(|p| p.scheduled.as_slice())
                .unwrap_or(&[]),
        };
        inc.destinations
            .iter()
            .copied()
            .filter(|d| {
                match scheduled
                    .iter()
                    .find(|x| x.incident == inc.id && x.destination == *d)
                {
                    None => true,
                    Some(sd) => match kind {
                        EventKind::Opened => sd.told_at.is_some() && !sd.delayed,
                        EventKind::Repeated => {
                            sd.told_at.is_some() && !sd.delayed && self.schedule_open(sd.schedule)
                        }
                        EventKind::Recovered => {
                            sd.told_at.is_some() && self.schedule_open(sd.schedule)
                        }
                    },
                }
            })
            .collect()
    }

    /// Nothing may reach this sensor's destinations right now.
    fn delivery_held(&self, s: &SensorRt) -> bool {
        Self::halted(s) || Self::quiet(s) || !self.probe_ok(s) || s.st.suppressed_by.is_some()
    }

    /// Tell destinations that were waiting for their notification schedule, now that it is
    /// open: once, marked as delayed, with repeats counted from now.
    pub(super) fn release_scheduled(
        &mut self,
        now: Timestamp,
        id: SensorId,
        out: &mut Vec<Effect>,
    ) {
        let Some(s) = self.sensors.get(&id) else {
            return;
        };
        if self.delivery_held(s) {
            return;
        }
        let Some(inc) = &s.st.incident else { return };
        if inc.acknowledged.is_some() {
            return;
        }
        let inc_id = inc.id;
        let mut groups: BTreeMap<ScheduleId, Vec<DestinationId>> = BTreeMap::new();
        for sd in &s.st.scheduled {
            if sd.incident == inc_id && sd.told_at.is_none() && self.schedule_open(sd.schedule) {
                groups.entry(sd.schedule).or_default().push(sd.destination);
            }
        }
        if groups.is_empty() {
            return;
        }
        let repeat_ms = duration_ms(s.cfg.repeat_interval);
        let next = (repeat_ms > 0).then(|| add_ms(now, repeat_ms));
        let Some(s) = self.sensors.get_mut(&id) else {
            return;
        };
        for sd in &mut s.st.scheduled {
            if sd.incident == inc_id && groups.contains_key(&sd.schedule) && sd.told_at.is_none() {
                sd.told_at = Some(now);
                sd.delayed = true;
                sd.repeats_sent = 0;
                sd.next_repeat = next;
            }
        }
        let Some(snapshot) = s.st.incident.clone() else {
            return;
        };
        for (sched, dests) in groups {
            if let Some(at) = next {
                self.push_wake(at, WakeKind::ScheduledRepeat(id, snapshot.id, sched));
            }
            out.push(self.timeline(
                now,
                id,
                TimelineKind::DelayedNotificationSent {
                    destinations: dests.clone(),
                    schedule: sched,
                    name: self.cal.schedule_name(sched),
                },
            ));
            self.notify_to(now, &snapshot, EventKind::Opened, dests, true, None, out);
        }
    }

    /// The own repeat cadence of destinations that were told late.
    pub(super) fn on_scheduled_repeat(
        &mut self,
        now: Timestamp,
        id: SensorId,
        inc_id: IncidentId,
        sched: ScheduleId,
        at: Timestamp,
        out: &mut Vec<Effect>,
    ) {
        let Some(s) = self.sensors.get(&id) else {
            return;
        };
        let hold = self.delivery_held(s) || !self.schedule_open(sched);
        let interval_ms = duration_ms(s.cfg.repeat_interval);
        let Some(s) = self.sensors.get_mut(&id) else {
            return;
        };
        let Some(inc) = s.st.incident.as_ref() else {
            return;
        };
        if inc.id != inc_id || inc.acknowledged.is_some() {
            return;
        }
        let mut next = add_ms(at, interval_ms);
        if next <= now {
            next = add_ms(now, interval_ms);
        }
        let mut dests = Vec::new();
        let mut number = 0;
        for sd in &mut s.st.scheduled {
            if sd.incident != inc_id
                || sd.schedule != sched
                || !sd.delayed
                || sd.next_repeat != Some(at)
            {
                continue;
            }
            if interval_ms <= 0 {
                sd.next_repeat = None;
                continue;
            }
            sd.next_repeat = Some(next);
            if !hold {
                sd.repeats_sent += 1;
                number = number.max(sd.repeats_sent);
                dests.push(sd.destination);
            }
        }
        if interval_ms <= 0 || s.st.scheduled.iter().all(|sd| sd.next_repeat != Some(next)) {
            return;
        }
        let Some(snapshot) = s.st.incident.clone() else {
            return;
        };
        self.push_wake(next, WakeKind::ScheduledRepeat(id, inc_id, sched));
        if !dests.is_empty() {
            self.notify_to(
                now,
                &snapshot,
                EventKind::Repeated,
                dests,
                false,
                Some(number),
                out,
            );
        }
    }

    /// Recovery inside a maintenance window: close without a recovery notification.
    pub(super) fn quiet_recovery_entry(&self, now: Timestamp, id: SensorId) -> Option<Effect> {
        let m = self.sensors.get(&id)?.st.maintenance.clone()?;
        Some(self.timeline(
            now,
            id,
            TimelineKind::RecoveredInMaintenance {
                window: m.window,
                name: m.name,
            },
        ))
    }
}
