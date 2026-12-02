//! Anomaly baselines: the job that learns the usual range of every watched channel, and the
//! feed that hands the engine the band of the current 5-minute slot.
//!
//! Which channels are watched comes from the resolved configuration (`SensorConfig.anomaly`:
//! the catalogue's defaults overlaid with the sensor's own settings, channels that are `off`
//! left out). What is learnt, and how, is in `probeward_store::baselines`; the rules are in
//! `docs/anomaly-detection.md`.
//!
//! Every moment comes from the injected clock, so tests move time instead of waiting.

use super::bundle::Bundle;
use super::engine_loop::Command;
use super::health::LoopHealth;
use crate::state::AppState;
use chrono::{DateTime, Duration, Utc};
use probeward_engine::calendar::CompiledWindow;
use probeward_engine::{EngineConfig, GroupParent, Input, NodeRef};
use probeward_model::{
    AnomalySettings, BandState, ChannelKey, DeviceId, GroupId, SensorId, Timestamp,
};
use probeward_store::baselines::compute::{bucket_start, compute, window_start};
use probeward_store::baselines::{BaselineMark, SensorMark, load_buckets};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio::sync::{mpsc, oneshot, watch};

/// How often the job looks for work: a changed setting is picked up within this long (plus the
/// moment the configuration takes to reload).
pub const TICK: Duration = Duration::seconds(30);
/// Channels learnt in one tick. A first start with thousands of watched channels spreads the
/// reads (16 128 rows each) over several ticks instead of one burst.
pub const MAX_PER_TICK: usize = 25;
const DAY_SECS: i64 = 86_400;
/// Safety bound on the steps taken through one window's calendar.
const MAX_CALENDAR_STEPS: usize = 10_000;

/// A channel that is watched: it has anomaly settings that are not `off`.
#[derive(Clone, Debug, PartialEq)]
pub struct Watched {
    pub sensor: SensorId,
    pub channel: ChannelKey,
    pub settings: AnomalySettings,
}

/// The watched channels of a configuration, in a stable order.
pub fn watched(config: &EngineConfig) -> Vec<Watched> {
    let mut out: Vec<Watched> = config
        .sensors
        .iter()
        .flat_map(|s| {
            s.anomaly
                .iter()
                .filter(|(_, a)| !a.is_off())
                .map(|(k, a)| Watched {
                    sensor: s.id,
                    channel: k.clone(),
                    settings: *a,
                })
        })
        .collect();
    out.sort_by(|a, b| (a.sensor.0, &a.channel).cmp(&(b.sensor.0, &b.channel)));
    out
}

/// Where in the day a sensor's daily recomputation falls, in seconds after UTC midnight. It is
/// spread by sensor id so that the work does not arrive all at once.
pub fn daily_offset(sensor: SensorId) -> i64 {
    (sensor.0.as_u128() % DAY_SECS as u128) as i64
}

/// The latest moment at or before `now` at which the sensor's daily recomputation is due.
pub fn last_scheduled(sensor: SensorId, now: Timestamp) -> Timestamp {
    let offset = daily_offset(sensor);
    let day = now.timestamp().div_euclid(DAY_SECS) * DAY_SECS;
    let today = day + offset;
    let at = if today <= now.timestamp() {
        today
    } else {
        today - DAY_SECS
    };
    DateTime::from_timestamp(at, 0).unwrap_or(DateTime::<Utc>::MIN_UTC)
}

/// Why a channel is being recomputed. Changes come before the daily upkeep.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reason {
    NoRow,
    Changed,
    Daily,
}

/// Whether a watched channel needs learning now, and why.
///
/// `used` is the settings the channel was last learnt with by this process. When the process
/// does not know (it has just started), an edit of the sensor after the row was computed counts
/// as a change instead.
pub fn due(
    w: &Watched,
    row: Option<&BaselineMark>,
    sensor: Option<&SensorMark>,
    used: Option<&AnomalySettings>,
    now: Timestamp,
) -> Option<Reason> {
    let Some(row) = row else {
        return Some(Reason::NoRow);
    };
    let computed = row.computed_at;
    let rebaselined = sensor
        .and_then(|s| s.rebaseline_at)
        .is_some_and(|r| r > computed);
    let changed = match used {
        Some(u) => u != &w.settings,
        None => sensor.is_some_and(|s| s.updated_at > computed),
    };
    if rebaselined || changed {
        Some(Reason::Changed)
    } else if last_scheduled(w.sensor, now) > computed {
        Some(Reason::Daily)
    } else {
        None
    }
}

/// The nodes a sensor sits under, nearest first, as maintenance windows attach to them.
struct Paths<'a> {
    devices: HashMap<DeviceId, (&'a probeward_engine::DeviceConfig, Option<GroupId>)>,
    groups: HashMap<GroupId, &'a probeward_engine::GroupConfig>,
    sensor_device: HashMap<SensorId, DeviceId>,
}

impl<'a> Paths<'a> {
    fn new(config: &'a EngineConfig) -> Self {
        Paths {
            devices: config
                .devices
                .iter()
                .map(|d| (d.id, (d, d.group)))
                .collect(),
            groups: config.groups.iter().map(|g| (g.id, g)).collect(),
            sensor_device: config.sensors.iter().map(|s| (s.id, s.device)).collect(),
        }
    }

    fn of(&self, sensor: SensorId) -> Vec<NodeRef> {
        let mut path = vec![NodeRef::Sensor(sensor)];
        let Some(device) = self
            .sensor_device
            .get(&sensor)
            .and_then(|d| self.devices.get(d))
        else {
            return path;
        };
        path.push(NodeRef::Device(device.0.id));
        let mut group = device.1;
        // A cycle cannot be saved, but a bound costs nothing.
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
        path.push(NodeRef::Probe(device.0.probe));
        path
    }
}

/// The spans in `[from, to)` in which a maintenance window that applies to the sensor was in
/// force, from the windows as they are configured now.
///
/// A window applies to its node and everything below it. Windows come from the store, so a
/// one-off window that has ended still counts. Windows that were deleted or edited since are
/// not known, and neither is an early end or extension of an occurrence that is no longer the
/// latest: the store keeps no history of windows. Whatever such a window did to a
/// bucket is not removed from the learning input.
fn maintenance_spans(
    windows: &[probeward_store::MaintenanceWindow],
    paths: &Paths<'_>,
    sensor: SensorId,
    from: Timestamp,
    to: Timestamp,
) -> Vec<(Timestamp, Timestamp)> {
    let path: HashSet<NodeRef> = paths.of(sensor).into_iter().collect();
    let mut out = Vec::new();
    for w in windows
        .iter()
        .filter(|w| path.contains(&engine_node(w.node)))
    {
        let Ok(window) = CompiledWindow::compile(&w.timing, w.adjustment) else {
            continue;
        };
        let mut t = from;
        for _ in 0..MAX_CALENDAR_STEPS {
            if t >= to {
                break;
            }
            let state = window.state_at(t);
            let end = state.next_change.filter(|n| *n > t).unwrap_or(to).min(to);
            if state.active {
                out.push((t, end));
            }
            t = end;
        }
    }
    out
}

fn engine_node(n: probeward_store::NodeRef) -> NodeRef {
    match n {
        probeward_store::NodeRef::Probe(i) => NodeRef::Probe(i),
        probeward_store::NodeRef::Group(i) => NodeRef::Group(i),
        probeward_store::NodeRef::Device(i) => NodeRef::Device(i),
        probeward_store::NodeRef::Sensor(i) => NodeRef::Sensor(i),
    }
}

/// What one pass did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PassReport {
    pub recomputed: usize,
    pub deleted: u64,
    /// Due channels left for the next tick.
    pub deferred: usize,
    pub errors: Vec<String>,
}

/// The job: it remembers what each channel was last learnt with in this process.
pub struct BaselineJob {
    state: AppState,
    /// What each channel was last learnt with by this process.
    used: HashMap<(SensorId, ChannelKey), AnomalySettings>,
}

impl BaselineJob {
    pub fn new(state: AppState) -> Self {
        BaselineJob {
            state,
            used: HashMap::new(),
        }
    }

    /// One pass at `now`: learn what is due (at most [`MAX_PER_TICK`] channels) and delete the
    /// rows of channels that are no longer watched.
    pub async fn pass(&mut self, config: &EngineConfig, now: Timestamp) -> PassReport {
        let mut report = PassReport::default();
        let repo = self.state.store.baselines();
        let watched = watched(config);
        let keys: Vec<(SensorId, ChannelKey)> = watched
            .iter()
            .map(|w| (w.sensor, w.channel.clone()))
            .collect();
        match repo.retain_only(&keys).await {
            Ok(n) => report.deleted = n,
            Err(e) => report.errors.push(format!("deleting old baselines: {e}")),
        }
        let keep: HashSet<&(SensorId, ChannelKey)> = keys.iter().collect();
        self.used.retain(|k, _| keep.contains(k));
        if watched.is_empty() {
            return report;
        }
        let rows: HashMap<(SensorId, ChannelKey), BaselineMark> = match repo.marks().await {
            Ok(m) => m
                .into_iter()
                .map(|m| ((m.sensor, m.channel.clone()), m))
                .collect(),
            Err(e) => {
                report.errors.push(format!("reading baselines: {e}"));
                return report;
            }
        };
        let sensors: Vec<SensorId> = {
            let mut s: Vec<SensorId> = watched.iter().map(|w| w.sensor).collect();
            s.dedup();
            s
        };
        let marks = match repo.sensor_marks(&sensors).await {
            Ok(m) => m,
            Err(e) => {
                report.errors.push(format!("reading sensors: {e}"));
                return report;
            }
        };

        let mut due_now: Vec<(Reason, &Watched)> = watched
            .iter()
            .filter(|w| marks.contains_key(&w.sensor))
            .filter_map(|w| {
                let key = (w.sensor, w.channel.clone());
                due(
                    w,
                    rows.get(&key),
                    marks.get(&w.sensor),
                    self.used.get(&key),
                    now,
                )
                .map(|r| (r, w))
            })
            .collect();
        due_now.sort_by_key(|(r, _)| *r);
        report.deferred = due_now.len().saturating_sub(MAX_PER_TICK);
        let paths = Paths::new(config);
        // From the store, not from the resolved configuration: that leaves out one-off windows
        // that have ended, which still shaped the history being learnt.
        let windows = match self.state.store.maintenance_windows().list().await {
            Ok(w) => w,
            Err(e) => {
                report
                    .errors
                    .push(format!("reading maintenance windows: {e}"));
                return report;
            }
        };
        for (_, w) in due_now.into_iter().take(MAX_PER_TICK) {
            let rebaseline_at = marks.get(&w.sensor).and_then(|m| m.rebaseline_at);
            match self.learn(&windows, &paths, w, rebaseline_at, now).await {
                Ok(()) => report.recomputed += 1,
                Err(e) => {
                    tracing::warn!(sensor = %w.sensor.0, channel = %w.channel, error = %e, "learning a baseline failed");
                    report.errors.push(format!("{}: {e}", w.channel));
                }
            }
        }
        report
    }

    async fn learn(
        &mut self,
        windows: &[probeward_store::MaintenanceWindow],
        paths: &Paths<'_>,
        w: &Watched,
        rebaseline_at: Option<Timestamp>,
        now: Timestamp,
    ) -> Result<(), probeward_store::Error> {
        let buckets = load_buckets(&self.state.metrics, w.sensor, &w.channel, now).await?;
        let excluded = maintenance_spans(
            windows,
            paths,
            w.sensor,
            window_start(now),
            bucket_start(now),
        );
        let baseline = compute(&buckets, &excluded, now, rebaseline_at, &w.settings);
        self.state
            .store
            .baselines()
            .put(w.sensor, &w.channel, &baseline, now)
            .await?;
        self.used.insert((w.sensor, w.channel.clone()), w.settings);
        Ok(())
    }
}

/// The bands of the slot `now` falls in, for the watched channels of `config`.
pub async fn bands_at(
    state: &AppState,
    config: &EngineConfig,
    now: Timestamp,
) -> Result<Vec<(SensorId, ChannelKey, BandState)>, probeward_store::Error> {
    let slot = probeward_store::baselines::compute::slot_of(now);
    let watched: HashSet<(SensorId, ChannelKey)> = watched(config)
        .into_iter()
        .map(|w| (w.sensor, w.channel))
        .collect();
    Ok(state
        .store
        .baselines()
        .at_slot(slot)
        .await?
        .into_iter()
        .filter(|b| watched.contains(&(b.sensor, b.channel.clone())))
        .map(|b| (b.sensor, b.channel, b.state))
        .collect())
}

/// Run the job until `stop`: a pass and a feed to the engine at start, then at every tick and
/// at every 5-minute slot boundary.
pub async fn run(
    state: AppState,
    mut bundle: watch::Receiver<Arc<Bundle>>,
    commands: mpsc::Sender<Command>,
    health: Arc<LoopHealth>,
    mut stop: watch::Receiver<bool>,
) {
    let clock = state.clock.clone();
    let mut job = BaselineJob::new(state.clone());
    let mut fed_slot: Option<Timestamp> = None;
    let mut fed_revision: Option<i64> = None;
    let mut fed_any = false;
    loop {
        let now = clock.now();
        let config = bundle.borrow().clone();
        let report = job.pass(&config.config, now).await;
        for e in &report.errors {
            tracing::warn!(error = %e, "anomaly baseline pass");
        }
        let slot = bucket_start(now);
        let changed = report.recomputed > 0 || report.deleted > 0;
        if changed || fed_slot != Some(slot) || fed_revision != Some(config.revision) {
            match bands_at(&state, &config.config, now).await {
                Ok(bands) if !bands.is_empty() || fed_any => {
                    let count = bands.len() as u64;
                    let (reply, answer) = oneshot::channel();
                    let sent = commands
                        .send(Command::Control {
                            input: Input::Bands {
                                slot_start: slot,
                                bands,
                            },
                            reply,
                        })
                        .await
                        .is_ok();
                    if sent && answer.await.is_ok() {
                        fed_any = count > 0;
                        fed_slot = Some(slot);
                        fed_revision = Some(config.revision);
                        health
                            .bands_slot_ms
                            .store(slot.timestamp_millis(), Ordering::Relaxed);
                        health.bands_count.store(count, Ordering::Relaxed);
                        health.bands_sent.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Ok(_) => {
                    fed_slot = Some(slot);
                    fed_revision = Some(config.revision);
                }
                Err(e) => tracing::warn!(error = %e, "reading the bands of the slot"),
            }
        }
        // Up to the next slot boundary, but no longer than a tick: a changed setting is learnt
        // within a minute.
        let next_slot = slot + Duration::seconds(probeward_store::baselines::compute::BUCKET_SECS);
        let wake = (now + TICK).min(next_slot);
        tokio::select! {
            _ = stop.changed() => return,
            // A new configuration may watch other channels or other settings.
            r = bundle.changed() => if r.is_err() { return },
            () = clock.sleep_until(wake) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use probeward_model::AnomalyDirection;

    fn at(h: u32, m: u32) -> Timestamp {
        Utc.with_ymd_and_hms(2026, 12, 2, h, m, 0).unwrap()
    }

    fn watched_one(sensor: SensorId) -> Watched {
        Watched {
            sensor,
            channel: ChannelKey::new("in_bps"),
            settings: AnomalySettings {
                direction: AnomalyDirection::Both,
                ..AnomalySettings::default()
            },
        }
    }

    fn mark(sensor: SensorId, computed_at: Timestamp) -> BaselineMark {
        BaselineMark {
            sensor,
            channel: ChannelKey::new("in_bps"),
            computed_at,
        }
    }

    #[test]
    fn the_daily_moment_is_once_a_day_and_differs_by_sensor() {
        let a = SensorId::new();
        let now = at(12, 0);
        let s = last_scheduled(a, now);
        assert!(s <= now && now - s < Duration::days(1));
        assert_eq!(
            last_scheduled(a, now + Duration::days(1)) - s,
            Duration::days(1)
        );
        let offsets: HashSet<i64> = (0..50).map(|_| daily_offset(SensorId::new())).collect();
        assert!(offsets.len() > 40, "sensors are spread over the day");
    }

    #[test]
    fn a_channel_is_due_without_a_row_after_its_daily_moment_and_after_a_change() {
        let id = SensorId::new();
        let w = watched_one(id);
        let now = at(12, 0);
        let moment = last_scheduled(id, now);
        let quiet = SensorMark {
            updated_at: moment - Duration::days(3),
            rebaseline_at: None,
        };
        assert_eq!(due(&w, None, Some(&quiet), None, now), Some(Reason::NoRow));
        let fresh = mark(id, moment + Duration::seconds(1));
        assert_eq!(due(&w, Some(&fresh), Some(&quiet), None, now), None);
        let old = mark(id, moment - Duration::seconds(1));
        assert_eq!(
            due(&w, Some(&old), Some(&quiet), None, now),
            Some(Reason::Daily)
        );
        // A rebaseline or an edit after the row was computed is a change.
        let rebaselined = SensorMark {
            rebaseline_at: Some(moment + Duration::seconds(5)),
            ..quiet
        };
        assert_eq!(
            due(&w, Some(&fresh), Some(&rebaselined), None, now),
            Some(Reason::Changed)
        );
        let edited = SensorMark {
            updated_at: moment + Duration::seconds(5),
            ..quiet
        };
        assert_eq!(
            due(&w, Some(&fresh), Some(&edited), None, now),
            Some(Reason::Changed)
        );
        // Once this process knows the settings, only a difference in them counts.
        assert_eq!(
            due(&w, Some(&fresh), Some(&edited), Some(&w.settings), now),
            None
        );
        let other = AnomalySettings {
            min_deviation: 1.0,
            ..w.settings
        };
        assert_eq!(
            due(&w, Some(&fresh), Some(&quiet), Some(&other), now),
            Some(Reason::Changed)
        );
    }
}
