//! Anomaly detection inside the engine: whether a channel's value sits outside its usual range
//! for enough recent polls. An anomaly is shown, never paged, so nothing here touches health,
//! freshness, failure counts, incidents, notifications or derived sensors.

use super::{Engine, SensorRt};
use crate::state::AnomalyChannelState;
use crate::types::*;
use probeward_model::{
    BandState, Breach, ChannelKey, ChannelValue, DeviceId, ProbeId, SensorId, Timestamp, breach,
};

impl Engine {
    /// Take the bands of the new slot. A channel with an anomaly or a window that has no band
    /// now, or is learning again, stops being evaluated.
    pub(super) fn set_bands(
        &mut self,
        now: Timestamp,
        bands: Vec<(SensorId, ChannelKey, BandState)>,
        out: &mut Vec<Effect>,
    ) {
        self.bands = bands
            .into_iter()
            .map(|(sensor, channel, band)| ((sensor, channel), band))
            .collect();
        for id in self.sensor_order.clone() {
            let Some(s) = self.sensors.get(&id) else {
                continue;
            };
            let lost: Vec<ChannelKey> =
                s.st.anomalies
                    .iter()
                    .filter(|a| {
                        !matches!(
                            self.bands.get(&(id, a.channel.clone())),
                            Some(BandState::Band { .. })
                        )
                    })
                    .map(|a| a.channel.clone())
                    .collect();
            if !lost.is_empty() {
                self.clear_anomalies(now, id, "learning again", |c| lost.contains(c), out);
            }
        }
    }

    /// Record one successful poll or push of a sensor against the bands of its watched
    /// channels. Not called for replayed samples, and a failed poll never gets here.
    pub(super) fn evaluate_anomalies(
        &mut self,
        now: Timestamp,
        id: SensorId,
        channels: &[ChannelValue],
        out: &mut Vec<Effect>,
    ) {
        let Some(s) = self.sensors.get(&id) else {
            return;
        };
        if Self::halted(s) || Self::quiet(s) {
            return;
        }
        let device = s.cfg.device;
        let mut work = Vec::new();
        for cv in channels {
            let Some(value) = cv.value.filter(|v| v.is_finite()) else {
                continue;
            };
            let Some(settings) = s.cfg.anomaly.get(&cv.key).filter(|a| !a.is_off()) else {
                continue;
            };
            let Some(BandState::Band {
                lower,
                usual,
                upper,
                ..
            }) = self.bands.get(&(id, cv.key.clone()))
            else {
                continue;
            };
            work.push((cv.key.clone(), *settings, value, *lower, *usual, *upper));
        }
        let mut started = Vec::new();
        let mut ended = Vec::new();
        let Some(s) = self.sensors.get_mut(&id) else {
            return;
        };
        for (channel, settings, value, lower, usual, upper) in work {
            let hit = breach(value, lower, upper, settings.direction);
            let at = match s.st.anomalies.iter().position(|a| a.channel == channel) {
                Some(i) => i,
                None => {
                    s.st.anomalies.push(AnomalyChannelState {
                        channel: channel.clone(),
                        window: Vec::new(),
                        active: None,
                    });
                    s.st.anomalies.len() - 1
                }
            };
            let state = &mut s.st.anomalies[at];
            state.window.push(hit);
            let keep = usize::from(settings.persist_m);
            if state.window.len() > keep {
                let excess = state.window.len() - keep;
                state.window.drain(..excess);
            }
            let breaches = state.window.iter().flatten().count();
            let enough = breaches >= usize::from(settings.persist_n);
            match (state.active.is_some(), enough) {
                (false, true) => {
                    // The poll that tipped it normally breached; after a settings change
                    // that lowered persist_n it may not have, so fall back to the latest side.
                    let side = hit.or_else(|| state.window.iter().rev().flatten().next().copied());
                    if let Some(side) = side {
                        let record = AnomalyRecord {
                            sensor: id,
                            device,
                            channel: channel.clone(),
                            at: now,
                            breach: side,
                            value,
                            lower,
                            usual,
                            upper,
                        };
                        state.active = Some(record.clone());
                        started.push(record);
                    }
                }
                (true, false) => {
                    if let Some(record) = state.active.take() {
                        ended.push(record);
                    }
                }
                _ => {}
            }
        }
        for record in started {
            let kind = TimelineKind::AnomalyStarted {
                channel: record.channel.clone(),
                breach: record.breach,
                value: record.value,
                lower: record.lower,
                usual: record.usual,
                upper: record.upper,
            };
            out.push(Effect::AnomalyStarted(record));
            out.push(self.timeline(now, id, kind));
        }
        for record in ended {
            self.push_anomaly_ended(now, id, device, record.channel, "back in range", out);
        }
    }

    fn push_anomaly_ended(
        &self,
        now: Timestamp,
        id: SensorId,
        device: DeviceId,
        channel: ChannelKey,
        reason: &str,
        out: &mut Vec<Effect>,
    ) {
        out.push(Effect::AnomalyEnded {
            sensor: id,
            device,
            channel: channel.clone(),
            at: now,
        });
        out.push(self.timeline(
            now,
            id,
            TimelineKind::AnomalyEnded {
                channel,
                reason: reason.to_string(),
            },
        ));
    }

    /// Forget the windows of the channels `gone` selects and end their active anomalies with
    /// `reason`.
    pub(super) fn clear_anomalies(
        &mut self,
        now: Timestamp,
        id: SensorId,
        reason: &str,
        gone: impl Fn(&ChannelKey) -> bool,
        out: &mut Vec<Effect>,
    ) {
        let Some(s) = self.sensors.get_mut(&id) else {
            return;
        };
        if s.st.anomalies.is_empty() {
            return;
        }
        let device = s.cfg.device;
        let (dropped, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut s.st.anomalies)
            .into_iter()
            .partition(|a| gone(&a.channel));
        s.st.anomalies = kept;
        for a in dropped {
            if let Some(record) = a.active {
                self.push_anomaly_ended(now, id, device, record.channel, reason, out);
            }
        }
    }

    /// After a configuration change: channels that are no longer watched end, and windows
    /// shrink to the new length.
    pub(super) fn sync_anomaly_settings(
        &mut self,
        now: Timestamp,
        id: SensorId,
        out: &mut Vec<Effect>,
    ) {
        let Some(s) = self.sensors.get(&id) else {
            return;
        };
        if s.st.anomalies.is_empty() {
            return;
        }
        let unwatched: Vec<ChannelKey> =
            s.st.anomalies
                .iter()
                .filter(|a| s.cfg.anomaly.get(&a.channel).is_none_or(|x| x.is_off()))
                .map(|a| a.channel.clone())
                .collect();
        if !unwatched.is_empty() {
            self.clear_anomalies(now, id, "settings changed", |c| unwatched.contains(c), out);
        }
        if let Some(s) = self.sensors.get_mut(&id) {
            let cfg = &s.cfg.anomaly;
            for a in s.st.anomalies.iter_mut() {
                if let Some(x) = cfg.get(&a.channel) {
                    let keep = usize::from(x.persist_m);
                    if a.window.len() > keep {
                        let excess = a.window.len() - keep;
                        a.window.drain(..excess);
                    }
                }
            }
        }
    }

    /// The sensor left the configuration: its anomalies end with it.
    pub(super) fn anomalies_removed(
        &self,
        now: Timestamp,
        id: SensorId,
        device: Option<DeviceId>,
        probe: Option<ProbeId>,
        anomalies: Vec<AnomalyChannelState>,
        out: &mut Vec<Effect>,
    ) {
        for a in anomalies {
            let Some(record) = a.active else { continue };
            let device = device.unwrap_or(record.device);
            out.push(Effect::AnomalyEnded {
                sensor: id,
                device,
                channel: record.channel.clone(),
                at: now,
            });
            out.push(Effect::Timeline(TimelineEntry {
                at: now,
                sensor: Some(id),
                device: Some(device),
                probe,
                incident: None,
                simulated: false,
                kind: TimelineKind::AnomalyEnded {
                    channel: record.channel,
                    reason: "removed".to_string(),
                },
            }));
        }
    }

    /// The anomalies that are active on a sensor now, as they started.
    pub fn active_anomaly_records(&self, id: SensorId) -> Vec<AnomalyRecord> {
        self.sensors
            .get(&id)
            .map(|s: &SensorRt| {
                s.st.anomalies
                    .iter()
                    .filter_map(|a| a.active.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The channel, the side and the start of every active anomaly of a sensor.
    pub fn active_anomalies(&self, id: SensorId) -> Vec<(ChannelKey, Breach, Timestamp)> {
        self.active_anomaly_records(id)
            .into_iter()
            .map(|r| (r.channel, r.breach, r.at))
            .collect()
    }
}
