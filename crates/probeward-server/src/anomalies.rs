//! The anomalies that are active now, kept in memory by the runtime and read by the API.
//!
//! Anomalies are shown, never paged: nothing here is stored in the database, and nothing here
//! reaches notifications, incidents or events other than the sensor status event.

use probeward_engine::AnomalyRecord;
use probeward_model::{ChannelKey, DeviceId, SensorId};
use std::collections::HashMap;
use std::sync::Mutex;

/// One channel that is outside its usual range, with the value and band it started with.
pub type ActiveAnomaly = AnomalyRecord;

type Key = (SensorId, ChannelKey);

#[derive(Default)]
pub struct AnomalyBoard {
    active: Mutex<HashMap<Key, ActiveAnomaly>>,
}

impl AnomalyBoard {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Key, ActiveAnomaly>> {
        self.active.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn start(&self, a: ActiveAnomaly) {
        self.lock().insert((a.sensor, a.channel.clone()), a);
    }

    pub fn end(&self, sensor: SensorId, channel: &ChannelKey) -> Option<DeviceId> {
        self.lock()
            .remove(&(sensor, channel.clone()))
            .map(|a| a.device)
    }

    /// Every active anomaly, oldest first.
    pub fn all(&self) -> Vec<ActiveAnomaly> {
        let mut v: Vec<ActiveAnomaly> = self.lock().values().cloned().collect();
        v.sort_by(|a, b| (a.at, a.sensor.0, &a.channel).cmp(&(b.at, b.sensor.0, &b.channel)));
        v
    }
}
