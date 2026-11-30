//! Messages a sensor wants kept beside its readings: the traps and syslog lines a receiver
//! sensor matched, shown on the sensor's page.
//!
//! An event is display and audit material, never an input to alerting: the counts a sensor
//! reports as channels are what the limits judge. Everything in one is text from the network,
//! so it is bounded and cleaned on the way in.

use crate::{Health, Timestamp, clean_text};
use serde::{Deserialize, Serialize};

/// The most events one poll carries.
pub const MAX_EVENTS_PER_POLL: usize = 50;
/// The most events kept per sensor; the store drops the oldest beyond this.
pub const MAX_EVENTS_PER_SENSOR: usize = 1000;
/// The longest summary kept, in characters.
pub const MAX_EVENT_SUMMARY_CHARS: usize = 300;
/// The longest key kept, in characters.
pub const MAX_EVENT_KEY_CHARS: usize = 64;

/// One kept message.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct SensorEvent {
    /// Stable for the message, so a message reported twice (a replayed poll, a state that was
    /// cleared) is stored once.
    pub key: String,
    /// When the receiver got it.
    pub at: Timestamp,
    /// How serious the sender says it is, when it says: a syslog severity, a trap's class.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<Health>,
    /// One line, for the list.
    pub summary: String,
    /// The parsed message: fields by name, as the sensor kind documents them.
    #[serde(default)]
    pub detail: serde_json::Value,
}

impl SensorEvent {
    /// Build an event from outside text: the key and the summary are cleaned and cut.
    pub fn new(
        key: &str,
        at: Timestamp,
        level: Option<Health>,
        summary: &str,
        detail: serde_json::Value,
    ) -> Self {
        SensorEvent {
            key: clean_text(key, MAX_EVENT_KEY_CHARS),
            at,
            level,
            summary: clean_text(summary, MAX_EVENT_SUMMARY_CHARS),
            detail,
        }
    }
}
