//! What a channel is called and measured in, as far as anything outside the templates says.
//!
//! A channel's key is its identity: history is stored under it and never relabelled. The
//! descriptor is display only. It comes from a sensor's parameters or from what a poll reported
//! (a plugin's performance data, a script's own result, a push sender), so everything in it is
//! untrusted text and is bounded and cleaned on the way in.

use crate::{ChannelKey, Health};
use serde::{Deserialize, Serialize};

/// The longest channel name kept, in characters.
pub const MAX_NAME_CHARS: usize = 80;
/// The longest unit kept, in characters.
pub const MAX_UNIT_CHARS: usize = 16;
/// The most descriptors one poll carries and one sensor keeps.
pub const MAX_DESCRIPTORS: usize = 100;

/// The longest value label kept, in characters.
pub const MAX_LABEL_CHARS: usize = 80;
/// The most value labels one channel keeps.
pub const MAX_LABELS: usize = 100;

/// What a number stands for on a channel that reports a state, for example 1 is `Running`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ValueLabel {
    pub value: i64,
    pub label: String,
    /// The health the value stands for, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<Health>,
}

/// A channel's display name and unit.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ChannelDescriptor {
    pub key: ChannelKey,
    pub name: String,
    /// A unit the interface formats (`ms`, `s`, `B`, `%`, ...) or, for an unknown one, the text
    /// the source gave. Empty for a plain number.
    pub unit: String,
    /// Labels for values, declared by a sensor's parameters. Not stored with the latest poll's
    /// descriptors: parameters are always at hand.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<ValueLabel>,
}

impl ChannelDescriptor {
    /// Build a descriptor from outside text: control characters are removed, both texts are
    /// trimmed and cut to their limits, the unit is mapped onto the spelling the interface
    /// formats, and an empty name becomes the key.
    pub fn new(key: impl Into<ChannelKey>, name: &str, unit: &str) -> Self {
        let key = key.into();
        let mut name = clean_text(name, MAX_NAME_CHARS);
        if name.is_empty() {
            name = clean_text(key.as_str(), MAX_NAME_CHARS);
        }
        ChannelDescriptor {
            key,
            name,
            unit: canonical_unit(unit),
            labels: Vec::new(),
        }
    }

    /// Add value labels, cleaned and bounded like names. Empty labels and repeats of a value
    /// are dropped; the first label for a value wins.
    pub fn with_labels(mut self, labels: impl IntoIterator<Item = ValueLabel>) -> Self {
        for l in labels {
            let label = clean_text(&l.label, MAX_LABEL_CHARS);
            if label.is_empty()
                || self.labels.len() >= MAX_LABELS
                || self.labels.iter().any(|x| x.value == l.value)
            {
                continue;
            }
            self.labels.push(ValueLabel { label, ..l });
        }
        self
    }
}

/// Text with control characters removed, trimmed and cut to `max` characters.
pub fn clean_text(text: &str, max: usize) -> String {
    let cleaned: String = text.chars().filter(|c| !c.is_control()).collect();
    cleaned
        .trim()
        .chars()
        .take(max)
        .collect::<String>()
        .trim_end()
        .to_owned()
}

/// Map the spellings sources use onto the units the interface formats well (`s`, `ms`, `B`,
/// `%`, `°C`, `#`). A unit this does not know is kept as written, cleaned and cut, never
/// dropped or guessed.
pub fn canonical_unit(unit: &str) -> String {
    let u = clean_text(unit, MAX_UNIT_CHARS);
    let mapped = match u.to_ascii_lowercase().as_str() {
        "s" | "sec" | "secs" | "second" | "seconds" => "s",
        "ms" | "msec" | "msecs" | "millisecond" | "milliseconds" => "ms",
        "percent" | "percentage" | "pct" => "%",
        "byte" | "bytes" => "B",
        "celsius" | "degc" | "°c" => "°C",
        "count" | "counts" => "#",
        _ => return u,
    };
    mapped.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_cleaned_bounded_and_default_to_the_key() {
        let d = ChannelDescriptor::new("q", "  Queue\u{7}\n depth\u{1b}[0m ", "msec");
        assert_eq!(d.name, "Queue depth[0m");
        assert_eq!(d.unit, "ms");
        let long = "x".repeat(500);
        assert_eq!(
            ChannelDescriptor::new("q", &long, "").name.chars().count(),
            MAX_NAME_CHARS
        );
        assert_eq!(
            ChannelDescriptor::new("queue_depth", " \u{0} ", "").name,
            "queue_depth"
        );
    }

    #[test]
    fn labels_are_cleaned_and_the_first_for_a_value_wins() {
        let d = ChannelDescriptor::new("s", "State", "").with_labels([
            ValueLabel {
                value: 1,
                label: " Run\u{7}ning ".into(),
                health: Some(Health::Up),
            },
            ValueLabel {
                value: 1,
                label: "Again".into(),
                health: None,
            },
            ValueLabel {
                value: 2,
                label: "\u{7}".into(),
                health: None,
            },
        ]);
        assert_eq!(d.labels.len(), 1);
        assert_eq!(d.labels[0].label, "Running");
    }

    #[test]
    fn units_map_onto_what_the_interface_formats_and_unknown_ones_stay() {
        for (given, want) in [
            ("seconds", "s"),
            ("Seconds", "s"),
            ("milliseconds", "ms"),
            ("percent", "%"),
            ("bytes", "B"),
            ("B", "B"),
            ("celsius", "°C"),
            ("", ""),
            ("messages", "messages"),
            ("kB/s", "kB/s"),
        ] {
            assert_eq!(canonical_unit(given), want, "{given}");
        }
        assert_eq!(
            canonical_unit(&"u".repeat(40)).chars().count(),
            MAX_UNIT_CHARS
        );
    }
}
