#![allow(dead_code)]

pub mod containers;
pub mod daemons;
pub mod mockssh;
pub mod servers;
pub mod vmware;
pub mod webmock;

use chrono::{TimeZone, Utc};
use probeward_model::{ChannelValue, FailureKind, Health, PollOutcome, Timestamp};
use probeward_sensors::templates::Templates;
use probeward_sensors::{PollOutput, Registry, Sensor};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;

pub fn t0() -> Timestamp {
    Utc.timestamp_opt(1_800_000_000, 0)
        .single()
        .expect("valid timestamp")
}

pub fn at(secs: i64) -> Timestamp {
    Utc.timestamp_opt(1_800_000_000 + secs, 0)
        .single()
        .expect("valid timestamp")
}

pub fn build(kind: &str, params: Value) -> Box<dyn Sensor> {
    Registry::new()
        .build(kind, &params)
        .unwrap_or_else(|e| panic!("{e}"))
}

pub fn fixture(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

pub fn channels(out: &PollOutput) -> BTreeMap<String, Option<f64>> {
    match &out.outcome {
        PollOutcome::Ok { channels, .. } => channels
            .iter()
            .map(|c: &ChannelValue| (c.key.to_string(), c.value))
            .collect(),
        PollOutcome::Failed { kind, message } => {
            panic!("expected an Ok poll, got {kind:?}: {message}")
        }
    }
}

/// What the poll said about channel names and units: key to (name, unit).
pub fn descriptors(out: &PollOutput) -> BTreeMap<String, (String, String)> {
    match &out.outcome {
        PollOutcome::Ok { descriptors, .. } => descriptors
            .iter()
            .map(|d| (d.key.to_string(), (d.name.clone(), d.unit.clone())))
            .collect(),
        other => panic!("expected an Ok poll, got {other:?}"),
    }
}

pub fn value(out: &PollOutput, key: &str) -> f64 {
    channels(out)
        .get(key)
        .copied()
        .flatten()
        .unwrap_or_else(|| panic!("channel {key} missing or unknown in {:?}", out.outcome))
}

pub fn is_unknown(out: &PollOutput, key: &str) -> bool {
    channels(out).get(key).is_some_and(Option::is_none)
}

pub fn verdict(out: &PollOutput) -> Option<Health> {
    match &out.outcome {
        PollOutcome::Ok { verdict, .. } => *verdict,
        other => panic!("expected an Ok poll, got {other:?}"),
    }
}

pub fn message(out: &PollOutput) -> String {
    match &out.outcome {
        PollOutcome::Ok { message, .. } => message.clone().unwrap_or_default(),
        PollOutcome::Failed { message, .. } => message.clone(),
    }
}

pub fn failure(out: &PollOutput) -> (FailureKind, String) {
    match &out.outcome {
        PollOutcome::Failed { kind, message } => (*kind, message.clone()),
        other => panic!("expected a failed poll, got {other:?}"),
    }
}

/// Every channel a sensor reports must be declared in its template, so the UI and the
/// limits have something to attach to.
pub fn assert_channels_declared(kind: &str, out: &PollOutput) {
    let templates = Templates::load_embedded().expect("templates");
    for key in channels(out).keys() {
        assert!(
            templates.channel(kind, key).is_some(),
            "{kind} reports channel {key} that its template does not declare"
        );
    }
}
