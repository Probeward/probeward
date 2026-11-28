//! Telemetry export: what is exported, that it is off unless configured, that a collector that
//! misbehaves cannot get in the way, and that nothing secret leaves in it.

#[allow(dead_code, unused_macros)]
#[path = "../api/common.rs"]
mod common;
#[allow(dead_code)]
#[path = "../runtime/harness.rs"]
mod harness;

mod collector;
mod e2e;
mod export;
mod impact;
mod leaks;
mod off;
mod support;
