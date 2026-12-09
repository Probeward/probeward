//! Runtime integration tests on PostgreSQL: scripted sensors, a fake notification transport
//! and a manual clock, driven through the API.

#[allow(dead_code, unused_macros)]
#[path = "../api/common.rs"]
mod common;

mod anomalies;
mod baselines;
mod calendars;
mod collection;
mod crash;
mod derived;
mod discovery;
mod harness;
mod incidents;
mod leaks;
mod openbao;
mod outages;
mod probes;
mod push;
mod receivers;
mod settling;
mod system;
