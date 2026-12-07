//! Integration tests of the HTTP API against a real PostgreSQL (one scratch database per test).

mod common;

mod access;
mod access_matrix;
mod anomalies;
mod audit_coverage;
mod auth;
mod calendars;
mod channel_names;
mod config_cli;
mod config_files;
mod config_http;
mod config_import;
mod config_more;
mod config_plane;
mod config_roundtrip;
mod config_scale;
mod config_schema;
mod contract;
mod derived;
mod discovery_kubernetes;
mod discovery_scope;
mod discovery_secret;
mod leaks;
mod mibs;
mod probes;
mod script_sensors;
mod sse;
mod sso;
mod static_files;
mod stream_access;
mod tokens;
mod topology;
mod tree_timing;
mod warden;
