//! The Warden process (`probeward warden`) and what it shares with the core. See
//! `docs/warden.md`.
//!
//! ```text
//! core ──HTTPS, bearer token──▶ agent (hello, claim) ──▶ session
//!                                                        │ credentials, sealed to a one-time key
//!                                                        ▼
//!                          harness ──stdio──▶ bridge ──HTTP, loopback, session token──▶ broker
//!                          (claude, codex)    (mcp-bridge)                              │ SSH, scrubbed
//!                                                                                       ▼
//!                                                                                  monitored hosts
//! ```
//!
//! The process parts run on Unix only; the wire types and sealing are shared with the core.

pub mod broker;
pub mod catalog;
pub mod core;
pub mod hostkeys;
pub mod mcp;
pub mod prompt;
pub mod scrub;
pub mod seal;

#[cfg(unix)]
pub mod agent;
#[cfg(unix)]
pub mod bridge;
#[cfg(unix)]
pub mod config;
#[cfg(unix)]
pub mod harness;
#[cfg(unix)]
pub mod session;
