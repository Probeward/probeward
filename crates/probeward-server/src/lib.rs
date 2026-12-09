//! The Probeward core server: HTTP API, authentication, audit and the configuration plane.
//!
//! [`build_router`] turns an [`AppState`] into the whole application (API under `/api/v1`,
//! `/healthz`, `/readyz`, `/api/docs` and the embedded UI). The runtime (engine loop,
//! notifications, heartbeat, discovery) attaches through three seams on [`AppState`]:
//! [`control::ControlPlane`] for instant controls, [`discovery::DiscoveryRunner`] for discovery
//! jobs and [`events::EventBus`] for live updates. The sensor catalogue is the fourth seam,
//! [`catalog::SensorCatalog`]. Without a runtime the API still serves configuration and history,
//! and controls answer 503.
//!
//! # Environment
//!
//! | Variable | Default | Meaning |
//! |---|---|---|
//! | `PROBEWARD_DATABASE_URL` | required | PostgreSQL URL |
//! | `PROBEWARD_LISTEN` | `127.0.0.1:8080` | Address to listen on |
//! | `PROBEWARD_VAULT_KEY_FILE` | `./data/vault.key` | Master key of the credential vault; created on first start |
//! | `PROBEWARD_PUBLIC_URL` | `http://localhost:8080` | Base URL users reach; an `https` URL turns on `Secure` cookies |
//! | `PROBEWARD_LOG` | `info,sqlx::postgres::notice=warn` | Log filter (`tracing` env-filter syntax); logs go to stderr |
//! | `PROBEWARD_LOG_FORMAT` | `text` | `text` or `json` |
//! | `PROBEWARD_TRUSTED_PROXIES` | `127.0.0.0/8,::1` | Comma list of addresses or CIDRs whose `X-Forwarded-For` is believed, or `none` |
//! | `PROBEWARD_SESSION_IDLE_MINUTES` | `720` | Sliding session expiry (5 to 43200) |
//! | `PROBEWARD_SESSION_MAX_HOURS` | `168` | Absolute session lifetime (1 to 2160) |
//! | `PROBEWARD_DB_VOLUME_PATH` | unset | A path on the database volume, for free-space reporting |
//! | `PROBEWARD_LOCAL_PROBE_NAME` | `Local probe` | Name of the local probe created on first start |
//! | `PROBEWARD_TEMPLATE_DIR` | unset | Device templates kept on this server, read at every discovery job |
//! | `PROBEWARD_NO_RUNTIME` | `false` | `true` serves the API and UI without monitoring (no polls, notifications or heartbeat) |
//! | `PROBEWARD_DELIVERY_MAX_ATTEMPTS` | `8` | Attempts per notification delivery before it is marked exhausted (1 to 50) |
//! | `PROBEWARD_PROBE_LISTEN` | unset | Listener for remote probes (mutual TLS); unset, none can connect |
//! | `PROBEWARD_PROBE_GRACE_SECS` | `60` | How long a remote probe may be gone before its incident opens (0 to 3600) |
//! | `PROBEWARD_PROBE_BINARIES_DIR` | unset | Probe binaries and `manifest.json` for probe self-update |
//! | `PROBEWARD_OPENBAO_*` | unset (off) | Read credentials kept in OpenBao; off unless `PROBEWARD_OPENBAO_ADDR` is set. Also read by a remote probe. Listed in `extstore::config::VARS` and `docs/configuration.md` |
//!
//! Telemetry export is off unless `OTEL_EXPORTER_OTLP_ENDPOINT` (or a per-signal endpoint) is set; the other
//! `OTEL_*` variables and `PROBEWARD_OTEL_SIGNALS` are described in [`telemetry`] and `docs/telemetry.md`.
//!
//! `probeward probe` (a remote probe) reads `PROBEWARD_PROBE_CORE_URL`, `PROBEWARD_PROBE_STATE_DIR`,
//! `PROBEWARD_PROBE_PAIRING_TOKEN`, `PROBEWARD_PROBE_BUFFER_MAX_MB` and `PROBEWARD_PROBE_AUTO_UPDATE`;
//! see `docs/probes.md`.

pub mod anomalies;
pub mod api;
pub mod audit;
pub mod auth;
pub mod authz;
pub mod catalog;
pub mod clock;
pub mod config;
pub mod configfiles;
pub mod control;
pub mod discovery;
pub mod dto;
pub mod engine_config;
pub mod error;
pub mod events;
pub mod extract;
pub mod extstore;
pub mod notify;
pub mod openapi;
pub mod probe;
pub mod push;
pub mod routes;
pub mod runtime;
pub mod spa;
pub mod state;
pub mod telemetry;
pub mod topology;
pub mod warden;
pub mod wardens;

pub use config::ServerConfig;
pub use engine_config::build_engine_config;
pub use routes::build_router;
pub use state::AppState;

/// The version this binary reports. A build may override it (`PROBEWARD_BUILD_VERSION`), which
/// lets a test build two binaries that differ only in version to exercise self-update.
pub const VERSION: &str = match option_env!("PROBEWARD_BUILD_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};
