//! The outbound heartbeat: a dead man's switch watched from outside.
//!
//! A heartbeat is only sent when this process can actually alert: the engine loop keeps up,
//! the database answers, and the notification pipeline works (worker alive, nothing stuck
//! past its lease, queues not saturated). Otherwise nothing is sent and the reason is kept for
//! `GET /system/status`, so the external watcher raises the alarm we no longer can.
//!
//! The URL often carries a secret token in its path or query; it is only ever shown masked.

use super::Shared;
use crate::control::HeartbeatHealth;
use chrono::TimeDelta;
use probeward_model::Timestamp;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

/// `https://hc.example.net/…` — scheme, host and port only.
pub fn mask_url(url: &str) -> String {
    match reqwest::Url::parse(url) {
        Ok(u) => {
            let host = u.host_str().unwrap_or("?");
            match u.port() {
                Some(p) => format!("{}://{host}:{p}/…", u.scheme()),
                None => format!("{}://{host}/…", u.scheme()),
            }
        }
        Err(_) => "(not a valid URL)".into(),
    }
}

/// Remove the URL (and its path or query, which may hold the secret) from an error text.
fn scrub(text: &str, url: &str) -> String {
    let mut out = text.replace(url, "<heartbeat URL>");
    if let Ok(u) = reqwest::Url::parse(url) {
        let path = u.path();
        if path.len() > 1 {
            out = out.replace(path, "/…");
        }
        if let Some(q) = u.query() {
            out = out.replace(q, "…");
        }
    }
    out
}

/// What the heartbeat task can be told to check, so tests can stand in for parts.
pub struct Heartbeat {
    pub shared: Arc<Shared>,
    pub http: reqwest::Client,
}

pub const DEFAULT_INTERVAL: u32 = 60;

impl Heartbeat {
    pub fn new(shared: Arc<Shared>) -> Result<Self, String> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::limited(3))
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(5))
            .user_agent(concat!("Probeward/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| format!("cannot build the heartbeat HTTP client: {e}"))?;
        Ok(Heartbeat { shared, http })
    }

    pub async fn run(self, mut stop: watch::Receiver<bool>) {
        let clock = self.shared.state.clock.clone();
        loop {
            let interval = self.once().await;
            let until = clock.now() + TimeDelta::seconds(i64::from(interval.max(5)));
            tokio::select! {
                () = clock.sleep_until(until) => {}
                _ = stop.changed() => return,
                // A changed heartbeat setting takes effect without waiting out the old interval.
                () = self.shared.settings_changed.notified() => {}
            }
            if *stop.borrow() {
                return;
            }
        }
    }

    /// One heartbeat decision. Returns the interval to wait before the next.
    pub async fn once(&self) -> u32 {
        let state = &self.shared.state;
        let now = state.clock.now();
        let db = tokio::time::timeout(Duration::from_secs(5), state.store.ping()).await;
        let database_ok = matches!(db, Ok(Ok(())));
        let settings = if database_ok {
            state.store.settings().heartbeat().await.ok().flatten()
        } else {
            // Keep the last known configuration so a database outage is reported, not hidden.
            self.shared
                .last_heartbeat
                .lock()
                .ok()
                .and_then(|g| g.clone())
        };
        if database_ok && let Ok(mut g) = self.shared.last_heartbeat.lock() {
            g.clone_from(&settings);
        }
        let Some(cfg) = settings else {
            self.shared.heartbeat.update(|h| {
                *h = HeartbeatHealth {
                    configured: false,
                    withheld_reason: Some("no heartbeat URL is configured".into()),
                    ..HeartbeatHealth::default()
                };
            });
            return DEFAULT_INTERVAL;
        };
        let masked = mask_url(&cfg.url);
        let interval = if cfg.interval_secs == 0 {
            DEFAULT_INTERVAL
        } else {
            cfg.interval_secs
        };
        let reason = if database_ok {
            self.shared.problem(now)
        } else {
            Some("the database does not answer".into())
        };
        let mut result: Result<(), String> = Ok(());
        if let Some(r) = &reason {
            tracing::warn!(reason = %r, url = %masked, "heartbeat withheld");
        } else {
            result = self.send(&cfg.url).await;
            if let Err(e) = &result {
                tracing::warn!(error = %e, url = %masked, "heartbeat not accepted");
            }
        }
        self.shared.heartbeat.update(|h| {
            h.configured = true;
            h.url_masked = Some(masked.clone());
            h.interval_secs = Some(interval);
            h.last_attempt_at = Some(now);
            h.withheld_reason = reason.clone();
            match &result {
                Ok(()) if reason.is_none() => {
                    h.last_success_at = Some(now);
                    h.last_error = None;
                }
                Ok(()) => {}
                Err(e) => h.last_error = Some(e.clone()),
            }
        });
        interval
    }

    async fn send(&self, url: &str) -> Result<(), String> {
        match self.http.get(url).send().await {
            Ok(r) if r.status().is_success() => Ok(()),
            Ok(r) => Err(format!("the heartbeat receiver answered {}", r.status())),
            Err(e) => Err(scrub(
                &format!("cannot reach the heartbeat receiver: {}", e.without_url()),
                url,
            )),
        }
    }
}

/// Last success, for tests.
pub fn last_success(shared: &Shared) -> Option<Timestamp> {
    shared.heartbeat.get().last_success_at
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masking_keeps_only_scheme_host_and_port() {
        assert_eq!(
            mask_url("https://hc.example.net/ping/0f3e-secret-token?x=1"),
            "https://hc.example.net/…"
        );
        assert_eq!(
            mask_url("http://127.0.0.1:9999/secret"),
            "http://127.0.0.1:9999/…"
        );
        let e = scrub(
            "error sending request for url (http://127.0.0.1:9/abc-SECRET?k=SECRET2)",
            "http://127.0.0.1:9/abc-SECRET?k=SECRET2",
        );
        assert!(!e.contains("SECRET"), "{e}");
    }
}
