//! Resolves credential references through a store, with an in-memory cache.
//!
//! One cache entry per secret (store, mount, path), shared by every credential that points
//! there, so a hundred sensors on one reference cost one read per refresh. At most one read of a
//! secret is in flight; the others wait for it. A value is re-read once it is `refresh` old. When
//! the read fails, for any reason, including a path that no longer holds a secret, the last value
//! is used until it is `lifetime` old, and after that the credential is unavailable.

use super::{Secret, SecretStore, StoreError, location};
use chrono::TimeDelta;
use probeward_model::{Credential, CredentialReference, ExternalStore, Timestamp};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

type Key = (ExternalStore, String, String);

struct Entry {
    read_at: Timestamp,
    secret: Arc<Secret>,
}

/// Why a reference could not be resolved. The message names the location and the cause, never
/// a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolveError(pub String);

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A resolved credential, and when the values it came from were read.
pub struct Resolved {
    pub credential: Credential,
    pub read_at: Timestamp,
    /// The store could not be read and a value read earlier was used.
    pub stale: bool,
}

pub struct Resolver {
    store: Option<Arc<dyn SecretStore>>,
    refresh: TimeDelta,
    lifetime: TimeDelta,
    cache: Mutex<HashMap<Key, Entry>>,
    inflight: Mutex<HashMap<Key, Arc<tokio::sync::Mutex<()>>>>,
    /// Locations for which "using the last value" was already logged, so it is logged once.
    warned: Mutex<std::collections::HashSet<Key>>,
}

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolver")
            .field("configured", &self.store.is_some())
            .finish_non_exhaustive()
    }
}

fn delta(d: Duration) -> TimeDelta {
    TimeDelta::from_std(d).unwrap_or(TimeDelta::MAX)
}

impl Resolver {
    /// `store` is `None` when no external store is configured: every reference then fails with
    /// a message that says so.
    pub fn new(store: Option<Arc<dyn SecretStore>>, refresh: Duration, lifetime: Duration) -> Self {
        Resolver {
            store,
            refresh: delta(refresh),
            lifetime: delta(lifetime.max(refresh)),
            cache: Mutex::new(HashMap::new()),
            inflight: Mutex::new(HashMap::new()),
            warned: Mutex::new(Default::default()),
        }
    }

    /// No store: references cannot be resolved here.
    pub fn none() -> Self {
        Resolver::new(None, Duration::from_secs(60), Duration::from_secs(60))
    }

    pub fn configured(&self) -> bool {
        self.store.is_some()
    }

    /// Forget every value read, as when the configuration changes.
    pub fn clear(&self) {
        if let Ok(mut c) = self.cache.lock() {
            c.clear();
        }
    }

    fn cached(&self, key: &Key) -> Option<(Timestamp, Arc<Secret>)> {
        self.cache
            .lock()
            .ok()?
            .get(key)
            .map(|e| (e.read_at, e.secret.clone()))
    }

    /// The credential the reference points to, as of `now`.
    pub async fn resolve(
        &self,
        r: &CredentialReference,
        now: Timestamp,
    ) -> Result<Resolved, ResolveError> {
        let Some(store) = &self.store else {
            return Err(ResolveError(format!(
                "the credential is kept in an external store ({}), and no store is configured \
                 here (PROBEWARD_OPENBAO_ADDR)",
                location(r)
            )));
        };
        let key: Key = (r.store, r.mount.clone(), r.path.clone());
        if let Some((at, s)) = self.cached(&key)
            && now - at < self.refresh
        {
            return assemble(r, &s, at, false);
        }
        let gate = {
            let mut m = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
            m.entry(key.clone()).or_default().clone()
        };
        let _one = gate.lock().await;
        // Someone else may have read it while this waited.
        if let Some((at, s)) = self.cached(&key)
            && now - at < self.refresh
        {
            return assemble(r, &s, at, false);
        }
        match store.read(&r.mount, &r.path, now).await {
            Ok(secret) => {
                let secret = Arc::new(secret);
                if let Ok(mut c) = self.cache.lock() {
                    let lifetime = self.lifetime;
                    c.retain(|_, e| now - e.read_at < lifetime);
                    c.insert(
                        key.clone(),
                        Entry {
                            read_at: now,
                            secret: secret.clone(),
                        },
                    );
                }
                if self.warned.lock().is_ok_and(|mut w| w.remove(&key)) {
                    tracing::info!(location = %location(r), "the external credential store answers again");
                }
                assemble(r, &secret, now, false)
            }
            Err(e) => self.fall_back(r, &key, now, &e),
        }
    }

    fn fall_back(
        &self,
        r: &CredentialReference,
        key: &Key,
        now: Timestamp,
        e: &StoreError,
    ) -> Result<Resolved, ResolveError> {
        match self.cached(key) {
            Some((at, s)) if now - at < self.lifetime => {
                if self.warned.lock().is_ok_and(|mut w| w.insert(key.clone())) {
                    tracing::warn!(
                        location = %location(r),
                        error = %e,
                        "cannot read the external credential store; using the value read at {at} \
                         until it is {} s old",
                        self.lifetime.num_seconds()
                    );
                }
                assemble(r, &s, at, true)
            }
            cached => {
                let since = match cached {
                    Some((at, _)) => format!("; the last value, read at {at}, has expired"),
                    None => String::new(),
                };
                Err(ResolveError(format!("{}: {e}{since}", location(r))))
            }
        }
    }
}

fn assemble(
    r: &CredentialReference,
    s: &Secret,
    read_at: Timestamp,
    stale: bool,
) -> Result<Resolved, ResolveError> {
    r.assemble(s.data())
        .map(|credential| Resolved {
            credential,
            read_at,
            stale,
        })
        .map_err(|e| ResolveError(format!("{}: {e}", location(r))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use chrono::TimeZone;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A store whose answer the test sets, counting reads.
    struct Fake {
        answer: Mutex<Result<serde_json::Value, StoreError>>,
        reads: AtomicUsize,
        delay: Duration,
    }

    #[async_trait]
    impl SecretStore for Fake {
        async fn read(&self, _m: &str, _p: &str, _now: Timestamp) -> Result<Secret, StoreError> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            match &*self.answer.lock().unwrap() {
                Ok(v) => Ok(Secret::new(v.as_object().unwrap().clone(), Some(1))),
                Err(e) => Err(e.clone()),
            }
        }
    }

    fn fake(v: serde_json::Value) -> Arc<Fake> {
        Arc::new(Fake {
            answer: Mutex::new(Ok(v)),
            reads: AtomicUsize::new(0),
            delay: Duration::ZERO,
        })
    }

    fn t(s: i64) -> Timestamp {
        chrono::Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap() + TimeDelta::seconds(s)
    }

    fn reference() -> CredentialReference {
        serde_json::from_value(serde_json::json!({
            "kind": "ssh_password", "store": "openbao", "mount": "secret", "path": "linux",
            "fields": {"username": "u", "password": "p"}
        }))
        .unwrap()
    }

    fn password(r: &Resolved) -> &str {
        match &r.credential {
            Credential::SshPassword { password, .. } => password,
            _ => panic!("kind"),
        }
    }

    #[tokio::test]
    async fn values_are_reread_after_refresh_and_kept_for_their_lifetime_when_the_store_fails() {
        let f = fake(serde_json::json!({"u": "mon", "p": "one"}));
        let res = Resolver::new(
            Some(f.clone()),
            Duration::from_secs(60),
            Duration::from_secs(600),
        );
        let r = reference();
        assert_eq!(password(&res.resolve(&r, t(0)).await.unwrap()), "one");
        assert_eq!(password(&res.resolve(&r, t(59)).await.unwrap()), "one");
        assert_eq!(f.reads.load(Ordering::SeqCst), 1, "cached within refresh");

        // Rotated in the store: picked up at the next refresh.
        *f.answer.lock().unwrap() = Ok(serde_json::json!({"u": "mon", "p": "two"}));
        let x = res.resolve(&r, t(60)).await.unwrap();
        assert_eq!((password(&x), x.stale), ("two", false));

        // The store goes away: the last value is used, marked stale, until its lifetime ends.
        *f.answer.lock().unwrap() = Err(StoreError::Unreachable("connection refused".into()));
        let x = res.resolve(&r, t(200)).await.unwrap();
        assert_eq!((password(&x), x.stale, x.read_at), ("two", true, t(60)));
        let x = res.resolve(&r, t(659)).await.unwrap();
        assert!(x.stale);
        let e = res.resolve(&r, t(660)).await.err().unwrap();
        assert!(
            e.0.contains("openbao:secret/linux") && e.0.contains("connection refused"),
            "{e}"
        );
        assert!(e.0.contains("expired"), "{e}");

        // A deleted path behaves the same way.
        *f.answer.lock().unwrap() = Ok(serde_json::json!({"u": "mon", "p": "three"}));
        res.resolve(&r, t(700)).await.unwrap();
        *f.answer.lock().unwrap() = Err(StoreError::Missing("deleted".into()));
        assert!(res.resolve(&r, t(800)).await.unwrap().stale);
        assert!(res.resolve(&r, t(1300)).await.is_err());
    }

    #[tokio::test]
    async fn a_missing_key_fails_at_once_and_names_it_but_not_a_value() {
        let f = fake(serde_json::json!({"u": "mon", "pw": "hunter2"}));
        let res = Resolver::new(Some(f), Duration::from_secs(60), Duration::from_secs(600));
        let e = res.resolve(&reference(), t(0)).await.err().unwrap();
        assert!(e.0.contains("\"p\""), "{e}");
        assert!(!e.0.contains("hunter2"));
    }

    #[tokio::test]
    async fn no_store_configured_says_so() {
        let e = Resolver::none()
            .resolve(&reference(), t(0))
            .await
            .err()
            .unwrap();
        assert!(e.0.contains("PROBEWARD_OPENBAO_ADDR"), "{e}");
    }

    #[tokio::test]
    async fn many_callers_on_one_secret_make_one_read() {
        let f = Arc::new(Fake {
            answer: Mutex::new(Ok(serde_json::json!({"u": "mon", "p": "one"}))),
            reads: AtomicUsize::new(0),
            delay: Duration::from_millis(50),
        });
        let res = Arc::new(Resolver::new(
            Some(f.clone()),
            Duration::from_secs(60),
            Duration::from_secs(600),
        ));
        let mut tasks = Vec::new();
        for _ in 0..20 {
            let res = res.clone();
            tasks.push(tokio::spawn(async move {
                res.resolve(&reference(), t(0)).await.map(|r| r.read_at)
            }));
        }
        for task in tasks {
            assert_eq!(task.await.unwrap().unwrap(), t(0));
        }
        assert_eq!(f.reads.load(Ordering::SeqCst), 1);
    }
}
