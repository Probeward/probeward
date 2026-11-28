//! Keeps authenticated WinRM sessions, and Kerberos service tickets, for the next poll of the
//! same target with the same credential.
//!
//! Without it, every poll of every Windows sensor opens a TCP connection and logs in again:
//! two extra HTTP round trips for NTLM, three KDC exchanges and one HTTP round trip for
//! Kerberos, before the one request that carries the query. The rules that keep reuse safe:
//!
//! - An entry is keyed by the address, the TLS settings, the host name and a keyed hash of
//!   every field of the credential. A session is never handed to a poll with a different
//!   credential, and storing a session or ticket for a target drops every entry that target
//!   has under another credential, so a changed password takes effect at once.
//! - A session is kept for [`MAX_IDLE`] after its last use and [`MAX_AGE`] after its login,
//!   so the target re-checks the account at least that often. A ticket is used until
//!   [`TICKET_MARGIN`] before the KDC's end time.
//! - At most [`MAX_PER_TARGET`] idle sessions per key and [`MAX_ENTRIES`] in all; the oldest
//!   go first.
//! - Any authentication failure drops everything held for that key.
//!
//! The session itself is only ever used by one poll at a time: it is taken out while in use.

use super::Session;
use super::WinrmTarget;
use super::kerberos::ServiceTicket;
use probeward_model::Credential;
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Below the two minutes after which Windows (HTTP.sys) closes an idle connection by
/// default, so a kept session is rarely found closed.
pub(crate) const MAX_IDLE: Duration = Duration::from_secs(90);
pub(crate) const MAX_AGE: Duration = Duration::from_secs(15 * 60);
pub(crate) const MAX_PER_TARGET: usize = 2;
pub(crate) const MAX_ENTRIES: usize = 256;
pub(crate) const TICKET_MARGIN: chrono::TimeDelta = chrono::TimeDelta::minutes(5);

pub(crate) type Key = [u8; 32];

struct Idle {
    key: Key,
    target: Key,
    session: Session,
    used: Instant,
}

struct Cached {
    key: Key,
    target: Key,
    ticket: ServiceTicket,
}

pub(crate) struct Pool {
    salt: [u8; 32],
    idle: Mutex<Vec<Idle>>,
    tickets: Mutex<Vec<Cached>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn put_field(h: &mut Sha256, s: &str) {
    h.update((s.len() as u64).to_le_bytes());
    h.update(s.as_bytes());
}

impl Pool {
    pub(crate) fn new() -> Self {
        // A per-process key, so the hash of a password held here is useless outside it.
        let salt = super::random_bytes::<32>().unwrap_or_else(|_| {
            let t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            Sha256::digest(t.to_le_bytes()).into()
        });
        Self {
            salt,
            idle: Mutex::new(Vec::new()),
            tickets: Mutex::new(Vec::new()),
        }
    }

    /// The target alone (without the credential), and the target with the credential.
    pub(crate) fn keys(&self, t: &WinrmTarget) -> (Key, Key) {
        let mut h = Sha256::new();
        h.update(self.salt);
        put_field(&mut h, &t.addr.to_string());
        put_field(&mut h, if t.https { "https" } else { "http" });
        put_field(&mut h, t.host.as_deref().unwrap_or(""));
        put_field(
            &mut h,
            if t.accept_self_signed {
                "any-cert"
            } else {
                "verify"
            },
        );
        let target: Key = h.clone().finalize().into();
        match &t.credential {
            Credential::Windows {
                username,
                password,
                domain,
                realm,
                kdc,
                auth,
                tls_accept_self_signed,
            } => {
                put_field(&mut h, "windows");
                put_field(&mut h, username);
                put_field(&mut h, password);
                put_field(&mut h, domain.as_deref().unwrap_or("\u{0}"));
                put_field(&mut h, realm.as_deref().unwrap_or("\u{0}"));
                put_field(&mut h, kdc.as_deref().unwrap_or("\u{0}"));
                put_field(&mut h, &format!("{auth:?}"));
                put_field(&mut h, if *tls_accept_self_signed { "1" } else { "0" });
            }
            other => put_field(&mut h, other.kind()),
        }
        (target, h.finalize().into())
    }

    /// An idle session for this key that is still within its limits.
    pub(crate) fn take(&self, key: &Key, now: Instant) -> Option<Session> {
        let mut idle = lock(&self.idle);
        idle.retain(|e| fresh(e, now));
        let i = idle.iter().rposition(|e| e.key == *key)?;
        Some(idle.swap_remove(i).session)
    }

    pub(crate) fn put(&self, target: Key, key: Key, session: Session, now: Instant) {
        if session.closed || now.duration_since(session.logged_in) >= MAX_AGE {
            return;
        }
        let mut idle = lock(&self.idle);
        idle.retain(|e| fresh(e, now) && (e.target != target || e.key == key));
        let mine = idle.iter().filter(|e| e.key == key).count();
        if mine >= MAX_PER_TARGET {
            return;
        }
        if idle.len() >= MAX_ENTRIES
            && let Some(oldest) = idle
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.used)
                .map(|(i, _)| i)
        {
            idle.swap_remove(oldest);
        }
        idle.push(Idle {
            key,
            target,
            session,
            used: now,
        });
        drop(idle);
        lock(&self.tickets).retain(|c| c.target != target || c.key == key);
    }

    pub(crate) fn ticket(
        &self,
        key: &Key,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Option<ServiceTicket> {
        let mut tickets = lock(&self.tickets);
        tickets.retain(|c| c.ticket.expires - TICKET_MARGIN > now);
        tickets
            .iter()
            .find(|c| c.key == *key)
            .map(|c| c.ticket.clone())
    }

    pub(crate) fn put_ticket(&self, target: Key, key: Key, ticket: ServiceTicket) {
        let mut tickets = lock(&self.tickets);
        tickets.retain(|c| c.target != target);
        if tickets.len() >= MAX_ENTRIES {
            tickets.remove(0);
        }
        tickets.push(Cached {
            key,
            target,
            ticket,
        });
        drop(tickets);
        lock(&self.idle).retain(|e| e.target != target || e.key == key);
    }

    /// Drop everything held for this key, after an authentication failure.
    pub(crate) fn forget(&self, key: &Key) {
        lock(&self.idle).retain(|e| e.key != *key);
        lock(&self.tickets).retain(|c| c.key != *key);
    }

    #[cfg(test)]
    pub(crate) fn counts(&self) -> (usize, usize) {
        (lock(&self.idle).len(), lock(&self.tickets).len())
    }
}

fn fresh(e: &Idle, now: Instant) -> bool {
    !e.session.closed
        && now.duration_since(e.used) < MAX_IDLE
        && now.duration_since(e.session.logged_in) < MAX_AGE
}
