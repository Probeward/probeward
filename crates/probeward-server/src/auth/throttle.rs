//! Login back-off per username and per source address.
//!
//! After [`USER_FREE_ATTEMPTS`] consecutive failures for one username (or
//! [`ADDRESS_FREE_ATTEMPTS`] from one address) every further attempt must wait
//! `2^(failures - free)` seconds after the previous failure, capped at [`MAX_DELAY_SECS`].
//! Attempts made while waiting are refused with 429 without checking the password, so they
//! cannot be used to guess and do not extend the wait. A successful login clears the
//! username's counter; failures older than [`RESET_AFTER_SECS`] are forgotten.

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::http::StatusCode;
use chrono::TimeDelta;
use probeward_model::Timestamp;
use probeward_store::ThrottleState;
use std::net::IpAddr;

pub const USER_FREE_ATTEMPTS: u32 = 5;
pub const ADDRESS_FREE_ATTEMPTS: u32 = 20;
pub const MAX_DELAY_SECS: i64 = 15 * 60;
pub const RESET_AFTER_SECS: i64 = 60 * 60;

pub fn user_key(username: &str) -> String {
    format!("user:{}", username.trim().to_lowercase())
}

pub fn address_key(ip: IpAddr) -> String {
    format!("ip:{ip}")
}

/// When the next attempt is allowed, or `None` if it is allowed now.
pub fn wait_until(state: &ThrottleState, free: u32) -> Option<Timestamp> {
    if state.consecutive_failures < free {
        return None;
    }
    let exp = (state.consecutive_failures - free).min(20);
    let secs = (1i64 << exp).min(MAX_DELAY_SECS);
    Some(state.last_failure_at + TimeDelta::seconds(secs))
}

/// The keys an attempt is counted against.
pub fn keys(username: &str, ip: Option<IpAddr>) -> Vec<(String, u32)> {
    let mut k = vec![(user_key(username), USER_FREE_ATTEMPTS)];
    if let Some(ip) = ip {
        k.push((address_key(ip), ADDRESS_FREE_ATTEMPTS));
    }
    k
}

/// Refuse with 429 if any key is waiting.
pub async fn check(state: &AppState, keys: &[(String, u32)]) -> ApiResult<()> {
    let now = state.now();
    let throttle = state.store.login_throttle();
    let mut retry: Option<i64> = None;
    for (key, free) in keys {
        let Some(s) = throttle.get(key).await? else {
            continue;
        };
        if (now - s.last_failure_at).num_seconds() > RESET_AFTER_SECS {
            throttle.clear(key).await?;
            continue;
        }
        if let Some(until) = wait_until(&s, *free)
            && until > now
        {
            let secs = (until - now).num_seconds().max(1);
            retry = Some(retry.map_or(secs, |r| r.max(secs)));
        }
    }
    match retry {
        None => Ok(()),
        Some(secs) => {
            let mut e = ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_attempts",
                format!("too many failed attempts; try again in {secs} seconds"),
            );
            e.detail.retry_after_secs = Some(secs as u64);
            Err(e)
        }
    }
}

pub async fn record_failure(state: &AppState, keys: &[(String, u32)]) -> ApiResult<()> {
    let now = state.now();
    for (key, _) in keys {
        state
            .store
            .login_throttle()
            .record_failure(key, now)
            .await?;
    }
    Ok(())
}

pub async fn clear_user(state: &AppState, username: &str) -> ApiResult<()> {
    state
        .store
        .login_throttle()
        .clear(&user_key(username))
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    #[test]
    fn back_off_doubles_and_is_capped() {
        let t = Utc::now();
        let s = |n| ThrottleState {
            consecutive_failures: n,
            first_failure_at: t,
            last_failure_at: t,
        };
        assert_eq!(wait_until(&s(4), 5), None);
        assert_eq!(wait_until(&s(5), 5), Some(t + TimeDelta::seconds(1)));
        assert_eq!(wait_until(&s(7), 5), Some(t + TimeDelta::seconds(4)));
        assert_eq!(
            wait_until(&s(60), 5),
            Some(t + TimeDelta::seconds(MAX_DELAY_SECS))
        );
    }
}
