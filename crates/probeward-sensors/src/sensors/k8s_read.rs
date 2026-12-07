//! What the pod, claim and cron job sensors share beyond [`super::k8s_common`]: reading one named
//! object that may not exist, the times the API writes, label selectors, and channels that may be
//! unknown.

use crate::error::ProtoError;
use crate::proto::kube::{KubeClient, KubeEndpoint, status_error};
use chrono::{DateTime, Utc};
use probeward_model::{ChannelValue, Timestamp};
use serde::de::DeserializeOwned;

/// A label selector is at most this long. The API server accepts longer ones, but a sensor that
/// needs more is better split.
const MAX_SELECTOR: usize = 512;

/// GET one object by its path: `None` when the server says it does not exist (404), so that a
/// sensor can report a missing object as a reading. Anything else but 2xx fails as usual.
pub(crate) async fn get_object<T: DeserializeOwned>(
    client: &dyn KubeClient,
    endpoint: &KubeEndpoint,
    path: &str,
) -> Result<Option<T>, ProtoError> {
    let resp = client.get(endpoint, path).await?;
    match resp.status {
        404 => Ok(None),
        s if (200..300).contains(&s) => serde_json::from_slice(&resp.body).map(Some).map_err(|e| {
            ProtoError::protocol(format!(
                "the answer to {path} is not what the Kubernetes API sends: {e}"
            ))
        }),
        _ => Err(status_error(path, &resp)),
    }
}

/// A time the API wrote (RFC 3339).
pub(crate) fn time(text: Option<&str>) -> Option<Timestamp> {
    DateTime::parse_from_rfc3339(text?.trim())
        .ok()
        .map(|t| t.with_timezone(&Utc))
}

/// Seconds from `then` to `now`; a time a little in the future (clocks differ) counts as now.
pub(crate) fn secs_since(now: Timestamp, then: Timestamp) -> f64 {
    ((now - then).num_milliseconds() as f64 / 1000.0).max(0.0)
}

pub(crate) fn opt(key: &str, v: Option<f64>) -> ChannelValue {
    match v {
        Some(v) => ChannelValue::new(key, v),
        None => ChannelValue::unknown(key),
    }
}

/// A label selector as `kubectl -l` takes it (`app=web`, `tier in (a,b),!canary`). Only its
/// characters are checked here; the API server judges the grammar and says what it did not
/// understand.
pub(crate) fn validate_selector(selector: &str) -> Result<(), String> {
    let s = selector.trim();
    if s.is_empty() {
        return Err("must not be empty: give a label selector such as app=web".into());
    }
    if s.len() > MAX_SELECTOR {
        return Err(format!("must be at most {MAX_SELECTOR} characters"));
    }
    let ok = s.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '-' | '_' | '.' | '/' | '=' | '!' | ',' | '(' | ')' | ' ')
    });
    if ok {
        Ok(())
    } else {
        Err(
            "may hold only letters, digits, spaces and - _ . / = ! , ( ): a label selector such \
             as app=web or tier in (front,back)"
                .into(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selectors_are_checked_for_their_characters() {
        for good in [
            "app=web-ok",
            "app.kubernetes.io/name=shop,tier!=cache",
            "tier in (front, back),!canary",
            "env",
        ] {
            assert!(validate_selector(good).is_ok(), "{good}");
        }
        for bad in ["", "  ", "app=web&x=y", "app=we\nb", "app=\"web\"", "a;b"] {
            assert!(validate_selector(bad).is_err(), "{bad:?}");
        }
        assert!(validate_selector(&"a".repeat(513)).is_err());
    }

    #[test]
    fn times_are_read_and_compared() {
        let now = time(Some("2026-12-07T09:25:41Z")).expect("now");
        let then = time(Some("2026-12-07T09:25:03Z")).expect("then");
        assert_eq!(secs_since(now, then), 38.0);
        assert_eq!(secs_since(then, now), 0.0);
        assert!(time(Some("yesterday")).is_none());
        assert!(time(None).is_none());
    }
}
