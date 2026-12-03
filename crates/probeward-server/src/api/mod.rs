//! Handlers of `/api/v1`, one module per resource.

pub mod access;
pub mod anomalies;
pub mod auth;
pub mod calendars;
pub mod config_files;
pub mod controls;
pub mod credentials;
pub mod destinations;
pub mod discovery;
pub mod events;
pub mod incidents;
pub mod kinds;
pub mod logs;
pub mod metrics;
pub mod mibs;
pub mod nodes;
pub mod oidc;
pub mod probes;
pub mod push;
pub mod sensor_events;
pub mod settings;
pub mod setup;
pub mod system;
pub mod tokens;
pub mod topology;
pub mod tree;
pub mod users;
pub mod warden;
pub mod wardens;

use crate::error::{ApiError, ApiResult};
use crate::events::ServerEvent;
use crate::state::AppState;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Tell connected clients the tree changed, with the revision as of now.
///
/// The access topology is reloaded first, so that a live stream filtering the events after this
/// one already knows where a moved node hangs now.
pub async fn publish_tree_changed(state: &AppState) {
    if let Err(e) = state.topology.reload(&state.store).await {
        tracing::warn!(error = ?e.detail.message, "could not reload the tree for access checks");
    }
    match state.store.tree().revision().await {
        Ok(revision) => state.events.publish(ServerEvent::TreeChanged { revision }),
        Err(e) => tracing::warn!(error = %e, "could not read the configuration revision"),
    }
}

/// Held from before a change that can narrow what someone may see (a grant or role removed, a
/// node moved or deleted, a session ended) until the change is announced.
///
/// A live stream judges every event under the read side of the same lock, so an event is judged
/// either before the change is committed or after it is announced, never against the old access
/// once the change is visible. Dropping the guard moves the access generation first, also when
/// the handler fails half-way, so open streams re-read the access in any case.
#[must_use = "the change is only covered while the guard lives"]
pub struct AccessChange {
    generation: std::sync::Arc<std::sync::atomic::AtomicU64>,
    _gate: tokio::sync::OwnedRwLockWriteGuard<()>,
}

impl Drop for AccessChange {
    fn drop(&mut self) {
        // Runs before the fields drop, so the gate opens only after the generation moved.
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Start a change that can narrow access; see [`AccessChange`].
pub async fn access_change(state: &AppState) -> AccessChange {
    let gate = state.access_gate.clone().write_owned().await;
    AccessChange {
        generation: state.access_generation.clone(),
        _gate: gate,
    }
}

/// Tell the live streams of `user` (or everyone's, for `None`) that grants changed.
pub fn publish_access_changed(state: &AppState, user: Option<probeward_model::UserId>) {
    state
        .access_generation
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    state.events.publish(ServerEvent::AccessChanged {
        user_id: user.map(|u| u.0),
    });
}

/// Cursors are opaque to clients: base64url of `timestamp|key`.
pub fn encode_cursor(at: DateTime<Utc>, key: &str) -> String {
    data_encoding::BASE64URL_NOPAD.encode(format!("{}|{key}", at.to_rfc3339()).as_bytes())
}

pub fn decode_cursor(s: &str) -> ApiResult<(DateTime<Utc>, String)> {
    let bad = || ApiError::field("cursor", "is not a cursor returned by this API");
    let bytes = data_encoding::BASE64URL_NOPAD
        .decode(s.as_bytes())
        .map_err(|_| bad())?;
    let text = String::from_utf8(bytes).map_err(|_| bad())?;
    let (at, key) = text.split_once('|').ok_or_else(bad)?;
    let at = DateTime::parse_from_rfc3339(at)
        .map_err(|_| bad())?
        .with_timezone(&Utc);
    Ok((at, key.to_owned()))
}

/// The version a client last saw; required on every update and delete of a versioned object.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, ToSchema, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct VersionParam {
    /// The object's `version` as last read. A mismatch answers 409 with the current version.
    pub version: i64,
}

/// A body that carries only the version.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct VersionBody {
    pub version: i64,
}

/// Answer for a successful action with nothing else to say.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub struct Accepted {
    #[schema(example = true)]
    pub accepted: bool,
}

impl Accepted {
    pub fn yes() -> axum::Json<Accepted> {
        axum::Json(Accepted { accepted: true })
    }
}

/// Map a store version conflict to 409 with the version the object has now.
pub fn with_current_version(e: probeward_store::Error, current: Option<i64>) -> ApiError {
    match e {
        probeward_store::Error::VersionConflict { entity, id, .. } => ApiError::version_conflict(
            format!("{entity} {id} was changed by someone else; reload it and try again"),
            current,
        ),
        other => ApiError::from(other),
    }
}

/// For PATCH fields where absent means "leave" and `null` means "clear": absent stays `None`
/// (with `#[serde(default)]`), `null` becomes `Some(None)`.
pub fn double_option<'de, T, D>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

/// Parse a comma-separated list query parameter.
pub fn split_list(s: &Option<String>) -> Option<Vec<String>> {
    s.as_ref().map(|s| {
        s.split(',')
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty())
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursors_round_trip_and_reject_junk() {
        let at = Utc::now();
        let c = encode_cursor(at, "42");
        let (back, key) = decode_cursor(&c).unwrap();
        assert_eq!(back, at);
        assert_eq!(key, "42");
        assert!(decode_cursor("!!").is_err());
        assert!(decode_cursor(&data_encoding::BASE64URL_NOPAD.encode(b"nobar")).is_err());
    }
}
