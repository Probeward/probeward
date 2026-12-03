//! `GET /api/v1/events`: live updates as server-sent events.
//!
//! Each event's SSE `event:` field is the `type` of [`ServerEvent`] and `data:` is its JSON. A
//! client that falls more than [`crate::events::EventBus::CAPACITY`] events behind gets one
//! `resync` event and should reload what it shows. A comment line is sent at once on connect,
//! so the response headers and the first bytes reach the browser (and any proxy) immediately
//! instead of with the first event, and again every [`KEEP_ALIVE_SECS`] so proxies keep the
//! connection open. The session is checked again every
//! [`SESSION_RECHECK_SECS`]; the stream ends once it has expired or been logged out, and the
//! browser's reconnect then gets a 401.
//!
//! Every event is checked against the caller's access as it is when the event is sent. A change
//! that can narrow access holds [`crate::api::AccessChange`] from before its commit until it is
//! announced, and each event is judged under the read side of the same lock: once the change is
//! committed, the next event is judged only after the stream has re-read the session, the user,
//! the grants and the tree. Nothing about a node the caller can no longer see is sent after
//! that. A stream whose session ended or whose user was disabled ends there; the browser's
//! reconnect then gets a 401.

use crate::auth::Ctx;
use crate::authz::{Authz, Node};
use crate::error::{ApiResult, ErrorBody};
use crate::events::ServerEvent;
use crate::state::AppState;
use axum::extract::State;
use axum::response::sse::{Event, KeepAlive, Sse};
use futures_util::Stream;
use futures_util::StreamExt;
use futures_util::stream;
use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::broadcast::{Receiver, error::RecvError};
use tokio::time::{Interval, MissedTickBehavior};

pub const KEEP_ALIVE_SECS: u64 = 15;
pub const SESSION_RECHECK_SECS: u64 = 60;

struct Conn {
    rx: Receiver<ServerEvent>,
    recheck: Interval,
    state: AppState,
    token: Arc<str>,
    closing: tokio::sync::watch::Receiver<bool>,
    user: probeward_model::UserId,
    authz: Authz,
    /// [`AppState::access_generation`] when `authz` was loaded.
    generation: u64,
}

impl Conn {
    /// Reload the caller's access if grants, sessions or the tree changed since it was loaded.
    /// `false` when the session or the user can no longer use the stream.
    async fn refresh(&mut self) -> bool {
        let generation = self.state.access_generation.load(Ordering::Acquire);
        let topology_moved = self
            .state
            .topology
            .cached()
            .is_some_and(|t| !Arc::ptr_eq(&t, &self.authz.topology));
        if generation == self.generation && !topology_moved {
            return true;
        }
        // Logging out, a password change and an administrator's reset end sessions; the stream
        // of an ended session must not outlive it until the next periodic check.
        match self
            .state
            .store
            .sessions()
            .find_valid(&self.token, self.state.now())
            .await
        {
            Ok(Some((s, _))) if s.second_factor_passed => {}
            Ok(_) => return false,
            Err(e) => {
                tracing::warn!(error = %e, "event stream: cannot recheck the session; closing");
                return false;
            }
        }
        let user = match self.state.store.users().get(self.user).await {
            Ok(u) if !u.disabled => u,
            Ok(_) => return false,
            Err(e) => {
                tracing::warn!(error = %e, "event stream: cannot reload access; closing");
                return false;
            }
        };
        match crate::authz::load(&self.state, &user, None).await {
            Ok(a) => {
                self.authz = a;
                self.generation = generation;
                true
            }
            Err(e) => {
                tracing::warn!(error = ?e.detail.message, "event stream: cannot reload access; closing");
                false
            }
        }
    }

    /// Whether the caller may see this event now.
    async fn allows(&self, ev: &ServerEvent) -> bool {
        let az = &self.authz;
        if let ServerEvent::AccessChanged { user_id } = ev {
            return user_id.is_none_or(|u| u == self.user.0);
        }
        if az.sees_everything() {
            return true;
        }
        let placed = |what, id| async move {
            match crate::authz::need::node_of_placed(&self.state, what, id).await {
                Ok(Some(n)) => az.sees(n),
                _ => false,
            }
        };
        match ev {
            ServerEvent::TreeChanged { .. }
            | ServerEvent::SettingsChanged
            | ServerEvent::Resync { .. }
            | ServerEvent::AccessChanged { .. } => true,
            ServerEvent::SensorStatusChanged { sensor_id, .. } => {
                az.sees(Node::Sensor(probeward_model::SensorId(*sensor_id)))
            }
            ServerEvent::IncidentOpened { incident }
            | ServerEvent::IncidentChanged { incident }
            | ServerEvent::IncidentClosed { incident } => az.sees_subject(
                Some(probeward_model::ProbeId(incident.probe_id)),
                incident.device_id.map(probeward_model::DeviceId),
                incident.sensor_id.map(probeward_model::SensorId),
            ),
            ServerEvent::DeliveryStatusChanged { delivery } => match delivery.incident_id {
                Some(i) => placed(probeward_store::Placed::Incident, i).await,
                None => false,
            },
            ServerEvent::DiscoveryProgress { job_id, .. } => {
                placed(probeward_store::Placed::DiscoveryJob, *job_id).await
            }
            ServerEvent::ProbeChanged { probe_id } => {
                az.sees(Node::Probe(probeward_model::ProbeId(*probe_id)))
            }
            ServerEvent::MaintenanceSessionChanged { sensor_id, .. } => {
                az.sees(Node::Sensor(probeward_model::SensorId(*sensor_id)))
            }
        }
    }
}

fn to_sse(ev: &ServerEvent) -> Event {
    match Event::default().event(ev.name()).json_data(ev) {
        Ok(e) => e,
        // Serialising these plain structs cannot fail; an empty event is harmless if it did.
        Err(_) => Event::default().event(ev.name()),
    }
}

async fn next(mut c: Conn) -> Option<(Result<Event, Infallible>, Conn)> {
    loop {
        // Its own receiver, so the future does not hold `c` while another branch returns it,
        // and only a bool out, so no lock guard is held across an await.
        let mut closing = c.closing.clone();
        let closed = async move { closing.wait_for(|closed| *closed).await.is_ok() };
        tokio::select! {
            // The server is shutting down; the browser reconnects to whatever comes next.
            _ = closed => return None,
            r = c.rx.recv() => match r {
                Ok(ev) => {
                    // Waits while a change that narrows access is between its commit and its
                    // announcement; see `crate::api::AccessChange`.
                    let gate = c.state.access_gate.clone().read_owned().await;
                    if !c.refresh().await {
                        return None;
                    }
                    let allowed = c.allows(&ev).await;
                    drop(gate);
                    if allowed {
                        return Some((Ok(to_sse(&ev)), c));
                    }
                }
                Err(RecvError::Lagged(missed)) => {
                    let ev = ServerEvent::Resync { missed };
                    return Some((Ok(to_sse(&ev)), c));
                }
                Err(RecvError::Closed) => return None,
            },
            _ = c.recheck.tick() => {
                let now = c.state.now();
                match c.state.store.sessions().find_valid(&c.token, now).await {
                    Ok(Some((s, _))) if s.second_factor_passed => {}
                    Ok(_) => return None,
                    // A database blip should not drop every live view; check again next time.
                    Err(e) => tracing::warn!(error = %e, "event stream: cannot recheck the session"),
                }
            }
        }
    }
}

#[utoipa::path(get, path = "/api/v1/events", tag = "events",
    responses((status = 200, description = "A text/event-stream of ServerEvent; the SSE event name is the `type`",
               content_type = "text/event-stream", body = ServerEvent),
              (status = 401, body = ErrorBody)))]
pub async fn events(
    State(state): State<AppState>,
    ctx: Ctx,
) -> ApiResult<Sse<impl Stream<Item = Result<Event, Infallible>>>> {
    let user = ctx.user()?.id;
    let authz = ctx.authz()?.clone();
    // Each event is checked as it is sent, in `Conn::allows`.
    authz.mark();
    let token = match &ctx.session {
        Some(s) => s.token.clone(),
        None => return Err(crate::error::ApiError::unauthenticated("log in first")),
    };
    let mut recheck = tokio::time::interval(Duration::from_secs(SESSION_RECHECK_SECS));
    recheck.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // The first tick of an interval fires at once; the session was just checked.
    recheck.reset();
    let conn = Conn {
        rx: state.events.subscribe(),
        closing: state.events.closing(),
        recheck,
        state,
        token,
        user,
        authz,
        // The access in `ctx` was loaded before this handler ran, and a change may have landed
        // in between: no generation matches this, so the first event re-reads everything.
        generation: u64::MAX,
    };
    // Without a first frame the server and proxies in front of it hold the headers back until
    // the first event or keep-alive, and the browser shows the stream as still connecting.
    let hello = stream::once(async { Ok(Event::default().comment("connected")) });
    Ok(Sse::new(hello.chain(stream::unfold(conn, next)))
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(KEEP_ALIVE_SECS))))
}
