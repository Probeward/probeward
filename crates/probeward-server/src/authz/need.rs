//! What a route needs, declared in the route table, and the guard that enforces it.
//! How to declare it is in `docs/dev/route-access.md`.

use super::{Action, Node, not_found_entity};
use crate::auth::Ctx;
use crate::error::ApiError;
use crate::state::AppState;
use axum::extract::{FromRequestParts, RawPathParams, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use probeward_model::{DeviceId, GroupId, ProbeId, SensorId};
use probeward_store::{Placed, Placement};
use std::sync::atomic::Ordering;
use uuid::Uuid;

/// The object a route acts on, found from its path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Locate {
    /// `{id}` is a probe.
    Probe,
    /// `{id}` is a group.
    Group,
    /// `{id}` is a device.
    Device,
    /// `{id}` is a sensor.
    Sensor,
    /// `{kind}/{id}`: probe, group, device or sensor.
    Node,
    /// `{id}` is an incident; it hangs on its sensor, device or probe.
    Incident,
    /// `{id}` is a maintenance window; it hangs on its node.
    Window,
    /// `{id}` is a discovery job; it hangs on its target group, or its probe.
    DiscoveryJob,
    /// `{id}` is a topology scan; it hangs on its group, or its probe.
    TopologyScan,
    /// `{id}` is a dependency; it belongs to its dependent sensor or device.
    Dependency,
    /// `{id}` is a Warden's maintenance session; it hangs on its incident's sensor.
    MaintenanceSession,
}

/// What a route needs from the caller. Every route in the table declares one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Need {
    /// Anyone, logged in or not.
    Public,
    /// A session that passed the password and waits for its second factor.
    Pending,
    /// Any signed-in user, whatever their grants: their own account and tokens, and shared
    /// definitions every user may read (sensor kinds, schedules, time zones).
    Session,
    /// `action` outside the tree: users, credentials, settings, the audit record.
    Global(Action),
    /// `action` on the object named by the path. 404 when the caller cannot see it.
    On(Action, Locate),
    /// `action` on an object named in the request body or query; the handler checks it with
    /// [`crate::authz::Authz::require`] before acting.
    Body(Action),
    /// A list or aggregate: the handler computes it over what the caller can read.
    Listing,
    /// A Warden with its own token (`Bearer pww_...`), checked by the handler. No user session
    /// or API token is accepted, and the Warden's token is accepted nowhere else.
    Warden,
}

impl Need {
    /// For the OpenAPI document (`x-probeward-access`).
    pub fn describe(self) -> String {
        match self {
            Need::Public => "public".into(),
            Need::Pending => "pending".into(),
            Need::Session => "session".into(),
            Need::Global(a) => format!("{} (global)", a.as_str()),
            Need::On(a, l) => format!("{} on the {}", a.as_str(), locate_name(l)),
            Need::Body(a) => format!("{} on the node in the request", a.as_str()),
            Need::Listing => "read (filtered to what the caller can see)".into(),
            Need::Warden => "a Warden's token".into(),
        }
    }

    /// Whether the route needs a fully signed-in caller.
    pub fn signed_in(self) -> bool {
        !matches!(self, Need::Public | Need::Pending | Need::Warden)
    }

    /// The action the route may use at most, for documentation and the route tests.
    pub fn action(self) -> Option<Action> {
        match self {
            Need::Global(a) | Need::On(a, _) | Need::Body(a) => Some(a),
            Need::Listing => Some(Action::Read),
            _ => None,
        }
    }
}

fn locate_name(l: Locate) -> &'static str {
    match l {
        Locate::Probe => "probe",
        Locate::Group => "group",
        Locate::Device => "device",
        Locate::Sensor => "sensor",
        Locate::Node => "node",
        Locate::Incident => "incident",
        Locate::Window => "maintenance window",
        Locate::DiscoveryJob => "discovery job",
        Locate::TopologyScan => "topology scan",
        Locate::Dependency => "dependency",
        Locate::MaintenanceSession => "maintenance session",
    }
}

fn node_of(kind: &str, id: Uuid) -> Option<Node> {
    match kind {
        "probe" | "probes" => Some(Node::Probe(ProbeId(id))),
        "group" | "groups" => Some(Node::Group(GroupId(id))),
        "device" | "devices" => Some(Node::Device(DeviceId(id))),
        "sensor" | "sensors" => Some(Node::Sensor(SensorId(id))),
        _ => None,
    }
}

/// The most specific node of a placement.
pub fn placement_node(p: Placement) -> Option<Node> {
    match p {
        Placement {
            sensor: Some(s), ..
        } => Some(Node::Sensor(s)),
        Placement {
            device: Some(d), ..
        } => Some(Node::Device(d)),
        Placement { group: Some(g), .. } => Some(Node::Group(g)),
        Placement { probe: Some(p), .. } => Some(Node::Probe(p)),
        _ => None,
    }
}

/// The node an incident, window, discovery job or dependency hangs on; `None` when it is gone.
pub async fn node_of_placed(
    state: &AppState,
    what: Placed,
    id: Uuid,
) -> crate::error::ApiResult<Option<Node>> {
    Ok(state
        .store
        .grants()
        .locate(what, id)
        .await?
        .and_then(placement_node))
}

/// Find the node the route acts on. `Err` is the answer to give (404).
async fn locate(
    state: &AppState,
    what: Locate,
    params: &[(String, String)],
) -> Result<Node, ApiError> {
    let get = |k: &str| params.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    let raw_id = get("id").unwrap_or_default();
    // A malformed id is answered by the handler's own extractor; here it simply is not found.
    let Ok(id) = Uuid::parse_str(raw_id) else {
        return Err(ApiError::not_found(
            "no such resource: the path has a malformed identifier",
        ));
    };
    let placed = |p: Placed, entity: &'static str| async move {
        match state.store.grants().locate(p, id).await? {
            Some(pl) => placement_node(pl).ok_or_else(|| not_found_entity(entity, id)),
            None => Err(not_found_entity(entity, id)),
        }
    };
    match what {
        Locate::Probe => Ok(Node::Probe(ProbeId(id))),
        Locate::Group => Ok(Node::Group(GroupId(id))),
        Locate::Device => Ok(Node::Device(DeviceId(id))),
        Locate::Sensor => Ok(Node::Sensor(SensorId(id))),
        Locate::Node => {
            let kind = get("kind").unwrap_or_default();
            node_of(kind, id).ok_or_else(|| not_found_entity("node", id))
        }
        Locate::Incident => placed(Placed::Incident, "incident").await,
        Locate::Window => placed(Placed::MaintenanceWindow, "maintenance window").await,
        Locate::DiscoveryJob => placed(Placed::DiscoveryJob, "discovery job").await,
        Locate::TopologyScan => placed(Placed::TopologyScan, "topology scan").await,
        Locate::Dependency => placed(Placed::Dependency, "dependency").await,
        Locate::MaintenanceSession => {
            placed(Placed::MaintenanceSession, "maintenance session").await
        }
    }
}

/// Route guard: 401 without the right kind of session, 404 for an object outside the caller's
/// scope, 403 without the action. For routes whose check is in the handler, counts successful
/// requests that made no access decision, like the audit check does for changes.
pub async fn guard(
    need: Need,
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let ctx = req.extensions().get::<Ctx>().cloned();
    let session = ctx.as_ref().and_then(|c| c.session.as_ref());
    match need {
        // The handler authenticates the Warden; the context built no user for this path.
        Need::Public | Need::Warden => return next.run(req).await,
        Need::Pending => {
            return match session {
                Some(s) if !s.authenticated() => next.run(req).await,
                _ => ApiError::unauthenticated(
                    "no login is waiting for a second factor; log in again",
                )
                .into_response(),
            };
        }
        _ => {}
    }
    let authz = match (session, ctx.as_ref().and_then(|c| c.authz.clone())) {
        (Some(s), Some(a)) if s.authenticated() => a,
        (Some(s), _) if !s.authenticated() => {
            return ApiError::unauthenticated("the second factor is still required")
                .into_response();
        }
        _ => return ApiError::unauthenticated("log in first").into_response(),
    };
    let verdict = match need {
        Need::Global(a) => authz.require_global(a),
        Need::On(a, what) => {
            let (mut parts, body) = req.into_parts();
            let params = RawPathParams::from_request_parts(&mut parts, &state)
                .await
                .map(|p| {
                    p.iter()
                        .map(|(k, v)| (k.to_owned(), v.to_owned()))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let req = Request::from_parts(parts, body);
            let checked = match locate(&state, what, &params).await {
                Ok(node) => authz.require(a, node),
                Err(e) => Err(e),
            };
            return match checked {
                Ok(()) => next.run(req).await,
                Err(e) => e.into_response(),
            };
        }
        _ => Ok(()),
    };
    if let Err(e) = verdict {
        return e.into_response();
    }
    let in_handler = matches!(need, Need::Body(_) | Need::Listing);
    authz.checked.store(false, Ordering::Relaxed);
    let path = crate::auth::loggable_path(req.uri().path());
    let method = req.method().clone();
    let resp = next.run(req).await;
    if in_handler && resp.status().is_success() && !authz.checked.load(Ordering::Relaxed) {
        state.authz_misses.fetch_add(1, Ordering::Relaxed);
        tracing::error!(%method, path, "a route that checks access in its handler made no access decision");
    }
    resp
}
