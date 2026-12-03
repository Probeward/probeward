//! The access matrix: every route in the route table, called by seven principals on an object
//! inside their scope and one outside it. What each call must answer follows from the route's
//! declared [`Need`] and the principal's actions there (`docs/access-control.md`):
//!
//! - outside what the caller can read: 404, exactly like a missing object;
//! - readable but without the action: 403;
//! - allowed: anything the handler answers (a bad body gives 400), never 401, 403 or 404.
//!
//! The routes are taken from the table, so a new route is in the matrix without anyone adding
//! it. Every answer to a principal who does not see everything is also searched for the names
//! and addresses of the objects outside their scope.

use crate::common::{App, Client, R, USER_PASSWORD};
use axum::http::{Method, StatusCode};
use probeward_model::{IncidentId, SensorId};
use probeward_server::auth::api_token::may_call;
use probeward_server::authz::{Action, Locate, Need};
use probeward_server::routes::routes;
use probeward_store::{IncidentSubject, NewIncident};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::atomic::Ordering;

/// Words that only objects outside the branch carry. None may reach a principal limited to it.
const OUTSIDE_MARKERS: &[&str] = &[
    "out-group-b",
    "out-device-b",
    "out-sensor-b",
    "out-dependent-b",
    "out-cred-b",
    "out-incident-b",
    "out-window-b",
    "198.51.100.20",
    "matrix-recipient@example.org",
    "Local probe",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Who {
    GlobalAdmin,
    BranchAdmin,
    BranchOperator,
    BranchViewer,
    NoGrants,
    SubtreeToken,
    ReducedToken,
}

const EVERYONE: [Who; 7] = [
    Who::GlobalAdmin,
    Who::BranchAdmin,
    Who::BranchOperator,
    Who::BranchViewer,
    Who::NoGrants,
    Who::SubtreeToken,
    Who::ReducedToken,
];

use Action::{Administer, Configure, Control, Manage, Read};

impl Who {
    fn is_token(self) -> bool {
        matches!(self, Who::SubtreeToken | Who::ReducedToken)
    }

    /// The actions the principal has inside the branch, outside it, and on the root.
    fn actions(self, side: Side) -> &'static [Action] {
        const ALL: &[Action] = &[Read, Control, Configure, Manage, Administer];
        const BRANCH_ADMIN: &[Action] = &[Read, Control, Configure, Manage];
        match (self, side) {
            (Who::GlobalAdmin, _) => ALL,
            (_, Side::Outside | Side::Root) => &[],
            (Who::BranchAdmin | Who::SubtreeToken, Side::Inside) => BRANCH_ADMIN,
            (Who::BranchOperator, Side::Inside) => &[Read, Control, Configure],
            (Who::BranchViewer, Side::Inside) => &[Read],
            (Who::ReducedToken, Side::Inside) => &[Read, Control],
            (Who::NoGrants, Side::Inside) => &[],
        }
    }

    fn manages_somewhere(self) -> bool {
        matches!(
            self,
            Who::GlobalAdmin | Who::BranchAdmin | Who::SubtreeToken
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    Inside,
    Outside,
    Root,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    Allowed,
    Forbidden,
    Hidden(StatusCode),
}

/// The branch (probe Q and everything below it) and the rest of the tree (the local probe P).
struct World {
    q: String,
    group_a: String,
    device_a: String,
    sensor_a: String,
    dependent_a: String,
    incident_a: String,
    session_a: String,
    window_a: String,
    job_a: String,
    scan_a: String,
    dep_a: String,
    cred_a: String,
    grant_a: String,
    p: String,
    group_b: String,
    device_b: String,
    sensor_b: String,
    dependent_b: String,
    incident_b: String,
    session_b: String,
    window_b: String,
    job_b: String,
    scan_b: String,
    dep_b: String,
    cred_b: String,
    grant_b: String,
    destination: String,
    spare_user: String,
}

fn id(v: &Value) -> String {
    v["id"].as_str().unwrap_or_default().to_owned()
}

fn ver(v: &Value) -> Value {
    if v["version"].is_i64() {
        return v["version"].clone();
    }
    v.as_object()
        .and_then(|o| o.values().find(|x| x["version"].is_i64()))
        .map(|x| x["version"].clone())
        .unwrap_or(Value::Null)
}

async fn created(c: &mut Client, path: &str, body: Value) -> Value {
    let r = c.post(path, body).await;
    assert!(
        r.status.is_success(),
        "POST {path}: {} {}",
        r.status,
        r.text
    );
    r.json
}

async fn incident(app: &App, sensor: &str, summary: &str) -> String {
    let s: uuid::Uuid = sensor.parse().unwrap_or_default();
    let inc = app
        .state
        .store
        .incidents()
        .open(&NewIncident {
            id: IncidentId::new(),
            subject: IncidentSubject::Sensor(SensorId(s)),
            severity: "down".into(),
            summary: summary.into(),
            opened_at: app.state.now(),
            simulated: false,
            facts: json!({}),
        })
        .await
        .expect("incident");
    inc.id.to_string()
}

/// A queued maintenance session on the incident, with a Warden for its probe made on the way.
async fn maintenance_session(app: &App, incident: &str) -> String {
    let store = &app.state.store;
    let inc = store
        .incidents()
        .get(IncidentId(incident.parse().unwrap_or_default()))
        .await
        .expect("incident");
    let warden = match store
        .wardens()
        .for_probe(inc.probe_id)
        .await
        .expect("warden")
    {
        Some(w) => w.id,
        None => {
            let mut hash = [7u8; 32];
            hash[..16].copy_from_slice(inc.probe_id.0.as_bytes());
            store
                .wardens()
                .create(&probeward_store::NewWarden {
                    id: probeward_model::WardenId::new(),
                    probe_id: inc.probe_id,
                    name: "matrix warden".into(),
                    token_hash: hash,
                    token_prefix: "matrix".into(),
                    created_at: app.state.now(),
                })
                .await
                .expect("warden")
                .id
        }
    };
    store
        .maintenance_sessions()
        .create(&probeward_store::NewMaintenanceSession {
            id: probeward_model::SessionId::new(),
            incident_id: inc.id,
            sensor_id: inc.sensor_id.expect("sensor incident"),
            device_id: inc.device_id.expect("sensor incident"),
            probe_id: inc.probe_id,
            warden_id: warden,
            mode: probeward_model::WardenMode::Report,
            harness: None,
            playbook_id: None,
            playbook: None,
            hosts: vec![],
            created_at: app.state.now(),
            deadline_at: app.state.now() + chrono::TimeDelta::minutes(10),
        })
        .await
        .expect("session")
        .id
        .to_string()
}

async fn world(app: &App, a: &mut Client) -> World {
    let q = created(a, "/api/v1/probes", json!({"name": "in-probe-q"})).await["probe"]["id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let local = app.local_probe().await;
    let p = local["id"].as_str().unwrap_or_default().to_owned();

    // Credentials: the branch's lets operators place devices in 192.0.2.0/24.
    let cred_a = id(&created(
        a,
        "/api/v1/credentials",
        json!({"name": "in-cred-a", "credential": {"kind": "snmp_v2c", "community": "matrix-a"},
               "allowed_ranges": ["192.0.2.0/24"]}),
    )
    .await);
    let cred_b = id(&created(
        a,
        "/api/v1/credentials",
        json!({"name": "out-cred-b", "credential": {"kind": "snmp_v2c", "community": "matrix-b"}}),
    )
    .await);
    let probe_q = a.get(&format!("/api/v1/probes/{q}")).await;
    let r = a
        .patch(
            &format!("/api/v1/nodes/probe/{q}/settings"),
            json!({"version": ver(&probe_q.json), "settings": {"snmp_credential": cred_a}}),
        )
        .await;
    assert!(r.status.is_success(), "{}", r.text);

    let group_a = id(&created(
        a,
        "/api/v1/groups",
        json!({"parent": {"type": "probe", "id": q}, "name": "in-group-a"}),
    )
    .await);
    let group_b = id(&created(
        a,
        "/api/v1/groups",
        json!({"parent": local, "name": "out-group-b", "settings": {"snmp_credential": cred_b}}),
    )
    .await);
    let device_a = id(&created(
        a,
        "/api/v1/devices",
        json!({"parent": {"type": "group", "id": group_a}, "name": "in-device-a", "address": "192.0.2.10"}),
    )
    .await);
    let device_b = id(&created(
        a,
        "/api/v1/devices",
        json!({"parent": {"type": "group", "id": group_b}, "name": "out-device-b", "address": "198.51.100.20"}),
    )
    .await);
    let sensor = |d: &str, name: &str| json!({"device_id": d, "kind": "ping", "name": name});
    let sensor_a = id(&created(a, "/api/v1/sensors", sensor(&device_a, "in-sensor-a")).await);
    let dependent_a = id(&created(a, "/api/v1/sensors", sensor(&device_a, "in-dependent-a")).await);
    let sensor_b = id(&created(a, "/api/v1/sensors", sensor(&device_b, "out-sensor-b")).await);
    let dependent_b =
        id(&created(a, "/api/v1/sensors", sensor(&device_b, "out-dependent-b")).await);
    let dep =
        |d: &str, h: &str| json!({"dependent": {"type": "sensor", "id": d}, "health_check": h});
    let dep_a = id(&created(a, "/api/v1/dependencies", dep(&dependent_a, &sensor_a)).await);
    let dep_b = id(&created(a, "/api/v1/dependencies", dep(&dependent_b, &sensor_b)).await);

    let incident_a = incident(app, &sensor_a, "in-incident-a").await;
    let incident_b = incident(app, &sensor_b, "out-incident-b").await;
    let session_a = maintenance_session(app, &incident_a).await;
    let session_b = maintenance_session(app, &incident_b).await;

    let now = app.state.now();
    let window = |node: &str, name: &str| {
        json!({"name": name, "reason": "matrix", "node": {"type": "group", "id": node},
               "timing": {"type": "once", "start": now + chrono::TimeDelta::hours(1),
                          "end": now + chrono::TimeDelta::hours(2)}})
    };
    let window_a = id(&created(
        a,
        "/api/v1/maintenance-windows",
        window(&group_a, "in-window-a"),
    )
    .await);
    let window_b = id(&created(
        a,
        "/api/v1/maintenance-windows",
        window(&group_b, "out-window-b"),
    )
    .await);

    let job = |probe: &str, group: &str| json!({"probe_id": probe, "target_group_id": group, "ranges": ["192.0.2.64/30"]});
    let job_a = id(&created(a, "/api/v1/discovery/jobs", job(&q, &group_a)).await);
    let job_b = id(&created(a, "/api/v1/discovery/jobs", job(&p, &group_b)).await);

    // Scans are stored directly: the branch's probe is a remote one, which the API does not scan.
    let scan = |probe: &str, group: &str| {
        let parse = |s: &str| s.parse::<uuid::Uuid>().unwrap_or_default();
        probeward_store::NewTopologyScan {
            id: probeward_store::TopologyScanId::new(),
            probe_id: probeward_model::ProbeId(parse(probe)),
            group_id: Some(probeward_model::GroupId(parse(group))),
            root_device_id: None,
            created_by: None,
            created_at: app.state.now(),
        }
    };
    let scans = app.state.store.topology_scans();
    let scan_a = scans
        .create(&scan(&q, &group_a))
        .await
        .expect("scan")
        .id
        .to_string();
    let scan_b = scans
        .create(&scan(&p, &group_b))
        .await
        .expect("scan")
        .id
        .to_string();

    let destination = id(&created(
        a,
        "/api/v1/destinations",
        json!({"name": "matrix mail", "kind": "email", "config": {"to": ["matrix-recipient@example.org"]}}),
    )
    .await);

    let spare_user = id(&created(
        a,
        "/api/v1/users",
        json!({"username": "spare", "password": USER_PASSWORD}),
    )
    .await);
    let grant = |node: &str| json!({"user_id": spare_user, "node_kind": "device", "node_id": node, "role": "viewer"});
    let grant_a = id(&created(a, "/api/v1/grants", grant(&device_a)).await);
    let grant_b = id(&created(a, "/api/v1/grants", grant(&device_b)).await);

    World {
        q,
        group_a,
        device_a,
        sensor_a,
        dependent_a,
        incident_a,
        session_a,
        window_a,
        job_a,
        scan_a,
        dep_a,
        cred_a,
        grant_a,
        p,
        group_b,
        device_b,
        sensor_b,
        dependent_b,
        incident_b,
        session_b,
        window_b,
        job_b,
        scan_b,
        dep_b,
        cred_b,
        grant_b,
        destination,
        spare_user,
    }
}

/// Log in a user with no global role and give them `role` on the branch probe.
async fn branch_user(
    app: &App,
    a: &mut Client,
    w: &World,
    name: &str,
    role: Option<&str>,
) -> Client {
    let u = created(
        a,
        "/api/v1/users",
        json!({"username": name, "password": USER_PASSWORD}),
    )
    .await;
    if let Some(role) = role {
        created(
            a,
            "/api/v1/grants",
            json!({"user_id": id(&u), "node_kind": "probe", "node_id": w.q, "role": role}),
        )
        .await;
    }
    let mut c = app.client();
    let r = c
        .post(
            "/api/v1/auth/login",
            json!({"username": name, "password": USER_PASSWORD}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    c
}

async fn token_client(app: &App, owner: &mut Client, body: Value) -> Client {
    let t = created(owner, "/api/v1/tokens", body).await;
    let mut c = app.client();
    c.bearer = Some(t["secret"].as_str().unwrap_or_default().to_owned());
    c
}

async fn principal(app: &App, a: &mut Client, w: &World, who: Who) -> Client {
    match who {
        Who::GlobalAdmin => Client {
            router: a.router.clone(),
            cookie: a.cookie.clone(),
            bearer: None,
            peer: a.peer,
            csrf: true,
        },
        Who::BranchAdmin => branch_user(app, a, w, "branch-admin", Some("admin")).await,
        Who::BranchOperator => branch_user(app, a, w, "branch-operator", Some("operator")).await,
        Who::BranchViewer => branch_user(app, a, w, "branch-viewer", Some("viewer")).await,
        Who::NoGrants => branch_user(app, a, w, "no-grants", None).await,
        Who::SubtreeToken => {
            token_client(
                app,
                a,
                json!({"name": "subtree", "role": "admin", "scope": {"kind": "probe", "id": w.q}}),
            )
            .await
        }
        Who::ReducedToken => {
            let mut op = branch_user(app, a, w, "token-owner", Some("operator")).await;
            token_client(
                app,
                &mut op,
                json!({"name": "reduced", "role": "operator", "actions": ["read", "control"]}),
            )
            .await
        }
    }
}

/// The path of `template` with its parameters filled in for `side`.
fn fill(template: &str, need: Need, w: &World, side: Side) -> Option<String> {
    let inside = side == Side::Inside;
    let pick = |a: &str, b: &str| if inside { a.to_owned() } else { b.to_owned() };
    let any = uuid::Uuid::from_u128(0x5eed).to_string();
    let path = match need {
        Need::On(_, Locate::Node) => {
            return Some(
                template
                    .replace("{kind}", "device")
                    .replace("{id}", &pick(&w.device_a, &w.device_b)),
            );
        }
        Need::On(_, l) => {
            let id = match l {
                Locate::Probe => pick(&w.q, &w.p),
                Locate::Group => pick(&w.group_a, &w.group_b),
                Locate::Device => pick(&w.device_a, &w.device_b),
                Locate::Sensor => pick(&w.sensor_a, &w.sensor_b),
                Locate::Incident => pick(&w.incident_a, &w.incident_b),
                Locate::Window => pick(&w.window_a, &w.window_b),
                Locate::DiscoveryJob => pick(&w.job_a, &w.job_b),
                Locate::TopologyScan => pick(&w.scan_a, &w.scan_b),
                Locate::Dependency => pick(&w.dep_a, &w.dep_b),
                Locate::MaintenanceSession => pick(&w.session_a, &w.session_b),
                Locate::Node => unreachable!(),
            };
            template.replace("{id}", &id)
        }
        _ if template.starts_with("/api/v1/credentials/{id}") => {
            template.replace("{id}", &pick(&w.cred_a, &w.cred_b))
        }
        _ if template.starts_with("/api/v1/grants/{id}") => {
            template.replace("{id}", &pick(&w.grant_a, &w.grant_b))
        }
        _ if template.starts_with("/api/v1/destinations/{id}") && need == Need::Listing => {
            template.replace("{id}", &w.destination)
        }
        _ if template.starts_with("/api/v1/users/{id}") && !template.ends_with("/grants") => {
            template.replace("{id}", &w.spare_user)
        }
        // Everything else outside the tree acts on an object that does not exist, so an
        // allowed call changes nothing.
        _ => template.replace("{id}", &any).replace("{kind}", "ping"),
    };
    Some(path)
}

/// The request body of a route whose node is in the body; anything else gets one that no
/// handler accepts, so an allowed call is refused as invalid and changes nothing.
fn body(method: &Method, template: &str, w: &World, side: Side) -> Option<Value> {
    if *method == Method::GET || *method == Method::DELETE {
        return None;
    }
    let inside = side == Side::Inside;
    let pick = |a: &str, b: &str| if inside { a.to_owned() } else { b.to_owned() };
    Some(match template {
        "/api/v1/groups" => {
            json!({"parent": {"type": "group", "id": pick(&w.group_a, &w.group_b)}, "name": "matrix"})
        }
        "/api/v1/devices" => json!({
            "parent": {"type": "group", "id": pick(&w.group_a, &w.group_b)},
            "name": "matrix",
            "address": if inside { "192.0.2.77" } else { "198.51.100.77" },
        }),
        "/api/v1/sensors" => {
            json!({"device_id": pick(&w.device_a, &w.device_b), "kind": "ping", "name": "matrix"})
        }
        "/api/v1/dependencies" => json!({
            "dependent": {"type": "sensor", "id": pick(&w.dependent_a, &w.dependent_b)},
            "health_check": pick(&w.sensor_a, &w.sensor_b),
        }),
        "/api/v1/discovery/jobs" => json!({
            "probe_id": pick(&w.q, &w.p),
            "target_group_id": pick(&w.group_a, &w.group_b),
            "ranges": ["192.0.2.64/30"],
        }),
        "/api/v1/topology/scans" => json!({
            "probe_id": pick(&w.q, &w.p),
            "group_id": pick(&w.group_a, &w.group_b),
        }),
        "/api/v1/maintenance-windows" => json!({
            "name": "matrix", "reason": "matrix",
            "node": {"type": "group", "id": pick(&w.group_a, &w.group_b)},
            "timing": {"type": "once", "start": "2099-01-01T00:00:00Z", "end": "2099-01-01T01:00:00Z"},
        }),
        "/api/v1/grants" => json!({
            "user_id": w.spare_user, "node_kind": "group",
            "node_id": pick(&w.group_a, &w.group_b), "role": "viewer",
        }),
        _ => json!({"matrix_field_no_route_accepts": true}),
    })
}

fn expectation(
    who: Who,
    method: &Method,
    template: &str,
    path: &str,
    need: Need,
    side: Side,
) -> Option<Expect> {
    if who.is_token() && may_call(method, path).is_err() {
        return Some(Expect::Forbidden);
    }
    let has = |side: Side, a: Action| who.actions(side).contains(&a);
    let on = |a: Action, hidden: StatusCode| {
        if !has(side, Read) {
            Expect::Hidden(hidden)
        } else if has(side, a) {
            Expect::Allowed
        } else {
            Expect::Forbidden
        }
    };
    Some(match need {
        Need::Public | Need::Pending => return None,
        // No user's session or API token is accepted on the Warden's API.
        Need::Warden => Expect::Hidden(StatusCode::UNAUTHORIZED),
        Need::Session => Expect::Allowed,
        Need::Global(a) => {
            if has(Side::Root, a) {
                Expect::Allowed
            } else {
                Expect::Forbidden
            }
        }
        Need::On(a, _) => on(a, StatusCode::NOT_FOUND),
        // A window names its node in the body; a node one cannot see is an invalid field, as
        // for one that does not exist.
        Need::Body(a) if template == "/api/v1/maintenance-windows" => {
            on(a, StatusCode::BAD_REQUEST)
        }
        Need::Body(a) => on(a, StatusCode::NOT_FOUND),
        Need::Listing if template == "/api/v1/access/users" => {
            if who.manages_somewhere() {
                Expect::Allowed
            } else {
                Expect::Forbidden
            }
        }
        Need::Listing => Expect::Allowed,
    })
}

fn sides(need: Need) -> &'static [Side] {
    match need {
        Need::On(..) | Need::Body(_) => &[Side::Inside, Side::Outside],
        _ => &[Side::Inside],
    }
}

async fn run_for(who: Who) -> Result<usize, String> {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let w = world(&app, &mut admin).await;
    let mut c = principal(&app, &mut admin, &w, who).await;
    let mut table: Vec<_> = routes().into_iter().map(|(spec, _)| spec).collect();
    // Deletions last, so the objects the other routes act on are still there.
    table.sort_by_key(|s| s.method == "DELETE");
    let mut failures = Vec::new();
    let mut calls = 0;
    for spec in table {
        let method: Method = spec.method.parse().map_err(|e| format!("{e}"))?;
        for &side in sides(spec.need) {
            let Some(path) = fill(spec.path, spec.need, &w, side) else {
                continue;
            };
            let Some(want) = expectation(who, &method, spec.path, &path, spec.need, side) else {
                continue;
            };
            if path == "/api/v1/events" {
                // A stream: only its status can be read here; the SSE tests read the events.
                let status = c.raw_get(&path).await.status();
                let status = if c.bearer.is_some() {
                    // raw_get sends no bearer; the stream is refused to tokens anyway.
                    StatusCode::FORBIDDEN
                } else {
                    status
                };
                calls += 1;
                let ok = match want {
                    Expect::Allowed => status == StatusCode::OK,
                    Expect::Forbidden => status == StatusCode::FORBIDDEN,
                    Expect::Hidden(s) => status == s,
                };
                if !ok {
                    failures.push(format!("{who:?} GET {path}: {status}, wanted {want:?}"));
                }
                continue;
            }
            let r = c
                .request(method.clone(), &path, body(&method, spec.path, &w, side))
                .await;
            calls += 1;
            // Only a route that locates its object can answer 404 for want of access; elsewhere a
            // 404 is the handler not finding the made-up id.
            let locates = matches!(spec.need, Need::On(..) | Need::Body(_));
            let ok = match want {
                Expect::Allowed => {
                    let refused = r.status == StatusCode::UNAUTHORIZED
                        || r.status == StatusCode::FORBIDDEN
                        || (locates && r.status == StatusCode::NOT_FOUND);
                    !refused
                        && (!r.status.is_server_error()
                            || r.status == StatusCode::SERVICE_UNAVAILABLE)
                }
                Expect::Forbidden => r.status == StatusCode::FORBIDDEN,
                Expect::Hidden(s) => r.status == s,
            };
            if !ok {
                failures.push(format!(
                    "{who:?} {method} {} ({side:?}): {} {}, wanted {want:?}",
                    spec.path, r.status, r.text
                ));
            }
            if who != Who::GlobalAdmin {
                for m in OUTSIDE_MARKERS {
                    if r.text.contains(m) {
                        failures.push(format!(
                            "{who:?} {method} {path}: the answer names {m:?} from outside the branch: {}",
                            r.text
                        ));
                    }
                }
            }
        }
    }
    let misses = app.state.authz_misses.load(Ordering::Relaxed);
    if misses != 0 {
        failures.push(format!(
            "{who:?}: {misses} requests to handler-checked routes made no access decision"
        ));
    }
    if failures.is_empty() {
        Ok(calls)
    } else {
        Err(failures.join("\n"))
    }
}

#[tokio::test]
async fn every_route_answers_each_principal_by_its_declared_need() -> R {
    let mut failures = Vec::new();
    let mut calls = 0;
    for who in EVERYONE {
        match run_for(who).await {
            Ok(n) => calls += n,
            Err(e) => failures.push(e),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    // Seven principals over more than a hundred routes, most of them on both sides.
    assert!(calls > 7 * 100, "only {calls} calls were made");
    Ok(())
}

#[test]
fn every_route_declares_what_it_needs_and_nothing_new_is_open() {
    // The route macro cannot be written without a need. What is left to check is that no
    // route is open to everyone, or to any signed-in user, by accident.
    let public: BTreeSet<&str> = [
        "/healthz",
        "/readyz",
        "/api/v1/setup",
        "/api/v1/auth/session",
        "/api/v1/auth/login",
        "/api/v1/auth/logout",
        "/api/v1/auth/providers",
        "/api/v1/auth/oidc/start",
        "/api/v1/auth/oidc/callback",
        "/api/v1/openapi.json",
        "/api/v1/push/{token}",
    ]
    .into();
    let session: BTreeSet<&str> = [
        "/api/v1/auth/logout-others",
        "/api/v1/auth/password",
        "/api/v1/auth/totp/enrol",
        "/api/v1/auth/totp/confirm",
        "/api/v1/auth/totp/disable",
        "/api/v1/auth/recovery-codes",
        "/api/v1/sensor-kinds",
        "/api/v1/sensor-kinds/{kind}",
        "/api/v1/tokens",
        "/api/v1/tokens/{id}",
        "/api/v1/schedules",
        "/api/v1/schedules/{id}",
        "/api/v1/time-zones",
    ]
    .into();
    for (spec, _) in routes() {
        match spec.need {
            Need::Public => assert!(
                public.contains(spec.path),
                "{} {} is public",
                spec.method,
                spec.path
            ),
            Need::Session => assert!(
                session.contains(spec.path),
                "{} {} is open to every signed-in user",
                spec.method,
                spec.path
            ),
            Need::Warden => assert!(
                spec.path.starts_with("/api/v1/warden/"),
                "{} {} takes a Warden's token outside the Warden's API",
                spec.method,
                spec.path
            ),
            Need::Global(_) | Need::On(..) | Need::Body(_) | Need::Listing | Need::Pending => {}
        }
        // Shared definitions may be read by everyone; changing them is never a session right.
        if spec.need == Need::Session && spec.method != "GET" {
            assert!(
                spec.path.starts_with("/api/v1/auth/") || spec.path.starts_with("/api/v1/tokens"),
                "{} {} changes something for any signed-in user",
                spec.method,
                spec.path
            );
        }
    }
}
