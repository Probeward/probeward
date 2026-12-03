//! Every route that changes something writes an audit record. The scenario below calls each
//! non-GET route once, successfully, and the test fails if any route was left out or wrote
//! nothing.

use crate::common::{ADMIN_PASSWORD, App, Client, R, Resp, USER_PASSWORD};
use async_trait::async_trait;
use axum::http::{Method, StatusCode};
use chrono::TimeDelta;
use probeward_engine::AckTarget;
use probeward_model::{DestinationId, IncidentId, SensorId, UserId};
use probeward_server::auth::totp;
use probeward_server::control::{ControlError, ControlPlane, RuntimeHealth};
use probeward_server::routes::route_keys;
use probeward_store::{DiscoveryJobId, DiscoveryStatus, IncidentSubject, NewIncident};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;

struct OkRuntime;

#[async_trait]
impl ControlPlane for OkRuntime {
    async fn scan_now(&self, _: SensorId, _: Option<UserId>) -> Result<(), ControlError> {
        Ok(())
    }
    async fn acknowledge(
        &self,
        _: AckTarget,
        _: UserId,
        _: Option<String>,
    ) -> Result<(), ControlError> {
        Ok(())
    }
    async fn simulate_error(&self, _: SensorId, _: UserId) -> Result<(), ControlError> {
        Ok(())
    }
    async fn clear_simulation(&self, _: SensorId, _: UserId) -> Result<(), ControlError> {
        Ok(())
    }
    async fn send_test_notification(
        &self,
        _: DestinationId,
        _: UserId,
    ) -> Result<(), ControlError> {
        Ok(())
    }
    async fn push(
        &self,
        _: SensorId,
        _: probeward_model::Timestamp,
        _: probeward_model::PollOutcome,
    ) -> Result<(), ControlError> {
        Ok(())
    }
    fn health(&self) -> RuntimeHealth {
        RuntimeHealth {
            attached: true,
            healthy: true,
            detail: String::new(),
            ..RuntimeHealth::default()
        }
    }
}

struct Tracker<'a> {
    app: &'a App,
    covered: BTreeSet<(String, String)>,
}

impl Tracker<'_> {
    async fn count(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM audit_log")
            .fetch_one(self.app.db.pool())
            .await
            .unwrap_or(-1)
    }

    /// Call `template` (with ids filled in as `path`) and require a success and a new audit row.
    async fn call(
        &mut self,
        c: &mut Client,
        method: Method,
        template: &str,
        path: &str,
        body: Option<Value>,
    ) -> Resp {
        let before = self.count().await;
        let r = c.request(method.clone(), path, body).await;
        assert!(
            r.status.is_success(),
            "{method} {path}: {} {}",
            r.status,
            r.text
        );
        let after = self.count().await;
        assert!(after > before, "{method} {template} wrote no audit record");
        self.covered
            .insert((method.to_string(), template.to_owned()));
        r
    }
}

fn id(v: &Value) -> String {
    v["id"].as_str().unwrap_or_default().to_owned()
}

/// The version of the object in a detail response (`{"group": {...}}`) or a plain one.
fn ver(v: &Value) -> Value {
    if v["version"].is_i64() {
        return v["version"].clone();
    }
    v.as_object()
        .and_then(|o| o.values().find(|x| x["version"].is_i64()))
        .map(|x| x["version"].clone())
        .unwrap_or(Value::Null)
}

#[tokio::test]
async fn every_changing_route_writes_an_audit_record() -> R {
    let app = App::with(|s| s.with_control(Arc::new(OkRuntime))).await;
    let mut t = Tracker {
        app: &app,
        covered: BTreeSet::new(),
    };
    use Method as M;
    let mut a = app.client();
    t.call(
        &mut a,
        M::POST,
        "/api/v1/setup",
        "/api/v1/setup",
        Some(json!({"username": "admin", "password": ADMIN_PASSWORD})),
    )
    .await;

    // Users.
    let bob = t
        .call(
            &mut a,
            M::POST,
            "/api/v1/users",
            "/api/v1/users",
            Some(json!({"username": "bob", "password": USER_PASSWORD, "role": "operator"})),
        )
        .await;
    let bob_id = id(&bob.json);
    let u = t
        .call(
            &mut a,
            M::PATCH,
            "/api/v1/users/{id}",
            &format!("/api/v1/users/{bob_id}"),
            Some(json!({"version": ver(&bob.json), "display_name": "Bob"})),
        )
        .await;
    t.call(
        &mut a,
        M::POST,
        "/api/v1/users/{id}/password",
        &format!("/api/v1/users/{bob_id}/password"),
        Some(json!({"version": ver(&u.json), "new_password": USER_PASSWORD})),
    )
    .await;

    // Bob's own account: login, second factor, codes, sessions, password, logout.
    let mut b = app.client();
    t.call(
        &mut b,
        M::POST,
        "/api/v1/auth/login",
        "/api/v1/auth/login",
        Some(json!({"username": "bob", "password": USER_PASSWORD})),
    )
    .await;
    let e = t
        .call(
            &mut b,
            M::POST,
            "/api/v1/auth/totp/enrol",
            "/api/v1/auth/totp/enrol",
            Some(json!({"password": USER_PASSWORD})),
        )
        .await;
    let secret = e.json["secret"].as_str().unwrap_or_default().to_owned();
    let code = totp::current_code(&secret, app.state.now()).unwrap_or_default();
    t.call(
        &mut b,
        M::POST,
        "/api/v1/auth/totp/confirm",
        "/api/v1/auth/totp/confirm",
        Some(json!({"code": code})),
    )
    .await;
    t.call(
        &mut b,
        M::POST,
        "/api/v1/auth/recovery-codes",
        "/api/v1/auth/recovery-codes",
        Some(json!({"password": USER_PASSWORD})),
    )
    .await;
    let mut b2 = app.client();
    let r = b2
        .post(
            "/api/v1/auth/login",
            json!({"username": "bob", "password": USER_PASSWORD}),
        )
        .await;
    assert_eq!(r.json["second_factor_required"], true, "{}", r.text);
    app.clock.advance(TimeDelta::seconds(30));
    let code = totp::current_code(&secret, app.state.now()).unwrap_or_default();
    t.call(
        &mut b2,
        M::POST,
        "/api/v1/auth/login/second-factor",
        "/api/v1/auth/login/second-factor",
        Some(json!({"code": code})),
    )
    .await;
    t.call(
        &mut b,
        M::POST,
        "/api/v1/auth/totp/disable",
        "/api/v1/auth/totp/disable",
        Some(json!({"password": USER_PASSWORD})),
    )
    .await;
    t.call(
        &mut b,
        M::POST,
        "/api/v1/auth/logout-others",
        "/api/v1/auth/logout-others",
        None,
    )
    .await;
    t.call(
        &mut b,
        M::POST,
        "/api/v1/auth/password",
        "/api/v1/auth/password",
        Some(json!({"current_password": USER_PASSWORD, "new_password": "yet another long passphrase"})),
    )
    .await;
    t.call(
        &mut b,
        M::POST,
        "/api/v1/auth/logout",
        "/api/v1/auth/logout",
        None,
    )
    .await;
    let u = a.get(&format!("/api/v1/users/{bob_id}")).await;
    t.call(
        &mut a,
        M::POST,
        "/api/v1/users/{id}/totp/reset",
        &format!("/api/v1/users/{bob_id}/totp/reset"),
        Some(json!({"version": ver(&u.json)})),
    )
    .await;

    // Tree.
    let probe = app.local_probe().await;
    let probe_id = probe["id"].as_str().unwrap_or_default().to_owned();
    let p = a.get(&format!("/api/v1/probes/{probe_id}")).await;
    t.call(
        &mut a,
        M::PATCH,
        "/api/v1/probes/{id}",
        &format!("/api/v1/probes/{probe_id}"),
        Some(json!({"version": ver(&p.json), "name": "Main probe"})),
    )
    .await;
    let g1 = t
        .call(
            &mut a,
            M::POST,
            "/api/v1/groups",
            "/api/v1/groups",
            Some(json!({"parent": probe, "name": "Site A"})),
        )
        .await;
    let g1_id = id(&g1.json);
    let g2 = a
        .post("/api/v1/groups", json!({"parent": probe, "name": "Site B"}))
        .await;
    let g2_id = id(&g2.json);
    let g = t
        .call(
            &mut a,
            M::PATCH,
            "/api/v1/groups/{id}",
            &format!("/api/v1/groups/{g2_id}"),
            Some(json!({"version": ver(&g2.json), "name": "Site B2"})),
        )
        .await;
    t.call(
        &mut a,
        M::POST,
        "/api/v1/groups/{id}/move",
        &format!("/api/v1/groups/{g2_id}/move"),
        Some(json!({"version": ver(&g.json), "parent": {"type": "group", "id": g1_id}})),
    )
    .await;
    let d = t
        .call(
            &mut a,
            M::POST,
            "/api/v1/devices",
            "/api/v1/devices",
            Some(json!({"parent": {"type": "group", "id": g1_id}, "name": "sw", "address": "192.0.2.1"})),
        )
        .await;
    let d_id = id(&d.json);
    let d = t
        .call(
            &mut a,
            M::PATCH,
            "/api/v1/devices/{id}",
            &format!("/api/v1/devices/{d_id}"),
            Some(json!({"version": ver(&d.json), "name": "sw-1"})),
        )
        .await;
    let d = t
        .call(
            &mut a,
            M::POST,
            "/api/v1/devices/{id}/move",
            &format!("/api/v1/devices/{d_id}/move"),
            Some(json!({"version": ver(&d.json), "parent": {"type": "group", "id": g2_id}})),
        )
        .await;
    let s1 = t
        .call(
            &mut a,
            M::POST,
            "/api/v1/sensors",
            "/api/v1/sensors",
            Some(json!({"device_id": d_id, "kind": "ping", "name": "Ping"})),
        )
        .await;
    let s1_id = id(&s1.json);
    let s2 = a
        .post(
            "/api/v1/sensors",
            json!({"device_id": d_id, "kind": "tcp_port", "name": "SSH", "params": {"port": 22}}),
        )
        .await;
    let s2_id = id(&s2.json);
    t.call(
        &mut a,
        M::PATCH,
        "/api/v1/sensors/{id}",
        &format!("/api/v1/sensors/{s2_id}"),
        Some(json!({"version": ver(&s2.json), "name": "SSH port"})),
    )
    .await;
    t.call(
        &mut a,
        M::PUT,
        "/api/v1/devices/{id}/master-check",
        &format!("/api/v1/devices/{d_id}/master-check"),
        Some(json!({"version": ver(&d.json), "sensor_id": s1_id})),
    )
    .await;
    let g = a.get(&format!("/api/v1/groups/{g1_id}")).await;
    t.call(
        &mut a,
        M::PATCH,
        "/api/v1/nodes/{kind}/{id}/settings",
        &format!("/api/v1/nodes/group/{g1_id}/settings"),
        Some(json!({"version": ver(&g.json), "settings": {"interval_secs": 120}})),
    )
    .await;
    let s = a.get(&format!("/api/v1/sensors/{s2_id}")).await;
    let r = t
        .call(
            &mut a,
            M::POST,
            "/api/v1/nodes/{kind}/{id}/pause",
            &format!("/api/v1/nodes/sensor/{s2_id}/pause"),
            Some(json!({"version": ver(&s.json), "reason": "maintenance"})),
        )
        .await;
    t.call(
        &mut a,
        M::POST,
        "/api/v1/nodes/{kind}/{id}/resume",
        &format!("/api/v1/nodes/sensor/{s2_id}/resume"),
        Some(json!({"version": ver(&r.json)})),
    )
    .await;
    let d2 = a
        .post(
            "/api/v1/devices",
            json!({"parent": {"type": "group", "id": g1_id}, "name": "server", "address": "192.0.2.2"}),
        )
        .await;
    let dep = t
        .call(
            &mut a,
            M::POST,
            "/api/v1/dependencies",
            "/api/v1/dependencies",
            Some(
                json!({"dependent": {"type": "device", "id": id(&d2.json)}, "health_check": s1_id}),
            ),
        )
        .await;
    t.call(
        &mut a,
        M::DELETE,
        "/api/v1/dependencies/{id}",
        &format!("/api/v1/dependencies/{}", id(&dep.json)),
        None,
    )
    .await;

    // Topology: start a scan, and accept a proposal from one that finished.
    t.call(
        &mut a,
        M::POST,
        "/api/v1/topology/scans",
        "/api/v1/topology/scans",
        Some(json!({"group_id": g1_id})),
    )
    .await;
    let scan = app
        .state
        .store
        .topology_scans()
        .create(&probeward_store::NewTopologyScan {
            id: probeward_store::TopologyScanId::new(),
            probe_id: probeward_model::ProbeId(probe["id"].as_str().unwrap_or_default().parse()?),
            group_id: None,
            root_device_id: None,
            created_by: None,
            created_at: app.state.now(),
        })
        .await?;
    app.state
        .store
        .topology_scans()
        .finish(
            scan.id,
            app.state.now(),
            probeward_store::TopologyStatus::Finished,
            None,
            Some(&json!({
                "root_device_id": d_id,
                "root_basis": "chosen",
                "root_note": "The root was chosen by you.",
                "notes": [],
                "not_read": [],
                "proposals": [{
                    "device_id": id(&d2.json), "device_name": "server", "address": "192.0.2.2",
                    "read": false, "parent_id": d_id, "parent_name": "sw-1",
                    "protocol": "lldp", "parent_port": "Gi1", "child_port": "eth0",
                    "devices_on_port": 1, "note": null, "confidence": "high", "reason": null
                }],
            })),
        )
        .await?;
    t.call(
        &mut a,
        M::POST,
        "/api/v1/topology/scans/{id}/accept",
        &format!("/api/v1/topology/scans/{}/accept", scan.id),
        Some(json!({"device_ids": [id(&d2.json)]})),
    )
    .await;

    // Controls.
    for (tpl, action) in [
        ("/api/v1/sensors/{id}/scan-now", "scan-now"),
        ("/api/v1/sensors/{id}/simulate-error", "simulate-error"),
        ("/api/v1/sensors/{id}/clear-simulation", "clear-simulation"),
        ("/api/v1/sensors/{id}/rebaseline", "rebaseline"),
    ] {
        t.call(
            &mut a,
            M::POST,
            tpl,
            &format!("/api/v1/sensors/{s1_id}/{action}"),
            None,
        )
        .await;
    }
    t.call(
        &mut a,
        M::DELETE,
        "/api/v1/sensors/{id}/state",
        &format!("/api/v1/sensors/{s1_id}/state"),
        None,
    )
    .await;
    let inc = app
        .state
        .store
        .incidents()
        .open(&NewIncident {
            id: IncidentId::new(),
            subject: IncidentSubject::Sensor(SensorId(s1_id.parse()?)),
            severity: "down".into(),
            summary: "Ping down".into(),
            opened_at: app.state.now(),
            simulated: false,
            facts: json!({}),
        })
        .await?;
    t.call(
        &mut a,
        M::POST,
        "/api/v1/sensors/{id}/acknowledge",
        &format!("/api/v1/sensors/{s1_id}/acknowledge"),
        Some(json!({})),
    )
    .await;
    t.call(
        &mut a,
        M::POST,
        "/api/v1/incidents/{id}/acknowledge",
        &format!("/api/v1/incidents/{}/acknowledge", inc.id),
        Some(json!({"note": "looking"})),
    )
    .await;

    // Credentials and destinations.
    let cr = t
        .call(
            &mut a,
            M::POST,
            "/api/v1/credentials",
            "/api/v1/credentials",
            Some(json!({"name": "hook", "credential": {"kind": "secret", "value": "https://hooks.example/x"}})),
        )
        .await;
    let cr_id = id(&cr.json);
    t.call(
        &mut a,
        M::PATCH,
        "/api/v1/credentials/{id}",
        &format!("/api/v1/credentials/{cr_id}"),
        Some(json!({"name": "hook url"})),
    )
    .await;
    let de = t
        .call(
            &mut a,
            M::POST,
            "/api/v1/destinations",
            "/api/v1/destinations",
            Some(json!({"name": "ops", "kind": "webhook", "credential_id": cr_id})),
        )
        .await;
    let de_id = id(&de.json);
    let de = t
        .call(
            &mut a,
            M::PATCH,
            "/api/v1/destinations/{id}",
            &format!("/api/v1/destinations/{de_id}"),
            Some(json!({"version": ver(&de.json), "name": "ops team"})),
        )
        .await;
    t.call(
        &mut a,
        M::POST,
        "/api/v1/destinations/{id}/test",
        &format!("/api/v1/destinations/{de_id}/test"),
        None,
    )
    .await;
    t.call(
        &mut a,
        M::DELETE,
        "/api/v1/destinations/{id}",
        &format!("/api/v1/destinations/{de_id}?version={}", ver(&de.json)),
        None,
    )
    .await;
    t.call(
        &mut a,
        M::DELETE,
        "/api/v1/credentials/{id}",
        &format!("/api/v1/credentials/{cr_id}"),
        None,
    )
    .await;
    t.call(
        &mut a,
        M::PATCH,
        "/api/v1/settings",
        "/api/v1/settings",
        Some(json!({"raw_retention_days": 20})),
    )
    .await;

    // Discovery.
    let j1 = t
        .call(
            &mut a,
            M::POST,
            "/api/v1/discovery/jobs",
            "/api/v1/discovery/jobs",
            Some(json!({"ranges": ["192.0.2.64/30"]})),
        )
        .await;
    t.call(
        &mut a,
        M::POST,
        "/api/v1/discovery/jobs/{id}/cancel",
        &format!("/api/v1/discovery/jobs/{}/cancel", id(&j1.json)),
        None,
    )
    .await;
    let j2 = a
        .post("/api/v1/discovery/jobs", json!({"ranges": ["192.0.2.70"]}))
        .await;
    let j2_id = DiscoveryJobId(id(&j2.json).parse()?);
    let repo = app.state.store.discovery();
    let now = app.state.now();
    repo.start(j2_id, now, 1).await?;
    repo.record_result(
        j2_id,
        "192.0.2.70".parse()?,
        true,
        &json!({}),
        &json!({"device": {"name": "found"}, "sensors": [{"discovery_key": "ping", "kind": "ping", "name": "Ping"}]}),
        now,
    )
    .await?;
    repo.finish(j2_id, now, DiscoveryStatus::Finished, None)
        .await?;
    t.call(
        &mut a,
        M::POST,
        "/api/v1/discovery/jobs/{id}/apply",
        &format!("/api/v1/discovery/jobs/{j2_id}/apply"),
        Some(json!({"addresses": ["192.0.2.70"]})),
    )
    .await;

    // Remote probes.
    let pr = t
        .call(
            &mut a,
            M::POST,
            "/api/v1/probes",
            "/api/v1/probes",
            Some(json!({"name": "Branch"})),
        )
        .await;
    let pr_id = pr.json["probe"]["id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    t.call(
        &mut a,
        M::POST,
        "/api/v1/probes/{id}/pairing-token",
        &format!("/api/v1/probes/{pr_id}/pairing-token"),
        None,
    )
    .await;
    t.call(
        &mut a,
        M::PUT,
        "/api/v1/probes/{id}/auto-update",
        &format!("/api/v1/probes/{pr_id}/auto-update"),
        Some(json!({"enabled": false})),
    )
    .await;
    t.call(
        &mut a,
        M::POST,
        "/api/v1/probes/{id}/revoke",
        &format!("/api/v1/probes/{pr_id}/revoke"),
        None,
    )
    .await;
    t.call(
        &mut a,
        M::DELETE,
        "/api/v1/probes/{id}",
        &format!("/api/v1/probes/{pr_id}"),
        None,
    )
    .await;
    // API tokens and push sensors: creating and revoking a token, issuing a push token.
    let tok = t
        .call(
            &mut a,
            M::POST,
            "/api/v1/tokens",
            "/api/v1/tokens",
            Some(json!({"name": "coverage", "role": "viewer"})),
        )
        .await;
    t.call(
        &mut a,
        M::DELETE,
        "/api/v1/tokens/{id}",
        &format!("/api/v1/tokens/{}", id(&tok.json)),
        None,
    )
    .await;
    let push_sensor = a
        .post(
            "/api/v1/sensors",
            json!({"device_id": d_id, "kind": "http_push", "name": "Job"}),
        )
        .await;
    assert_eq!(
        push_sensor.status,
        StatusCode::CREATED,
        "{}",
        push_sensor.text
    );
    t.call(
        &mut a,
        M::POST,
        "/api/v1/sensors/{id}/push-token",
        &format!("/api/v1/sensors/{}/push-token", id(&push_sensor.json)),
        Some(json!({})),
    )
    .await;

    // Schedules and maintenance windows.
    let sch = t
        .call(
            &mut a,
            M::POST,
            "/api/v1/schedules",
            "/api/v1/schedules",
            Some(json!({"name": "Hours", "spec": {"time_zone": "UTC", "ranges": [{"days": ["mon"], "start": "08:00", "end": "17:00"}]}})),
        )
        .await;
    let sch = t
        .call(
            &mut a,
            M::PATCH,
            "/api/v1/schedules/{id}",
            &format!("/api/v1/schedules/{}", id(&sch.json)),
            Some(json!({"version": ver(&sch.json), "name": "Office hours"})),
        )
        .await;
    t.call(
        &mut a,
        M::DELETE,
        "/api/v1/schedules/{id}",
        &format!(
            "/api/v1/schedules/{}?version={}",
            id(&sch.json),
            ver(&sch.json)
        ),
        None,
    )
    .await;
    let now = app.state.now();
    let win = t
        .call(
            &mut a,
            M::POST,
            "/api/v1/maintenance-windows",
            "/api/v1/maintenance-windows",
            Some(json!({
                "name": "Upgrade",
                "reason": "Coverage",
                "node": {"type": "group", "id": g1_id},
                "timing": {"type": "once", "start": now - TimeDelta::minutes(5), "end": now + TimeDelta::hours(1)}
            })),
        )
        .await;
    let wpath = format!("/api/v1/maintenance-windows/{}", id(&win.json));
    let win = t
        .call(
            &mut a,
            M::PATCH,
            "/api/v1/maintenance-windows/{id}",
            &wpath,
            Some(json!({"version": ver(&win.json), "reason": "Coverage run"})),
        )
        .await;
    let win = t
        .call(
            &mut a,
            M::POST,
            "/api/v1/maintenance-windows/{id}/extend",
            &format!("{wpath}/extend"),
            Some(json!({"version": ver(&win.json), "minutes": 15})),
        )
        .await;
    let win = t
        .call(
            &mut a,
            M::POST,
            "/api/v1/maintenance-windows/{id}/end",
            &format!("{wpath}/end"),
            Some(json!({"version": ver(&win.json)})),
        )
        .await;
    t.call(
        &mut a,
        M::DELETE,
        "/api/v1/maintenance-windows/{id}",
        &format!("{wpath}?version={}", ver(&win.json)),
        None,
    )
    .await;

    // Access: a grant on a group, then single sign-on settings.
    let grant = t
        .call(
            &mut a,
            M::POST,
            "/api/v1/grants",
            "/api/v1/grants",
            Some(json!({"user_id": bob_id, "node_kind": "group", "node_id": g1_id, "role": "viewer"})),
        )
        .await;
    t.call(
        &mut a,
        M::DELETE,
        "/api/v1/grants/{id}",
        &format!("/api/v1/grants/{}", id(&grant.json)),
        None,
    )
    .await;
    t.call(
        &mut a,
        M::PUT,
        "/api/v1/settings/oidc",
        "/api/v1/settings/oidc",
        Some(json!({
            "enabled": false,
            "issuer": "https://sso.example.org/realms/ops",
            "client_id": "probeward",
            "group_mappings": [{"group": "ops", "node_kind": "group", "node_id": g1_id, "role": "operator"}],
            "groups_claim": "groups"
        })),
    )
    .await;

    // Export and import as files: the plan and the apply are audited, and so is the export.
    let files = a
        .get("/api/v1/config/export?scope=tree&layout=single&format=json")
        .await;
    assert_eq!(files.status, StatusCode::OK, "{}", files.text);
    let body = json!({"files": files.json["files"].clone()});
    let planned = t
        .call(
            &mut a,
            M::POST,
            "/api/v1/config/import/plan",
            "/api/v1/config/import/plan",
            Some(body.clone()),
        )
        .await;
    let mut apply = body;
    apply["plan_id"] = planned.json["plan"]["plan_id"].clone();
    t.call(
        &mut a,
        M::POST,
        "/api/v1/config/import/apply",
        "/api/v1/config/import/apply",
        Some(apply),
    )
    .await;

    // Wardens, the switch, playbooks and the decisions on maintenance sessions. The Warden's own
    // API is left out below: its calls are recorded on the session, and the release of
    // credentials writes its own record (see `warden.rs`).
    let store = &app.state.store;
    let local = store.tree().ensure_local_probe("Local probe").await?;
    let created = t
        .call(
            &mut a,
            M::POST,
            "/api/v1/wardens",
            "/api/v1/wardens",
            Some(json!({"probe_id": local.id})),
        )
        .await;
    let warden_id = created.json["warden"]["id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    t.call(
        &mut a,
        M::PATCH,
        "/api/v1/wardens/{id}",
        &format!("/api/v1/wardens/{warden_id}"),
        Some(json!({"name": "Audited Warden"})),
    )
    .await;
    t.call(
        &mut a,
        M::POST,
        "/api/v1/wardens/{id}/token",
        &format!("/api/v1/wardens/{warden_id}/token"),
        None,
    )
    .await;
    t.call(
        &mut a,
        M::PUT,
        "/api/v1/settings/warden",
        "/api/v1/settings/warden",
        Some(json!({"enabled": true})),
    )
    .await;
    let book = json!({"name": "Audited playbook", "body": "nginx", "actions": [
        {"id": "restart-web", "title": "Restart nginx", "role": "incident",
         "kind": "restart_unit", "unit": "nginx.service"}]});
    let pb = t
        .call(
            &mut a,
            M::POST,
            "/api/v1/playbooks",
            "/api/v1/playbooks",
            Some(book.clone()),
        )
        .await;
    let pb_id = id(&pb.json);
    let pb = t
        .call(
            &mut a,
            M::PUT,
            "/api/v1/playbooks/{id}",
            &format!("/api/v1/playbooks/{pb_id}"),
            Some(json!({"version": pb.json["version"], "playbook": book})),
        )
        .await;
    let host = store
        .tree()
        .create_device(&probeward_store::NewDevice::new(
            probeward_store::ParentRef::Probe(local.id),
            "warden host",
            "192.0.2.77".parse()?,
        ))
        .await?;
    let playbook: probeward_model::Playbook = serde_json::from_value(pb.json["playbook"].clone())?;
    let mut sessions = Vec::new();
    for n in 0..3 {
        let sensor = store
            .tree()
            .create_sensor(&probeward_store::NewSensor::new(
                host.id,
                "ping",
                format!("Ping {n}"),
            ))
            .await?;
        let inc = store
            .incidents()
            .open(&NewIncident {
                id: IncidentId::new(),
                subject: IncidentSubject::Sensor(sensor.id),
                severity: "down".into(),
                summary: "Ping failed".into(),
                opened_at: app.state.now(),
                simulated: false,
                facts: json!({}),
            })
            .await?;
        let s = store
            .maintenance_sessions()
            .create(&probeward_store::NewMaintenanceSession {
                id: probeward_model::SessionId::new(),
                incident_id: inc.id,
                sensor_id: sensor.id,
                device_id: host.id,
                probe_id: local.id,
                warden_id: probeward_model::WardenId(warden_id.parse()?),
                mode: probeward_model::WardenMode::Propose,
                harness: None,
                playbook_id: Some(probeward_model::PlaybookId(pb_id.parse()?)),
                playbook: Some(playbook.clone()),
                hosts: vec![],
                created_at: app.state.now(),
                deadline_at: app.state.now() + TimeDelta::minutes(10),
            })
            .await?;
        if n < 2 {
            store
                .maintenance_sessions()
                .transition(
                    s.id,
                    &[probeward_model::SessionState::Queued],
                    &probeward_store::SessionChange {
                        state: Some(probeward_model::SessionState::AwaitingApproval),
                        proposal: Some(probeward_model::Proposal {
                            action: "restart-web".into(),
                            reason: "nginx hangs".into(),
                        }),
                        deadline_at: Some(app.state.now() + TimeDelta::hours(24)),
                        ..Default::default()
                    },
                )
                .await?;
        }
        sessions.push(s.id);
    }
    for (verb, sid, body) in [
        ("approve", sessions[0], None),
        ("reject", sessions[1], Some(json!({"reason": "not now"}))),
        ("cancel", sessions[2], Some(json!({}))),
    ] {
        t.call(
            &mut a,
            M::POST,
            &format!("/api/v1/maintenance-sessions/{{id}}/{verb}"),
            &format!("/api/v1/maintenance-sessions/{sid}/{verb}"),
            body,
        )
        .await;
    }
    t.call(
        &mut a,
        M::DELETE,
        "/api/v1/playbooks/{id}",
        &format!("/api/v1/playbooks/{pb_id}?version={}", pb.json["version"]),
        None,
    )
    .await;
    t.call(
        &mut a,
        M::DELETE,
        "/api/v1/wardens/{id}",
        &format!("/api/v1/wardens/{warden_id}"),
        None,
    )
    .await;

    // Finally delete a subtree.
    let g = a.get(&format!("/api/v1/groups/{g1_id}")).await;
    t.call(
        &mut a,
        M::DELETE,
        "/api/v1/nodes/{kind}/{id}",
        &format!("/api/v1/nodes/group/{g1_id}?version={}", ver(&g.json)),
        None,
    )
    .await;

    let wanted: BTreeSet<(String, String)> = route_keys()
        .into_iter()
        // A push report is data, not a change to the configuration, so it is not audited; the
        // push tests cover it.
        // Reading a MIB file is a computation on the text sent: nothing is stored, so nothing is
        // audited; the mibs tests check that, and the sensors made from it are audited as usual.
        // The Warden's own calls are recorded on its session; releasing credentials writes its
        // own record, checked in the Warden tests.
        .filter(|(m, p)| {
            *m != Method::GET
                && !p.starts_with("/api/v1/push/")
                && !p.contains("/mib/")
                && !p.starts_with("/api/v1/warden/")
        })
        .map(|(m, p)| (m.to_string(), p.to_owned()))
        .collect();
    let missing: Vec<_> = wanted.difference(&t.covered).collect();
    assert!(missing.is_empty(), "routes not exercised: {missing:?}");
    assert_eq!(app.state.audit_misses.load(Ordering::Relaxed), 0);

    // Failed attempts that matter are audited too.
    let mut x = app.client();
    let r = x
        .post(
            "/api/v1/auth/login",
            json!({"username": "admin", "password": "not the password"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(
        app.audit_actions()
            .await
            .last()
            .is_some_and(|a| a == "auth.login_failed")
    );
    Ok(())
}
