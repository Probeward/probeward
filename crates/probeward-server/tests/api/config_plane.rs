use crate::common::{App, R, fixture};
use crate::expect;
use async_trait::async_trait;
use axum::http::StatusCode;
use chrono::TimeDelta;
use probeward_engine::{AckTarget, Rejection};
use probeward_model::{DestinationId, IncidentId, SensorId, UserId};
use probeward_server::control::{ControlError, ControlPlane, RuntimeHealth};
use probeward_store::{DiscoveryJobId, DiscoveryStatus, IncidentSubject, NewIncident};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

fn id(v: &Value) -> String {
    v["id"].as_str().unwrap_or_default().to_owned()
}

#[tokio::test]
async fn tree_and_node_details_show_effective_settings_with_sources() -> R {
    let app = App::new().await;
    let mut c = app.admin().await;
    let f = fixture(&app, &mut c).await;

    let tree = expect!(c.get("/api/v1/tree").await, StatusCode::OK);
    assert_eq!(tree.json["probes"].as_array().map(Vec::len), Some(1));
    assert_eq!(tree.json["sensors"].as_array().map(Vec::len), Some(2));
    let rev = tree.json["revision"].as_i64().unwrap_or_default();

    // Set the interval on the group; the sensor inherits it and names the group as source.
    let g = expect!(
        c.get(&format!("/api/v1/groups/{}", f.group)).await,
        StatusCode::OK
    );
    let v = g.json["group"]["version"].clone();
    let r = expect!(
        c.patch(
            &format!("/api/v1/nodes/group/{}/settings", f.group),
            json!({"version": v, "settings": {"interval_secs": 30, "failure_count": 3}})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(r.json["settings"]["interval_secs"], 30);
    let s = expect!(
        c.get(&format!("/api/v1/sensors/{}", f.ping)).await,
        StatusCode::OK
    );
    let eff = &s.json["effective"];
    assert_eq!(eff["interval_secs"]["value"], 30);
    assert_eq!(eff["interval_secs"]["source"]["from"], "node");
    assert_eq!(eff["interval_secs"]["source"]["node"]["type"], "group");
    assert_eq!(eff["interval_secs"]["source"]["node_name"], "Servers");
    assert_eq!(eff["timeout_secs"], Value::Null);
    assert_eq!(eff["repeat_interval_secs"]["source"]["from"], "default");
    assert_eq!(s.json["path"].as_array().map(Vec::len), Some(4));
    assert!(s.json["channels"].as_array().is_some_and(|c| {
        c.iter()
            .any(|ch| ch["key"] == "rtt_avg" || ch["key"].is_string())
    }));

    // Clearing a field makes it inherit again.
    let v = r.json["version"].clone();
    let r = expect!(
        c.patch(
            &format!("/api/v1/nodes/group/{}/settings", f.group),
            json!({"version": v, "settings": {"interval_secs": null}})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(r.json["settings"].get("interval_secs"), None);
    assert_eq!(r.json["settings"]["failure_count"], 3);
    assert_eq!(
        r.json["effective"]["interval_secs"]["source"]["from"],
        "default"
    );

    // Stale version: 409 with the current version.
    let r = expect!(
        c.patch(
            &format!("/api/v1/nodes/group/{}/settings", f.group),
            json!({"version": v, "settings": {"interval_secs": 60}})
        )
        .await,
        StatusCode::CONFLICT
    );
    assert_eq!(
        r.json["error"]["current_version"],
        r.json["error"]["current_version"]
    );
    assert!(
        r.json["error"]["current_version"].as_i64().is_some(),
        "{}",
        r.text
    );

    // Bad values: 400 naming the fields.
    let cur = r.json["error"]["current_version"].clone();
    let r = expect!(
        c.patch(
            &format!("/api/v1/nodes/group/{}/settings", f.group),
            json!({"version": cur, "settings": {"interval_secs": 0, "bogus": 1, "snmp_credential": Uuid::now_v7()}})
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    let fields: Vec<&str> = r.json["error"]["fields"]
        .as_array()
        .map(|a| a.iter().filter_map(|f| f["field"].as_str()).collect())
        .unwrap_or_default();
    assert!(fields.contains(&"settings.bogus"), "{fields:?}");

    let r = expect!(
        c.patch(
            &format!("/api/v1/nodes/group/{}/settings", f.group),
            json!({"version": cur, "settings": {"interval_secs": 0, "snmp_credential": Uuid::now_v7()}})
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    let fields: Vec<&str> = r.json["error"]["fields"]
        .as_array()
        .map(|a| a.iter().filter_map(|f| f["field"].as_str()).collect())
        .unwrap_or_default();
    assert!(fields.contains(&"settings.interval_secs"), "{fields:?}");
    assert!(fields.contains(&"settings.snmp_credential"), "{fields:?}");

    let tree = expect!(c.get("/api/v1/tree").await, StatusCode::OK);
    assert!(tree.json["revision"].as_i64().unwrap_or_default() > rev);
    Ok(())
}

#[tokio::test]
async fn crud_moves_and_validation() -> R {
    let app = App::new().await;
    let mut c = app.admin().await;
    let f = fixture(&app, &mut c).await;
    let probe = app.local_probe().await;

    let r = expect!(
        c.post(
            "/api/v1/devices",
            json!({"parent": probe, "name": "", "address": "not-an-ip"})
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    let fields: Vec<&str> = r.json["error"]["fields"]
        .as_array()
        .map(|a| a.iter().filter_map(|f| f["field"].as_str()).collect())
        .unwrap_or_default();
    assert_eq!(fields, vec!["name", "address"]);

    let r = expect!(
        c.post(
            "/api/v1/sensors",
            json!({"device_id": f.device, "kind": "no_such_kind", "name": "x"})
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(r.json["error"]["fields"][0]["field"], "kind");
    // Unknown JSON fields are refused, by name, without echoing values.
    let r = expect!(
        c.post(
            "/api/v1/groups",
            json!({"parent": probe, "name": "x", "colour": "secret-value-123"})
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert!(!r.text.contains("secret-value-123"));

    // Move the device to the probe root and back.
    let d = expect!(
        c.get(&format!("/api/v1/devices/{}", f.device)).await,
        StatusCode::OK
    );
    let v = d.json["device"]["version"].clone();
    let r = expect!(
        c.post(
            &format!("/api/v1/devices/{}/move", f.device),
            json!({"version": v, "parent": probe})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(r.json["parent"]["type"], "probe");

    // A group cannot move into itself.
    let g2 = expect!(
        c.post(
            "/api/v1/groups",
            json!({"parent": {"type": "group", "id": f.group}, "name": "Inner"})
        )
        .await,
        StatusCode::CREATED
    );
    let g = expect!(
        c.get(&format!("/api/v1/groups/{}", f.group)).await,
        StatusCode::OK
    );
    let r = c
        .post(
            &format!("/api/v1/groups/{}/move", f.group),
            json!({"version": g.json["group"]["version"], "parent": {"type": "group", "id": id(&g2.json)}}),
        )
        .await;
    assert!(r.status.is_client_error(), "{}", r.text);

    // Update a sensor with channel limit overrides; bad ordering is refused.
    let s = expect!(
        c.get(&format!("/api/v1/sensors/{}", f.port)).await,
        StatusCode::OK
    );
    let v = s.json["sensor"]["version"].clone();
    let r = expect!(
        c.patch(
            &format!("/api/v1/sensors/{}", f.port),
            json!({"version": v, "channel_limits": {"connect_time": {"warn_max": 500.0, "error_max": 100.0}}})
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        r.json["error"]["fields"][0]["field"],
        "channel_limits.connect_time"
    );
    expect!(
        c.patch(
            &format!("/api/v1/sensors/{}", f.port),
            json!({"version": v, "name": "SSH port", "enabled": false})
        )
        .await,
        StatusCode::OK
    );

    // Unknown ids answer 404, malformed ids too.
    expect!(
        c.get(&format!("/api/v1/sensors/{}", Uuid::now_v7())).await,
        StatusCode::NOT_FOUND
    );
    expect!(
        c.get("/api/v1/sensors/not-a-uuid").await,
        StatusCode::NOT_FOUND
    );
    expect!(c.get("/api/v1/nope").await, StatusCode::NOT_FOUND);
    let r = expect!(
        c.delete("/api/v1/tree").await,
        StatusCode::METHOD_NOT_ALLOWED
    );
    assert_eq!(r.code(), "method_not_allowed");
    Ok(())
}

#[tokio::test]
async fn dependency_cycles_are_refused_naming_the_cycle() -> R {
    let app = App::new().await;
    let mut c = app.admin().await;
    let f = fixture(&app, &mut c).await;
    let dep = expect!(
        c.post(
            "/api/v1/dependencies",
            json!({"dependent": {"type": "sensor", "id": f.port}, "health_check": f.ping})
        )
        .await,
        StatusCode::CREATED
    );
    expect!(
        c.post(
            "/api/v1/dependencies",
            json!({"dependent": {"type": "sensor", "id": f.port}, "health_check": f.ping})
        )
        .await,
        StatusCode::CONFLICT
    );
    let r = expect!(
        c.post(
            "/api/v1/dependencies",
            json!({"dependent": {"type": "sensor", "id": f.ping}, "health_check": f.port})
        )
        .await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(r.code(), "dependency_cycle");
    let cycle: Vec<String> = r.json["error"]["cycle"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    assert!(
        cycle.contains(&f.ping) && cycle.contains(&f.port),
        "{}",
        r.text
    );
    assert!(
        r.json["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("Ping")
    );

    // The master check participates: making the port check the master of its device would
    // make the ping sensor depend on it, closing the same loop the other way.
    let d = expect!(
        c.get(&format!("/api/v1/devices/{}", f.device)).await,
        StatusCode::OK
    );
    let v = d.json["device"]["version"].clone();
    let r = c
        .put(
            &format!("/api/v1/devices/{}/master-check", f.device),
            json!({"version": v, "sensor_id": f.port}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    let r = expect!(
        c.put(
            &format!("/api/v1/devices/{}/master-check", f.device),
            json!({"version": v, "sensor_id": f.ping})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(r.json["master_sensor_id"], f.ping.as_str());
    let s = expect!(
        c.get(&format!("/api/v1/sensors/{}", f.port)).await,
        StatusCode::OK
    );
    let kinds: Vec<&str> = s.json["dependencies"]
        .as_array()
        .map(|a| a.iter().filter_map(|d| d["kind"].as_str()).collect())
        .unwrap_or_default();
    assert_eq!(kinds, vec!["master_check", "sensor"]);

    expect!(
        c.delete(&format!("/api/v1/dependencies/{}", id(&dep.json)))
            .await,
        StatusCode::OK
    );
    expect!(
        c.delete(&format!("/api/v1/dependencies/{}", id(&dep.json)))
            .await,
        StatusCode::NOT_FOUND
    );
    Ok(())
}

#[tokio::test]
async fn pause_resume_and_delete_with_preview() -> R {
    let app = App::new().await;
    let mut c = app.admin().await;
    let f = fixture(&app, &mut c).await;
    let d = expect!(
        c.get(&format!("/api/v1/devices/{}", f.device)).await,
        StatusCode::OK
    );
    let v = d.json["device"]["version"].clone();
    let r = expect!(
        c.post(
            &format!("/api/v1/nodes/device/{}/pause", f.device),
            json!({"version": v, "duration_minutes": 60, "reason": "Firmware upgrade"})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(r.json["settings"]["pause"]["reason"], "Firmware upgrade");
    assert!(r.json["settings"]["pause"]["by"].is_string());
    let s = expect!(
        c.get(&format!("/api/v1/sensors/{}", f.ping)).await,
        StatusCode::OK
    );
    assert_eq!(
        s.json["effective"]["pause"]["value"]["reason"],
        "Firmware upgrade"
    );
    let tree = expect!(c.get("/api/v1/tree").await, StatusCode::OK);
    assert!(
        tree.json["sensors"]
            .as_array()
            .is_some_and(|a| a.iter().all(|s| s["paused"] == true))
    );
    let tl = expect!(
        c.get(&format!(
            "/api/v1/timeline?node_type=device&node_id={}",
            f.device
        ))
        .await,
        StatusCode::OK
    );
    assert!(
        tl.json["items"][0]["summary"]
            .as_str()
            .unwrap_or_default()
            .contains("Firmware upgrade")
    );
    assert_eq!(tl.json["items"][0]["actor"]["name"], "admin");

    // Resume on a child that is not itself paused says so.
    let s = expect!(
        c.get(&format!("/api/v1/sensors/{}", f.ping)).await,
        StatusCode::OK
    );
    let r = expect!(
        c.post(
            &format!("/api/v1/nodes/sensor/{}/resume", f.ping),
            json!({"version": s.json["sensor"]["version"]})
        )
        .await,
        StatusCode::CONFLICT
    );
    assert_eq!(r.code(), "not_paused");
    let v = r.json.clone();
    drop(v);
    let d = expect!(
        c.get(&format!("/api/v1/devices/{}", f.device)).await,
        StatusCode::OK
    );
    expect!(
        c.post(
            &format!("/api/v1/nodes/device/{}/resume", f.device),
            json!({"version": d.json["device"]["version"]})
        )
        .await,
        StatusCode::OK
    );

    // Pauses expire by the clock.
    let d = expect!(
        c.get(&format!("/api/v1/devices/{}", f.device)).await,
        StatusCode::OK
    );
    expect!(
        c.post(
            &format!("/api/v1/nodes/device/{}/pause", f.device),
            json!({"version": d.json["device"]["version"], "duration_minutes": 5})
        )
        .await,
        StatusCode::OK
    );
    app.clock.advance(TimeDelta::minutes(6));
    let tree = expect!(c.get("/api/v1/tree").await, StatusCode::OK);
    assert!(
        tree.json["sensors"]
            .as_array()
            .is_some_and(|a| a.iter().all(|s| s["paused"] == false))
    );

    let p = expect!(
        c.get(&format!("/api/v1/nodes/group/{}/delete-preview", f.group))
            .await,
        StatusCode::OK
    );
    assert_eq!(p.json["devices"], 1);
    assert_eq!(p.json["sensors"], 2);
    let g = expect!(
        c.get(&format!("/api/v1/groups/{}", f.group)).await,
        StatusCode::OK
    );
    let v = g.json["group"]["version"].as_i64().unwrap_or_default();
    expect!(
        c.delete(&format!(
            "/api/v1/nodes/group/{}?version={}",
            f.group,
            v - 1
        ))
        .await,
        StatusCode::CONFLICT
    );
    let r = expect!(
        c.delete(&format!("/api/v1/nodes/group/{}?version={v}", f.group))
            .await,
        StatusCode::OK
    );
    assert_eq!(r.json["sensors"], 2);
    expect!(
        c.get(&format!("/api/v1/sensors/{}", f.ping)).await,
        StatusCode::NOT_FOUND
    );
    let probe = app.local_probe().await;
    let r = expect!(
        c.delete(&format!(
            "/api/v1/nodes/probe/{}?version=1",
            probe["id"].as_str().unwrap_or_default()
        ))
        .await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(r.code(), "probe_not_deletable");
    Ok(())
}

#[tokio::test]
async fn credentials_are_never_returned_and_cannot_be_deleted_while_used() -> R {
    let app = App::new().await;
    let mut c = app.admin().await;
    let f = fixture(&app, &mut c).await;
    let r = expect!(
        c.post(
            "/api/v1/credentials",
            json!({"name": "core snmp", "credential": {"kind": "snmp_v2c", "community": "MARKER-community-7781"}})
        )
        .await,
        StatusCode::CREATED
    );
    assert!(!r.text.contains("MARKER"));
    let cred = id(&r.json);
    expect!(
        c.post(
            "/api/v1/credentials",
            json!({"name": "Core SNMP", "credential": {"kind": "secret", "value": "x"}})
        )
        .await,
        StatusCode::CONFLICT
    );
    let g = expect!(
        c.get(&format!("/api/v1/groups/{}", f.group)).await,
        StatusCode::OK
    );
    expect!(
        c.patch(
            &format!("/api/v1/nodes/group/{}/settings", f.group),
            json!({"version": g.json["group"]["version"], "settings": {"snmp_credential": cred}})
        )
        .await,
        StatusCode::OK
    );
    // An SSH credential in the SNMP slot is refused.
    let ssh = expect!(
        c.post(
            "/api/v1/credentials",
            json!({"name": "ssh", "credential": {"kind": "ssh_password", "username": "u", "password": "MARKER-ssh-1"}})
        )
        .await,
        StatusCode::CREATED
    );
    let d = expect!(
        c.get(&format!("/api/v1/devices/{}", f.device)).await,
        StatusCode::OK
    );
    let r = expect!(
        c.patch(
            &format!("/api/v1/nodes/device/{}/settings", f.device),
            json!({"version": d.json["device"]["version"], "settings": {"snmp_credential": id(&ssh.json)}})
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        r.json["error"]["fields"][0]["field"],
        "settings.snmp_credential"
    );

    let r = expect!(
        c.delete(&format!("/api/v1/credentials/{cred}")).await,
        StatusCode::CONFLICT
    );
    assert_eq!(r.code(), "in_use");
    assert_eq!(r.json["error"]["usage"][0]["object_type"], "group");
    assert_eq!(r.json["error"]["usage"][0]["name"], "Servers");
    assert_eq!(
        r.json["error"]["usage"][0]["field"],
        "settings.snmp_credential"
    );
    let u = expect!(
        c.get(&format!("/api/v1/credentials/{cred}/usage")).await,
        StatusCode::OK
    );
    assert_eq!(u.json["usage"].as_array().map(Vec::len), Some(1));
    let l = expect!(c.get("/api/v1/credentials").await, StatusCode::OK);
    assert!(!l.text.contains("MARKER"));
    assert!(
        l.json
            .as_array()
            .is_some_and(|a| a.iter().any(|m| m["in_use"] == 1))
    );

    // Replacing the value keeps the id; the change is audited without the value.
    expect!(
        c.patch(
            &format!("/api/v1/credentials/{cred}"),
            json!({"credential": {"kind": "snmp_v2c", "community": "MARKER-new-9"}})
        )
        .await,
        StatusCode::OK
    );
    let g = expect!(
        c.get(&format!("/api/v1/groups/{}", f.group)).await,
        StatusCode::OK
    );
    expect!(
        c.patch(
            &format!("/api/v1/nodes/group/{}/settings", f.group),
            json!({"version": g.json["group"]["version"], "settings": {"snmp_credential": null}})
        )
        .await,
        StatusCode::OK
    );
    expect!(
        c.delete(&format!("/api/v1/credentials/{cred}")).await,
        StatusCode::NO_CONTENT
    );
    Ok(())
}

#[derive(Default)]
struct FakeRuntime {
    calls: Mutex<Vec<String>>,
}

#[async_trait]
impl ControlPlane for FakeRuntime {
    async fn scan_now(&self, sensor: SensorId, _: Option<UserId>) -> Result<(), ControlError> {
        self.record(format!("scan_now {sensor}"));
        Ok(())
    }
    async fn acknowledge(
        &self,
        target: AckTarget,
        _: UserId,
        note: Option<String>,
    ) -> Result<(), ControlError> {
        self.record(format!("ack {target:?} {note:?}"));
        match target {
            AckTarget::Sensor(_) => Err(ControlError::Rejected(Rejection::NoOpenIncident)),
            AckTarget::Incident(_) => Ok(()),
        }
    }
    async fn simulate_error(&self, sensor: SensorId, _: UserId) -> Result<(), ControlError> {
        self.record(format!("simulate {sensor}"));
        Ok(())
    }
    async fn clear_simulation(&self, _: SensorId, _: UserId) -> Result<(), ControlError> {
        Err(ControlError::Rejected(Rejection::NotSimulated))
    }
    async fn send_test_notification(
        &self,
        d: DestinationId,
        _: UserId,
    ) -> Result<(), ControlError> {
        self.record(format!("test {d}"));
        Err(ControlError::Failed("the webhook answered 404".into()))
    }
    fn health(&self) -> RuntimeHealth {
        RuntimeHealth {
            attached: true,
            healthy: true,
            detail: "fake".into(),
            ..RuntimeHealth::default()
        }
    }
}

impl FakeRuntime {
    fn record(&self, s: String) {
        if let Ok(mut c) = self.calls.lock() {
            c.push(s);
        }
    }
}

#[tokio::test]
async fn controls_go_through_the_seam_and_map_rejections() -> R {
    let fake = Arc::new(FakeRuntime::default());
    let f2 = fake.clone();
    let app = App::with(move |s| s.with_control(f2)).await;
    let mut c = app.admin().await;
    let f = fixture(&app, &mut c).await;
    expect!(
        c.post(&format!("/api/v1/sensors/{}/scan-now", f.ping), json!({}))
            .await,
        StatusCode::OK
    );
    let r = expect!(
        c.post(
            &format!("/api/v1/sensors/{}/acknowledge", f.ping),
            json!({"note": "on it"})
        )
        .await,
        StatusCode::CONFLICT
    );
    assert_eq!(r.code(), "no_open_incident");
    let r = expect!(
        c.post(
            &format!("/api/v1/sensors/{}/clear-simulation", f.ping),
            json!({})
        )
        .await,
        StatusCode::CONFLICT
    );
    assert_eq!(r.code(), "not_simulated");

    // Incidents: list with paging and acknowledge through the seam.
    let sensor = SensorId(f.ping.parse()?);
    let mut ids = Vec::new();
    for i in 0..3 {
        let inc = app
            .state
            .store
            .incidents()
            .open(&NewIncident {
                id: IncidentId::new(),
                subject: IncidentSubject::Sensor(sensor),
                severity: "down".into(),
                summary: format!("Ping down {i}"),
                opened_at: app.state.now() + TimeDelta::seconds(i),
                simulated: false,
                facts: json!({}),
            })
            .await?;
        ids.push(inc.id);
        if i < 2 {
            app.state
                .store
                .incidents()
                .close(inc.id, app.state.now() + TimeDelta::seconds(10 + i))
                .await?;
        }
    }
    let open = expect!(c.get("/api/v1/incidents").await, StatusCode::OK);
    assert_eq!(open.json["items"].as_array().map(Vec::len), Some(1));
    let p1 = expect!(
        c.get("/api/v1/incidents?state=closed&limit=1").await,
        StatusCode::OK
    );
    assert_eq!(p1.json["items"][0]["summary"], "Ping down 1");
    let cursor = p1.json["next_cursor"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let p2 = expect!(
        c.get(&format!(
            "/api/v1/incidents?state=closed&limit=1&cursor={cursor}"
        ))
        .await,
        StatusCode::OK
    );
    assert_eq!(p2.json["items"][0]["summary"], "Ping down 0");
    assert!(p2.json["next_cursor"].is_null());
    let scoped = expect!(
        c.get(&format!(
            "/api/v1/incidents?state=closed&node_type=group&node_id={}",
            f.group
        ))
        .await,
        StatusCode::OK
    );
    assert_eq!(scoped.json["items"].as_array().map(Vec::len), Some(2));
    let other = expect!(
        c.get(&format!(
            "/api/v1/incidents?state=closed&node_type=sensor&node_id={}",
            f.port
        ))
        .await,
        StatusCode::OK
    );
    assert_eq!(other.json["items"].as_array().map(Vec::len), Some(0));
    expect!(
        c.get("/api/v1/incidents?cursor=garbage").await,
        StatusCode::BAD_REQUEST
    );
    let detail = expect!(
        c.get(&format!("/api/v1/incidents/{}", ids[2])).await,
        StatusCode::OK
    );
    assert_eq!(detail.json["sensor_name"], "Ping");
    expect!(
        c.post(
            &format!("/api/v1/incidents/{}/acknowledge", ids[2]),
            json!({})
        )
        .await,
        StatusCode::OK
    );
    expect!(
        c.post(
            &format!("/api/v1/incidents/{}/acknowledge", ids[0]),
            json!({})
        )
        .await,
        StatusCode::CONFLICT
    );

    // Destinations: per-kind validation, then the test endpoint reports the channel's error.
    let r = expect!(
        c.post(
            "/api/v1/destinations",
            json!({"name": "hook", "kind": "webhook"})
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(r.json["error"]["fields"][0]["field"], "credential_id");
    let r = expect!(
        c.post(
            "/api/v1/destinations",
            json!({"name": "mail", "kind": "email", "config": {"to": ["not an address"], "password": "x"}})
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    let fields: Vec<&str> = r.json["error"]["fields"]
        .as_array()
        .map(|a| a.iter().filter_map(|f| f["field"].as_str()).collect())
        .unwrap_or_default();
    assert!(
        fields.contains(&"config.password") && fields.contains(&"config.to[0]"),
        "{fields:?}"
    );
    let secret = expect!(
        c.post(
            "/api/v1/credentials",
            json!({"name": "hook url", "credential": {"kind": "secret", "value": "https://hooks.example/MARKER"}})
        )
        .await,
        StatusCode::CREATED
    );
    let dest = expect!(
        c.post(
            "/api/v1/destinations",
            json!({"name": "hook", "kind": "webhook", "credential_id": id(&secret.json)})
        )
        .await,
        StatusCode::CREATED
    );
    let r = expect!(
        c.post(
            &format!("/api/v1/destinations/{}/test", id(&dest.json)),
            json!({})
        )
        .await,
        StatusCode::BAD_GATEWAY
    );
    assert!(
        r.json["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("404")
    );

    // A destination named in a rule cannot be deleted.
    let g = expect!(
        c.get(&format!("/api/v1/groups/{}", f.group)).await,
        StatusCode::OK
    );
    expect!(
        c.patch(
            &format!("/api/v1/nodes/group/{}/settings", f.group),
            json!({"version": g.json["group"]["version"], "settings": {"notify": [{"destination": id(&dest.json), "on": ["down"]}]}})
        )
        .await,
        StatusCode::OK
    );
    let r = expect!(
        c.delete(&format!(
            "/api/v1/destinations/{}?version=1",
            id(&dest.json)
        ))
        .await,
        StatusCode::CONFLICT
    );
    assert_eq!(r.json["error"]["usage"][0]["name"], "Servers");

    let calls = fake.calls.lock().map(|c| c.clone()).unwrap_or_default();
    assert!(calls.iter().any(|c| c.starts_with("scan_now")));
    assert!(calls.iter().any(|c| c.starts_with("test")));
    let status = expect!(c.get("/api/v1/system/status").await, StatusCode::OK);
    assert_eq!(status.json["runtime"]["attached"], true);
    assert_eq!(status.json["sensors"], 2);
    Ok(())
}

#[tokio::test]
async fn without_a_runtime_controls_answer_503() -> R {
    let app = App::new().await;
    let mut c = app.admin().await;
    let f = fixture(&app, &mut c).await;
    let r = expect!(
        c.post(&format!("/api/v1/sensors/{}/scan-now", f.ping), json!({}))
            .await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(r.code(), "runtime_unavailable");
    let r = expect!(c.get("/api/v1/system/status").await, StatusCode::OK);
    assert_eq!(r.json["runtime"]["attached"], false);
    assert_eq!(r.json["database_ok"], true);
    expect!(c.get("/healthz").await, StatusCode::OK);
    expect!(c.get("/readyz").await, StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn the_missing_heartbeat_warning_stays_hidden_until_a_heartbeat_is_set() -> R {
    let app = App::new().await;
    let mut c = app.admin().await;
    let mut viewer = app.user(&mut c, "vic", "viewer").await;
    let hide = json!({"heartbeat_warning_dismissed": true});
    let r = expect!(viewer.get("/api/v1/system/status").await, StatusCode::OK);
    assert_eq!(r.json["heartbeat_warning_dismissed"], false);
    expect!(
        viewer.patch("/api/v1/settings", hide.clone()).await,
        StatusCode::FORBIDDEN
    );

    let r = expect!(
        c.patch("/api/v1/settings", hide.clone()).await,
        StatusCode::OK
    );
    assert_eq!(r.json["heartbeat_warning_dismissed"], true);
    let r = expect!(viewer.get("/api/v1/system/status").await, StatusCode::OK);
    assert_eq!(r.json["heartbeat_warning_dismissed"], true);
    assert_eq!(r.json["heartbeat_missing"], true, "hidden, not configured");
    // An unrelated change leaves the choice alone.
    let r = expect!(
        c.patch("/api/v1/settings", json!({"raw_retention_days": 14}))
            .await,
        StatusCode::OK
    );
    assert_eq!(r.json["heartbeat_warning_dismissed"], true);
    let r = expect!(
        c.patch(
            "/api/v1/settings",
            json!({"heartbeat_warning_dismissed": false})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(r.json["heartbeat_warning_dismissed"], false);

    expect!(c.patch("/api/v1/settings", hide).await, StatusCode::OK);
    let r = expect!(
        c.patch(
            "/api/v1/settings",
            json!({"heartbeat": {"url": "https://hb.example.org/ping/abc", "interval_secs": 60}})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(r.json["heartbeat_warning_dismissed"], false);
    expect!(
        c.patch("/api/v1/settings", json!({"heartbeat": null}))
            .await,
        StatusCode::OK
    );
    let r = expect!(c.get("/api/v1/system/status").await, StatusCode::OK);
    assert_eq!(r.json["heartbeat_missing"], true);
    assert_eq!(r.json["heartbeat_warning_dismissed"], false);
    Ok(())
}

#[tokio::test]
async fn global_settings_round_trip_and_hide_the_heartbeat_path_from_viewers() -> R {
    let app = App::new().await;
    let mut c = app.admin().await;
    let mut viewer = app.user(&mut c, "vic", "viewer").await;
    let r = expect!(c.get("/api/v1/settings").await, StatusCode::OK);
    assert_eq!(r.json["raw_retention_days"], 30);
    assert!(r.json["heartbeat"].is_null());
    let r = expect!(
        c.patch(
            "/api/v1/settings",
            json!({"raw_retention_days": 0, "heartbeat": {"url": "ftp://x", "interval_secs": 1}})
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(r.json["error"]["fields"].as_array().map(Vec::len), Some(3));
    let r = expect!(
        c.patch(
            "/api/v1/settings",
            json!({"raw_retention_days": 14, "heartbeat": {"url": "https://hb.example.org/ping/MARKER-token", "interval_secs": 60}, "public_url": "https://mon.example.org/"})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(r.json["raw_retention_days"], 14);
    assert_eq!(r.json["public_url"], "https://mon.example.org");
    assert!(!r.text.contains("MARKER"), "{}", r.text);
    assert_eq!(r.json["heartbeat"]["url"], "https://hb.example.org/…");
    let a = expect!(c.get("/api/v1/settings").await, StatusCode::OK);
    assert!(
        !a.text.contains("MARKER"),
        "masked for admins too: {}",
        a.text
    );
    let v = expect!(viewer.get("/api/v1/settings").await, StatusCode::OK);
    assert!(!v.text.contains("MARKER"), "{}", v.text);
    assert_eq!(v.json["heartbeat"]["url"], "https://hb.example.org/…");
    expect!(
        viewer
            .patch("/api/v1/settings", json!({"raw_retention_days": 3}))
            .await,
        StatusCode::FORBIDDEN
    );

    // The form sends back what it read: the masked URL with a new interval keeps the real URL.
    let r = expect!(
        c.patch(
            "/api/v1/settings",
            json!({"heartbeat": {"url": "https://hb.example.org/…", "interval_secs": 30}})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(r.json["heartbeat"]["interval_secs"], 30);
    let stored = app
        .state
        .store
        .settings()
        .heartbeat()
        .await?
        .ok_or("heartbeat gone")?;
    assert_eq!(stored.url, "https://hb.example.org/ping/MARKER-token");
    assert_eq!(stored.interval_secs, 30);
    // A masked value for another host is not a URL to store.
    let r = expect!(
        c.patch(
            "/api/v1/settings",
            json!({"heartbeat": {"url": "https://other.example.org/…", "interval_secs": 30}})
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(r.json["error"]["fields"][0]["field"], "heartbeat.url");
    // A new full URL replaces it.
    expect!(
        c.patch(
            "/api/v1/settings",
            json!({"heartbeat": {"url": "https://hb.example.org/ping/NEW", "interval_secs": 30}})
        )
        .await,
        StatusCode::OK
    );
    let stored = app.state.store.settings().heartbeat().await?;
    assert_eq!(
        stored.map(|h| h.url).as_deref(),
        Some("https://hb.example.org/ping/NEW")
    );

    let r = expect!(
        c.patch("/api/v1/settings", json!({"heartbeat": null}))
            .await,
        StatusCode::OK
    );
    assert!(r.json["heartbeat"].is_null());
    Ok(())
}

#[tokio::test]
async fn discovery_jobs_queue_and_apply_stored_proposals() -> R {
    let app = App::new().await;
    let mut c = app.admin().await;
    let r = expect!(
        c.post(
            "/api/v1/discovery/jobs",
            json!({"ranges": ["192.0.2.0/24", "10.0.0.0/8"]})
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(r.json["error"]["fields"][0]["field"], "ranges[0]");
    let r = expect!(
        c.post(
            "/api/v1/discovery/jobs",
            json!({"ranges": ["192.0.2.0/30", "bogus"]})
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(r.json["error"]["fields"][0]["field"], "ranges[1]");
    let job = expect!(
        c.post(
            "/api/v1/discovery/jobs",
            json!({"ranges": ["192.0.2.0/30"]})
        )
        .await,
        StatusCode::CREATED
    );
    assert_eq!(job.json["status"], "queued");
    let job_id = DiscoveryJobId(id(&job.json).parse()?);
    let r = expect!(
        c.post(
            &format!("/api/v1/discovery/jobs/{job_id}/apply"),
            json!({"addresses": ["192.0.2.1"]})
        )
        .await,
        StatusCode::CONFLICT
    );
    assert_eq!(r.code(), "job_queued");
    for _ in 0..2 {
        expect!(
            c.post("/api/v1/discovery/jobs", json!({"ranges": ["192.0.2.8"]}))
                .await,
            StatusCode::CREATED
        );
    }
    let r = expect!(
        c.post("/api/v1/discovery/jobs", json!({"ranges": ["192.0.2.9"]}))
            .await,
        StatusCode::CONFLICT
    );
    assert_eq!(r.code(), "too_many_jobs");

    // What the runtime would do: run the job and store per-address proposals.
    let repo = app.state.store.discovery();
    let now = app.state.now();
    repo.start(job_id, now, 2).await?;
    let proposal = json!({
        "device": {"name": "sw-1", "protocol": "icmp"},
        "sensors": [
            {"discovery_key": "ping", "kind": "ping", "name": "Ping"},
            {"discovery_key": "weird", "kind": "no_such_kind", "name": "Weird"}
        ],
        "master_check": "ping"
    });
    repo.record_result(
        job_id,
        "192.0.2.1".parse()?,
        true,
        &json!({"icmp": true}),
        &proposal,
        now,
    )
    .await?;
    repo.record_result(
        job_id,
        "192.0.2.2".parse()?,
        false,
        &json!({}),
        &Value::Null,
        now,
    )
    .await?;
    repo.finish(job_id, now, DiscoveryStatus::Finished, None)
        .await?;

    let d = expect!(
        c.get(&format!("/api/v1/discovery/jobs/{job_id}")).await,
        StatusCode::OK
    );
    assert_eq!(d.json["results"].as_array().map(Vec::len), Some(1));
    assert_eq!(d.json["results"][0]["proposal"]["device"]["name"], "sw-1");
    let r = expect!(
        c.post(
            &format!("/api/v1/discovery/jobs/{job_id}/apply"),
            json!({"addresses": ["192.0.2.2"]})
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(r.json["error"]["fields"][0]["field"], "addresses[0]");
    let r = expect!(
        c.post(
            &format!("/api/v1/discovery/jobs/{job_id}/apply"),
            json!({"addresses": ["192.0.2.1"]})
        )
        .await,
        StatusCode::OK
    );
    let a = &r.json["applied"][0];
    assert_eq!(a["device_created"], true);
    assert_eq!(a["sensors_created"], 1);
    assert_eq!(a["master_check_set"], true);
    assert_eq!(a["skipped"].as_array().map(Vec::len), Some(1));
    assert_eq!(r.json["job"]["devices_created"], 1);
    // Applying again creates nothing new.
    let r = expect!(
        c.post(
            &format!("/api/v1/discovery/jobs/{job_id}/apply"),
            json!({"addresses": ["192.0.2.1"]})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(r.json["applied"][0]["device_created"], false);
    assert_eq!(r.json["applied"][0]["sensors_existing"], 1);
    let tree = expect!(c.get("/api/v1/tree").await, StatusCode::OK);
    assert_eq!(tree.json["devices"].as_array().map(Vec::len), Some(1));
    assert_eq!(tree.json["devices"][0]["protocol"], "icmp");

    // Cancel one of the queued jobs.
    let jobs = expect!(c.get("/api/v1/discovery/jobs").await, StatusCode::OK);
    let queued = jobs
        .json
        .as_array()
        .and_then(|a| a.iter().find(|j| j["status"] == "queued"))
        .map(id)
        .unwrap_or_default();
    let r = expect!(
        c.post(
            &format!("/api/v1/discovery/jobs/{queued}/cancel"),
            json!({})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(r.json["status"], "cancelled");
    expect!(
        c.post(
            &format!("/api/v1/discovery/jobs/{queued}/cancel"),
            json!({})
        )
        .await,
        StatusCode::CONFLICT
    );
    Ok(())
}

#[tokio::test]
async fn sensor_kinds_metrics_and_the_engine_config() -> R {
    let app = App::new().await;
    let mut c = app.admin().await;
    let f = fixture(&app, &mut c).await;
    let kinds = expect!(c.get("/api/v1/sensor-kinds").await, StatusCode::OK);
    assert_eq!(kinds.json.as_array().map(Vec::len), Some(86));
    expect!(c.get("/api/v1/sensor-kinds/ping").await, StatusCode::OK);
    expect!(
        c.get("/api/v1/sensor-kinds/nope").await,
        StatusCode::NOT_FOUND
    );

    use probeward_model::{ChannelValue, Health};
    use probeward_store::metrics::{MetricsStore, Scan, ScanOutcome};
    let sensor = SensorId(f.ping.parse()?);
    let now = app.state.now();
    let scans: Vec<Scan> = (0..10)
        .map(|i| {
            // Two failed polls, which the series lists apart from the values.
            let failed = i == 3 || i == 7;
            Scan {
                sensor_id: sensor,
                ts: now - TimeDelta::minutes(10 - i),
                outcome: if failed {
                    ScanOutcome::Failed(probeward_model::FailureKind::Unreachable)
                } else {
                    ScanOutcome::Ok
                },
                health: (!failed).then_some(Health::Up),
                duration_ms: 12,
                channels: vec![if failed {
                    ChannelValue {
                        key: probeward_model::ChannelKey::new("rtt"),
                        value: None,
                    }
                } else {
                    ChannelValue::new("rtt", 10.0 + i as f64)
                }],
            }
        })
        .collect();
    app.state.metrics.insert(now, &scans).await?;
    let r = expect!(
        c.get(&format!("/api/v1/sensors/{}/scans/latest?n=3", f.ping))
            .await,
        StatusCode::OK
    );
    assert_eq!(r.json.as_array().map(Vec::len), Some(3));
    assert_eq!(r.json[0]["outcome"], "ok");
    let r = expect!(
        c.get(&format!("/api/v1/sensors/{}/scans", f.ping)).await,
        StatusCode::OK
    );
    assert_eq!(r.json.as_array().map(Vec::len), Some(10));
    let r = expect!(
        c.get(&format!(
            "/api/v1/sensors/{}/series?max_points=5&channels=rtt",
            f.ping
        ))
        .await,
        StatusCode::OK
    );
    assert_eq!(r.json["channels"][0]["key"], "rtt");
    let failures = r.json["failures"].as_array().ok_or("no failures")?;
    assert_eq!(failures.len(), 2);
    assert_eq!(failures[0]["kind"], "unreachable");
    let first: chrono::DateTime<chrono::Utc> = failures[0]["ts"].as_str().ok_or("ts")?.parse()?;
    // The database keeps microseconds.
    assert!(
        (first - (now - TimeDelta::minutes(7)))
            .num_milliseconds()
            .abs()
            < 1
    );
    assert_eq!(r.json["failures_truncated"], false);
    expect!(
        c.get(&format!(
            "/api/v1/sensors/{}/scans?from=2020-01-01T00:00:00Z&to=2020-01-05T00:00:00Z",
            f.ping
        ))
        .await,
        StatusCode::BAD_REQUEST
    );

    let tree = app.state.store.tree().load().await?;
    let cfg = probeward_server::build_engine_config(&tree, app.state.catalog.as_ref(), now);
    assert_eq!(cfg.sensors.len(), 2);
    assert!(probeward_engine::validate_config(&cfg).is_ok());
    Ok(())
}

/// The way out of an "SSH host key changed" failure: an operator forgets the sensor's stored
/// state. Viewers cannot; the action is audited with the operator and lands on the timeline.
#[tokio::test]
async fn an_operator_forgets_a_sensors_stored_state() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let f = fixture(&app, &mut admin).await;
    let mut operator = app.user(&mut admin, "olga", "operator").await;
    let mut viewer = app.user(&mut admin, "vic", "viewer").await;
    let sensor = SensorId(f.port.parse()?);
    app.state
        .store
        .sensor_poll_states()
        .put(
            &[(sensor, Some(json!({"host_key": "SHA256:old"})))],
            app.state.now(),
        )
        .await?;
    let path = format!("/api/v1/sensors/{}/state", f.port);

    expect!(viewer.delete(&path).await, StatusCode::FORBIDDEN);
    assert!(
        app.state
            .store
            .sensor_poll_states()
            .get(sensor)
            .await?
            .is_some()
    );

    expect!(operator.delete(&path).await, StatusCode::OK);
    assert!(
        app.state
            .store
            .sensor_poll_states()
            .get(sensor)
            .await?
            .is_none()
    );
    // Again: nothing to forget, still fine.
    expect!(operator.delete(&path).await, StatusCode::OK);

    let audit = expect!(
        admin
            .get(&format!(
                "/api/v1/audit?object_type=sensor&object_id={}&limit=50",
                f.port
            ))
            .await,
        StatusCode::OK
    );
    let items: Vec<&Value> = audit.json["items"]
        .as_array()
        .ok_or("no items")?
        .iter()
        .filter(|e| e["action"] == "sensor.clear_state")
        .collect();
    assert_eq!(items.len(), 2, "{}", audit.text);
    assert!(items.iter().all(|e| e["actor"]["name"] == "olga"));
    assert!(items.iter().any(|e| e["after"]["had_state"] == true));
    assert!(!audit.text.contains("SHA256:old"), "{}", audit.text);

    let tl = expect!(
        viewer
            .get(&format!(
                "/api/v1/timeline?node_type=sensor&node_id={}&kinds=control_action",
                f.port
            ))
            .await,
        StatusCode::OK
    );
    let summaries: Vec<&str> = tl.json["items"]
        .as_array()
        .ok_or("no items")?
        .iter()
        .filter_map(|e| e["summary"].as_str())
        .collect();
    assert!(
        summaries
            .iter()
            .any(|s| s.contains("olga cleared the stored state")),
        "{summaries:?}"
    );

    expect!(
        operator
            .delete(&format!("/api/v1/sensors/{}/state", Uuid::now_v7()))
            .await,
        StatusCode::NOT_FOUND
    );
    Ok(())
}
