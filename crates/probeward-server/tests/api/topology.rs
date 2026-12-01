//! Topology scans through the API, against scripted SNMP agents: a scan reads the tables, the
//! proposals come back with the dependency state of each device, accepting writes ordinary
//! dependencies, and what must be refused is refused.

use crate::common::{App, Client, R};
use async_trait::async_trait;
use axum::http::StatusCode;
use probeward_model::Credential;
use probeward_sensors::ProtoError;
use probeward_sensors::proto::snmp::{Oid, SnmpClient, SnmpSession, SnmpValue};
use probeward_sensors::testing::{FakeSnmp, Fakes};
use probeward_server::runtime::topology::TopologyScanner;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

const COMMUNITY: &str = "topo-secret-marker";

/// One agent per address; an address with none stays silent, as a dead one does.
struct Agents(HashMap<IpAddr, FakeSnmp>);

#[async_trait]
impl SnmpClient for Agents {
    async fn open(
        &self,
        addr: SocketAddr,
        credential: &Credential,
        timeout: Duration,
    ) -> Result<Box<dyn SnmpSession>, ProtoError> {
        match self.0.get(&addr.ip()) {
            Some(a) => a.open(addr, credential, timeout).await,
            None => Err(ProtoError::timeout("no SNMP answer")),
        }
    }
}

fn s(b: &[u8]) -> SnmpValue {
    SnmpValue::OctetString(b.to_vec())
}

fn mac(n: u8) -> [u8; 6] {
    [2, 0, 0, 0, 0, n]
}

fn dotted(m: [u8; 6]) -> String {
    m.iter().map(u8::to_string).collect::<Vec<_>>().join(".")
}

fn agent(rows: Vec<(String, SnmpValue)>) -> FakeSnmp {
    FakeSnmp::new(
        rows.into_iter()
            .filter_map(|(o, v)| Oid::parse(&o).map(|o| (o, v)))
            .collect::<Vec<_>>(),
    )
}

/// core (192.0.2.1) -- dist (192.0.2.2) -- access (192.0.2.3); the core finds the others in its
/// forwarding table, the distribution switch names the access switch by LLDP.
fn agents() -> Agents {
    let fdb = "1.3.6.1.2.1.17.4.3.1.2";
    let base = "1.3.6.1.2.1.17.1.4.1.2";
    let core = agent(vec![
        ("1.3.6.1.2.1.1.5.0".into(), s(b"core")),
        ("1.3.6.1.2.1.31.1.1.1.1.1".into(), s(b"Gi1")),
        ("1.3.6.1.2.1.2.2.1.6.1".into(), s(&mac(1))),
        (format!("{base}.1"), SnmpValue::Integer(1)),
        (format!("{fdb}.{}", dotted(mac(2))), SnmpValue::Integer(1)),
        (format!("{fdb}.{}", dotted(mac(3))), SnmpValue::Integer(1)),
        ("1.3.6.1.2.1.4.22.1.2.1.192.0.2.2".into(), s(&mac(2))),
        ("1.3.6.1.2.1.4.22.1.2.1.192.0.2.3".into(), s(&mac(3))),
    ]);
    let lldp = "1.0.8802.1.1.2.1.4.1.1";
    let dist = agent(vec![
        ("1.3.6.1.2.1.1.5.0".into(), s(b"dist")),
        ("1.3.6.1.2.1.31.1.1.1.1.1".into(), s(b"Gi0")),
        ("1.3.6.1.2.1.31.1.1.1.1.2".into(), s(b"Gi2")),
        (format!("{base}.1"), SnmpValue::Integer(1)),
        (format!("{base}.2"), SnmpValue::Integer(2)),
        (format!("{fdb}.{}", dotted(mac(1))), SnmpValue::Integer(1)),
        (format!("{fdb}.{}", dotted(mac(3))), SnmpValue::Integer(2)),
        (format!("{lldp}.4.0.2.1"), SnmpValue::Integer(4)),
        (format!("{lldp}.5.0.2.1"), s(&mac(3))),
        (format!("{lldp}.6.0.2.1"), SnmpValue::Integer(5)),
        (format!("{lldp}.7.0.2.1"), s(b"Fa0")),
        (format!("{lldp}.9.0.2.1"), s(b"access")),
        ("1.0.8802.1.1.2.1.3.7.1.2.2".into(), SnmpValue::Integer(5)),
        ("1.0.8802.1.1.2.1.3.7.1.3.2".into(), s(b"Gi2")),
    ]);
    let access = agent(vec![
        ("1.3.6.1.2.1.1.5.0".into(), s(b"access")),
        ("1.3.6.1.2.1.31.1.1.1.1.1".into(), s(b"Fa0")),
        (format!("{base}.1"), SnmpValue::Integer(1)),
        (format!("{fdb}.{}", dotted(mac(1))), SnmpValue::Integer(1)),
        (format!("{fdb}.{}", dotted(mac(2))), SnmpValue::Integer(1)),
    ]);
    Agents(HashMap::from([
        ("192.0.2.1".parse().unwrap(), core),
        ("192.0.2.2".parse().unwrap(), dist),
        ("192.0.2.3".parse().unwrap(), access),
    ]))
}

struct World {
    app: App,
    admin: Client,
    core: String,
    dist: String,
    access: String,
    loose: String,
    core_check: String,
    dist_check: String,
    access_check: String,
    probe: Value,
    // Keeps the scanner's stop channel open.
    _stop: tokio::sync::watch::Sender<bool>,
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

async fn post_ok(c: &mut Client, path: &str, body: Value) -> Value {
    let r = c.post(path, body).await;
    assert!(
        r.status.is_success(),
        "POST {path}: {} {}",
        r.status,
        r.text
    );
    r.json
}

async fn device_with_master(
    c: &mut Client,
    parent: Value,
    name: &str,
    address: &str,
) -> (String, String) {
    let d = post_ok(
        c,
        "/api/v1/devices",
        json!({"parent": parent, "name": name, "address": address}),
    )
    .await;
    let device = id(&d);
    let sensor = post_ok(
        c,
        "/api/v1/sensors",
        json!({"device_id": device, "kind": "ping", "name": "Ping"}),
    )
    .await;
    let check = id(&sensor);
    let r = c
        .put(
            &format!("/api/v1/devices/{device}/master-check"),
            json!({"version": ver(&d), "sensor_id": check}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    (device, check)
}

async fn world() -> World {
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let mut clients = Fakes::new().clients();
    clients.snmp = Arc::new(agents());
    let app = App::with(|state| {
        let scanner = TopologyScanner::new(state.clone(), clients, stop_rx);
        state.with_topology_scans(Arc::new(scanner))
    })
    .await;
    let mut admin = app.admin().await;
    let probe = app.local_probe().await;
    let cred = post_ok(
        &mut admin,
        "/api/v1/credentials",
        json!({"name": "switches", "credential": {"kind": "snmp_v2c", "community": COMMUNITY}}),
    )
    .await;
    let group = post_ok(
        &mut admin,
        "/api/v1/groups",
        json!({"parent": probe, "name": "Network", "settings": {"snmp_credential": id(&cred)}}),
    )
    .await;
    let parent = json!({"type": "group", "id": id(&group)});
    let (core, core_check) =
        device_with_master(&mut admin, parent.clone(), "core", "192.0.2.1").await;
    let (dist, dist_check) =
        device_with_master(&mut admin, parent.clone(), "dist", "192.0.2.2").await;
    let (access, access_check) =
        device_with_master(&mut admin, parent, "access", "192.0.2.3").await;
    // Under the probe itself, where the credential is not inherited.
    let (loose, _) = device_with_master(&mut admin, probe.clone(), "loose", "192.0.2.4").await;
    World {
        app,
        admin,
        core,
        dist,
        access,
        loose,
        core_check,
        dist_check,
        access_check,
        probe,
        _stop: stop_tx,
    }
}

async fn scan(admin: &mut Client, body: Value) -> Value {
    let r = admin.post("/api/v1/topology/scans", body).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let scan_id = id(&r.json);
    for _ in 0..200 {
        let d = admin
            .get(&format!("/api/v1/topology/scans/{scan_id}"))
            .await;
        assert_eq!(d.status, StatusCode::OK, "{}", d.text);
        match d.json["scan"]["status"].as_str() {
            Some("finished") => return d.json,
            Some("failed") => panic!("the scan failed: {}", d.text),
            _ => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
    panic!("the scan did not finish");
}

fn proposal<'a>(detail: &'a Value, device: &str) -> &'a Value {
    detail["result"]["proposals"]
        .as_array()
        .and_then(|a| a.iter().find(|p| p["device_id"] == device))
        .unwrap_or(&Value::Null)
}

async fn dependencies_of(admin: &mut Client, device: &str) -> Vec<String> {
    let r = admin.get(&format!("/api/v1/devices/{device}")).await;
    r.json["dependencies"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter(|d| d["kind"] == "device")
        .map(|d| d["health_check"].as_str().unwrap_or_default().to_owned())
        .collect()
}

#[tokio::test]
async fn a_scan_proposes_parents_and_accepting_writes_dependencies() -> R {
    let mut w = world().await;
    // A dependency set by hand on the access switch, which the proposal does not name.
    let by_hand = post_ok(
        &mut w.admin,
        "/api/v1/dependencies",
        json!({"dependent": {"type": "device", "id": w.access}, "health_check": w.core_check}),
    )
    .await;

    let detail = scan(&mut w.admin, json!({"root_device_id": w.core})).await;
    assert_eq!(detail["scan"]["devices_total"], 3, "{detail}");
    let result = &detail["result"];
    assert_eq!(result["root_basis"], "chosen");
    assert_eq!(result["root_device_id"], w.core);

    let dist = proposal(&detail, &w.dist);
    assert_eq!(dist["parent_id"], w.core, "{detail}");
    assert_eq!(dist["protocol"], "mac_table");
    assert_eq!(dist["parent_port"], "Gi1");
    assert_eq!(dist["current"], "none");
    assert_eq!(dist["parent_has_master_check"], true);
    let access = proposal(&detail, &w.access);
    assert_eq!(access["parent_id"], w.dist, "{detail}");
    assert_eq!(access["protocol"], "lldp");
    assert_eq!(access["confidence"], "high");
    assert_eq!(access["parent_port"], "Gi2");
    assert_eq!(access["child_port"], "Fa0");
    assert_eq!(access["current"], "different");
    assert_eq!(
        access["current_dependencies"][0]["dependency_id"],
        by_hand["id"]
    );
    // Not read: no credential at its level. It is seen by nobody, so no parent either.
    let nr = &result["not_read"][0];
    assert_eq!(nr["device_id"], w.loose);
    assert_eq!(nr["reason"], "no SNMP credential");
    let loose = proposal(&detail, &w.loose);
    assert!(loose["parent_id"].is_null());
    assert!(
        loose["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("not seen")
    );
    // The root has no parent and says so.
    assert!(proposal(&detail, &w.core)["parent_id"].is_null());

    // Nothing was applied by the scan.
    assert!(dependencies_of(&mut w.admin, &w.dist).await.is_empty());

    let scan_id = id(&detail["scan"]);
    let path = format!("/api/v1/topology/scans/{scan_id}/accept");
    let r = w.admin.post(&path, json!({"device_ids": [w.dist]})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json["results"][0]["status"], "applied", "{}", r.text);
    assert_eq!(
        dependencies_of(&mut w.admin, &w.dist).await,
        vec![w.core_check.clone()]
    );
    // Again: it already exists.
    let r = w.admin.post(&path, json!({"device_ids": [w.dist]})).await;
    assert_eq!(r.json["results"][0]["status"], "already", "{}", r.text);

    // Everything: the access switch gets its dependency next to the one set by hand, the
    // distribution switch is already done, and the device without a parent is not in it.
    let r = w.admin.post(&path, json!({"all": true})).await;
    let statuses: HashMap<String, String> = r.json["results"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|o| {
            (
                o["device_id"].as_str().unwrap_or_default().to_owned(),
                o["status"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    assert_eq!(statuses.len(), 2, "{}", r.text);
    assert_eq!(statuses[&w.dist], "already");
    assert_eq!(statuses[&w.access], "applied");
    let mut deps = dependencies_of(&mut w.admin, &w.access).await;
    deps.sort();
    let mut want = vec![w.core_check.clone(), w.dist_check.clone()];
    want.sort();
    assert_eq!(deps, want);

    // The page now shows both as done.
    let again = w
        .admin
        .get(&format!("/api/v1/topology/scans/{scan_id}"))
        .await;
    assert_eq!(proposal(&again.json, &w.dist)["current"], "this_parent");
    assert_eq!(proposal(&again.json, &w.access)["current"], "this_parent");

    // Accepting is on the record, with the evidence.
    let actions = w.app.audit_actions().await;
    assert!(actions.iter().any(|a| a == "topology.scan"), "{actions:?}");
    assert_eq!(
        actions.iter().filter(|a| *a == "topology.accept").count(),
        3,
        "{actions:?}"
    );

    // No credential value anywhere a person can read.
    for text in [
        serde_json::to_string(&detail)?,
        serde_json::to_string(&again.json)?,
        w.admin.get("/api/v1/audit").await.text,
    ] {
        assert!(!text.contains(COMMUNITY), "the community leaked");
    }
    Ok(())
}

#[tokio::test]
async fn a_proposal_that_would_make_a_cycle_is_refused() -> R {
    let mut w = world().await;
    // The core waits for the access switch, so the access switch cannot wait for the core's
    // descendants.
    post_ok(
        &mut w.admin,
        "/api/v1/dependencies",
        json!({"dependent": {"type": "device", "id": w.core}, "health_check": w.access_check}),
    )
    .await;
    let detail = scan(&mut w.admin, json!({"root_device_id": w.core})).await;
    let scan_id = id(&detail["scan"]);
    let r = w
        .admin
        .post(
            &format!("/api/v1/topology/scans/{scan_id}/accept"),
            json!({"device_ids": [w.dist, w.access]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json["results"][0]["status"], "applied", "{}", r.text);
    let second = &r.json["results"][1];
    assert_eq!(second["status"], "refused", "{}", r.text);
    assert!(
        second["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("dependency cycle"),
        "{}",
        r.text
    );
    assert!(dependencies_of(&mut w.admin, &w.access).await.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_parent_without_a_master_check_is_refused_with_the_reason() -> R {
    let mut w = world().await;
    let detail = scan(&mut w.admin, json!({"root_device_id": w.core})).await;
    let scan_id = id(&detail["scan"]);
    // The distribution switch loses its master check after the scan.
    let d = w.admin.get(&format!("/api/v1/devices/{}", w.dist)).await;
    let r = w
        .admin
        .put(
            &format!("/api/v1/devices/{}/master-check", w.dist),
            json!({"version": ver(&d.json), "sensor_id": null}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let page = w
        .admin
        .get(&format!("/api/v1/topology/scans/{scan_id}"))
        .await;
    assert_eq!(
        proposal(&page.json, &w.access)["parent_has_master_check"],
        false
    );
    let r = w
        .admin
        .post(
            &format!("/api/v1/topology/scans/{scan_id}/accept"),
            json!({"device_ids": [w.access]}),
        )
        .await;
    let o = &r.json["results"][0];
    assert_eq!(o["status"], "refused", "{}", r.text);
    assert!(
        o["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("no master check"),
        "{}",
        r.text
    );
    Ok(())
}

#[tokio::test]
async fn a_scan_without_a_chosen_root_says_which_it_took() -> R {
    let mut w = world().await;
    let detail = scan(&mut w.admin, json!({})).await;
    let result = &detail["result"];
    assert_eq!(result["root_basis"], "most_neighbours");
    assert!(
        result["root_note"]
            .as_str()
            .unwrap_or_default()
            .contains("sees the most other devices")
    );
    Ok(())
}

#[tokio::test]
async fn bad_requests_are_refused_plainly() -> R {
    let mut w = world().await;
    // A root outside the scan.
    let r = w
        .admin
        .post(
            "/api/v1/topology/scans",
            json!({"root_device_id": uuid::Uuid::now_v7()}),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    // A remote probe.
    let remote = post_ok(&mut w.admin, "/api/v1/probes", json!({"name": "Branch"})).await;
    let remote_id = remote["probe"]["id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let r = w
        .admin
        .post("/api/v1/topology/scans", json!({"probe_id": remote_id}))
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    assert!(r.text.contains("remote"), "{}", r.text);
    // Accepting from a scan that has not finished, and a body that names nothing.
    let local_id = w.probe["id"].as_str().unwrap_or_default().to_owned();
    let queued = post_ok(
        &mut w.admin,
        "/api/v1/topology/scans",
        json!({"probe_id": local_id}),
    )
    .await;
    let scan_id = id(&queued);
    let r = w
        .admin
        .post(
            &format!("/api/v1/topology/scans/{scan_id}/accept"),
            json!({}),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    // The listing shows the scans of the probe, newest first.
    let r = w.admin.get("/api/v1/topology/scans").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(id(&r.json[0]), scan_id);
    Ok(())
}

#[tokio::test]
async fn an_operator_who_may_not_change_the_device_cannot_accept_for_it() -> R {
    let mut w = world().await;
    let detail = scan(&mut w.admin, json!({"root_device_id": w.core})).await;
    let scan_id = id(&detail["scan"]);
    let mut viewer = w.app.user(&mut w.admin, "viewer-only", "viewer").await;
    let r = viewer
        .get(&format!("/api/v1/topology/scans/{scan_id}"))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = viewer
        .post(
            &format!("/api/v1/topology/scans/{scan_id}/accept"),
            json!({"all": true}),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    assert!(dependencies_of(&mut w.admin, &w.dist).await.is_empty());
    Ok(())
}
