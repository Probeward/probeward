//! Discovery for real on 127.0.0.1: scan, preview, apply, apply again, rediscover.

use crate::harness::Rt;
use axum::http::StatusCode;
use serde_json::{Value, json};

/// A small HTTP server on a random port; dropping the handle stops it.
async fn http_target() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    serve(listener)
}

/// A listener on a port the TCP services template recognises, so discovery proposes a TCP
/// check for it (a random port matches no template). Only unprivileged ones are tried.
async fn well_known_target() -> (u16, tokio::task::JoinHandle<()>) {
    for port in [1433, 3306, 3389, 5432, 6379] {
        if let Ok(listener) = tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
            return serve(listener);
        }
    }
    panic!("ports 1433, 3306, 3389, 5432 and 6379 are all taken on 127.0.0.1; free one");
}

fn serve(listener: tokio::net::TcpListener) -> (u16, tokio::task::JoinHandle<()>) {
    let port = listener.local_addr().expect("addr").port();
    let app = axum::Router::new().route("/", axum::routing::get(|| async { "hello" }));
    let h = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (port, h)
}

async fn run_job(t: &mut Rt, group: Option<&str>, dest: &str, port: u16) -> Value {
    let r = t
        .admin
        .post(
            "/api/v1/discovery/jobs",
            json!({"ranges": ["127.0.0.1/32"], "target_group_id": group,
                   "notify_destination_id": dest, "credential_ids": [],
                   "options": {"tcp_ports": [port], "snmp_port": 1, "ssh_port": 1,
                               "check_timeout_ms": 1500}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let id = r.json["id"].as_str().expect("id").to_owned();
    for _ in 0..600 {
        let j = t.admin.get(&format!("/api/v1/discovery/jobs/{id}")).await;
        assert_eq!(j.status, StatusCode::OK, "{}", j.text);
        match j.json["job"]["status"].as_str() {
            Some("finished") => return j.json,
            Some("failed" | "cancelled") => panic!("the job ended badly: {}", j.text),
            _ => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
        }
    }
    panic!("the discovery job did not finish");
}

fn keys(v: &Value) -> Vec<String> {
    let mut k: Vec<String> = v
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|x| x.as_str().map(str::to_owned))
        .collect();
    k.sort();
    k
}

#[tokio::test]
async fn discovery_applies_idempotently_and_rediscovery_never_deletes() {
    let (port, server) = well_known_target().await;
    let mut t = Rt::new().await;
    let g = t.group("Discovered").await;
    let dest = t.webhook("ops", "https://hooks.example/DISC-SECRET").await;
    t.start().await;

    let job = run_job(&mut t, Some(&g), &dest, port).await;
    let job_id = job["job"]["id"].as_str().expect("id").to_owned();
    assert_eq!(job["job"]["addresses_responded"], 1, "{job}");
    let res = &job["results"][0];
    assert_eq!(res["address"], "127.0.0.1");
    let p = &res["proposal"];
    let kinds: Vec<&str> = p["sensors"]
        .as_array()
        .expect("sensors")
        .iter()
        .filter_map(|s| s["kind"].as_str())
        .collect();
    assert!(kinds.contains(&"ping"), "{p}");
    assert!(kinds.contains(&"tcp_port"), "{p}");
    assert_eq!(p["device"]["reachability_only"], false, "{p}");
    // Ping answers, so it is the master check.
    let master = p["master_check"].as_str().expect("a master check");
    assert!(
        p["sensors"]
            .as_array()
            .expect("sensors")
            .iter()
            .any(|s| s["discovery_key"] == master && s["kind"] == "ping"),
        "{p}"
    );
    assert!(!p["checks"].as_array().expect("checks").is_empty(), "{p}");
    assert!(p["device"]["protocol_label"].is_string(), "{p}");
    assert!(res["fingerprint"]["address"] == "127.0.0.1", "{res}");

    // Preview of a first apply: everything is new.
    let pv = t
        .admin
        .get(&format!("/api/v1/discovery/jobs/{job_id}/preview"))
        .await;
    assert_eq!(pv.status, StatusCode::OK, "{}", pv.text);
    let a = &pv.json["addresses"][0];
    assert!(a["existing_device_id"].is_null(), "{a}");
    let proposed = keys(&a["to_add"]);
    assert_eq!(proposed.len(), kinds.len(), "{a}");
    assert!(keys(&a["unchanged"]).is_empty());

    let r = t
        .admin
        .post(&format!("/api/v1/discovery/jobs/{job_id}/apply"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let ap = &r.json["applied"][0];
    assert_eq!(ap["device_created"], true, "{ap}");
    assert_eq!(ap["sensors_created"], proposed.len(), "{ap}");
    assert_eq!(ap["master_check_set"], true, "{ap}");
    assert_eq!(ap["notify_rule_set"], true, "{ap}");
    let device = ap["device_id"].as_str().expect("device").to_owned();
    let dev = t.admin.get(&format!("/api/v1/devices/{device}")).await;
    assert_eq!(dev.status, StatusCode::OK, "{}", dev.text);
    let grp = t.admin.get(&format!("/api/v1/groups/{g}")).await;
    assert!(
        grp.text.contains(&dest),
        "the job's destination became the group's rule: {}",
        grp.text
    );
    let store = t.app.state.store.clone();
    let did = probeward_model::DeviceId(device.parse().expect("uuid"));
    let before = store.tree().sensors_of_device(did).await.expect("sensors");
    assert_eq!(before.len(), proposed.len());

    // The same job applied again changes nothing.
    let r = t
        .admin
        .post(&format!("/api/v1/discovery/jobs/{job_id}/apply"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let ap = &r.json["applied"][0];
    assert_eq!(ap["device_created"], false, "{ap}");
    assert_eq!(ap["sensors_created"], 0, "{ap}");
    assert_eq!(ap["sensors_existing"], proposed.len(), "{ap}");
    assert_eq!(
        store
            .tree()
            .sensors_of_device(did)
            .await
            .expect("sensors")
            .len(),
        proposed.len()
    );

    // An operator's override on a discovered sensor.
    let ping = before.iter().find(|s| s.kind == "ping").expect("ping");
    let ping_id = ping.id.0.to_string();
    t.settings("sensor", &ping_id, json!({"interval_secs": 120}))
        .await;

    // Rediscovery while nothing changed: all unchanged, nothing to add.
    let job2 = run_job(&mut t, Some(&g), &dest, port).await;
    let job2_id = job2["job"]["id"].as_str().expect("id").to_owned();
    let pv = t
        .admin
        .get(&format!("/api/v1/discovery/jobs/{job2_id}/preview"))
        .await;
    let a = &pv.json["addresses"][0];
    assert_eq!(a["existing_device_id"], device.as_str(), "{a}");
    assert!(keys(&a["to_add"]).is_empty(), "{a}");
    assert_eq!(keys(&a["unchanged"]), proposed, "{a}");

    // The service goes away: its checks are no longer proposed, and applying keeps them.
    server.abort();
    let _ = server.await;
    let job3 = run_job(&mut t, Some(&g), &dest, port).await;
    let job3_id = job3["job"]["id"].as_str().expect("id").to_owned();
    let pv = t
        .admin
        .get(&format!("/api/v1/discovery/jobs/{job3_id}/preview"))
        .await;
    let a = &pv.json["addresses"][0];
    assert!(!keys(&a["no_longer_proposed"]).is_empty(), "{a}");
    let r = t
        .admin
        .post(
            &format!("/api/v1/discovery/jobs/{job3_id}/apply"),
            json!({}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let after = store.tree().sensors_of_device(did).await.expect("sensors");
    assert_eq!(after.len(), before.len(), "nothing deleted");
    let ping = after.iter().find(|s| s.kind == "ping").expect("ping");
    assert_eq!(
        ping.settings.interval_secs,
        Some(120),
        "the override survives"
    );

    // Audited and on the timeline.
    let audit = t.admin.get("/api/v1/audit?limit=200").await;
    assert!(audit.text.contains("discovery"), "{}", audit.text);
    let tl = t.timeline().await;
    assert!(tl.iter().any(|e| e["kind"] == "discovery"), "{tl:?}");
    assert!(!audit.text.contains("DISC-SECRET"));
    t.finish().await;
}

#[tokio::test]
async fn a_selection_applies_only_the_chosen_addresses_and_unknown_ones_are_refused() {
    let (port, _server) = http_target().await;
    let mut t = Rt::new().await;
    let g = t.group("Discovered").await;
    let dest = t
        .webhook("ops", "https://hooks.example/DISC-SECRET-2")
        .await;
    t.start().await;
    let job = run_job(&mut t, Some(&g), &dest, port).await;
    // Ping and a port no template knows: labelled reachability only.
    let dev = &job["results"][0]["proposal"]["device"];
    assert_eq!(dev["reachability_only"], true, "{dev}");
    assert_eq!(dev["protocol_label"], "Reachability only", "{dev}");
    let id = job["job"]["id"].as_str().expect("id").to_owned();
    let r = t
        .admin
        .post(
            &format!("/api/v1/discovery/jobs/{id}/apply"),
            json!({"addresses": ["127.0.0.2"]}),
        )
        .await;
    assert!(r.status.is_client_error(), "{} {}", r.status, r.text);
    let r = t
        .admin
        .post(
            &format!("/api/v1/discovery/jobs/{id}/apply"),
            json!({"addresses": ["127.0.0.1"]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json["applied"].as_array().map(Vec::len), Some(1));
    t.finish().await;
}

/// Without a target group the devices land under the probe, so the job's destination becomes
/// the probe's rule and every device found is covered.
#[tokio::test]
async fn without_a_target_group_the_destination_becomes_the_probes_rule() {
    let (port, _server) = http_target().await;
    let mut t = Rt::new().await;
    let dest = t
        .webhook("ops", "https://hooks.example/DISC-SECRET-3")
        .await;
    t.start().await;
    let job = run_job(&mut t, None, &dest, port).await;
    let id = job["job"]["id"].as_str().expect("id").to_owned();
    let r = t
        .admin
        .post(&format!("/api/v1/discovery/jobs/{id}/apply"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json["applied"][0]["notify_rule_set"], true, "{}", r.text);
    let probe = t.app.local_probe().await;
    let probe = probe["id"].as_str().expect("probe id");
    let p = t.admin.get(&format!("/api/v1/probes/{probe}")).await;
    assert_eq!(p.status, StatusCode::OK, "{}", p.text);
    assert_eq!(
        p.json["probe"]["settings"]["notify"][0]["destination"], dest,
        "{}",
        p.text
    );
    t.finish().await;
}
