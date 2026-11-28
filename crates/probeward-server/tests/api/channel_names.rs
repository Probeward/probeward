//! Channel names and units for sensors whose channels the kind's template cannot describe: the
//! sensor detail lists every channel with the best name and unit, and one small endpoint serves
//! the same for the tree's value summaries.

use crate::common::{App, Client, R, USER_PASSWORD, fixture};
use crate::expect;
use axum::http::StatusCode;
use probeward_model::{ChannelDescriptor, SensorId};
use serde_json::{Value, json};
use uuid::Uuid;

fn id(v: &Value) -> String {
    v["id"].as_str().unwrap_or_default().to_owned()
}

async fn sensor(c: &mut Client, device: &str, kind: &str, params: Value) -> String {
    let r = expect!(
        c.post(
            "/api/v1/sensors",
            json!({"device_id": device, "kind": kind, "name": kind, "params": params}),
        )
        .await,
        StatusCode::CREATED
    );
    id(&r.json)
}

/// `(key, name, unit)` of every channel in the sensor detail.
async fn detail(c: &mut Client, sensor: &str) -> Vec<(String, String, String)> {
    let r = expect!(
        c.get(&format!("/api/v1/sensors/{sensor}")).await,
        StatusCode::OK
    );
    r.json["channels"]
        .as_array()
        .expect("channels")
        .iter()
        .map(|ch| {
            (
                ch["key"].as_str().unwrap_or_default().to_owned(),
                ch["name"].as_str().unwrap_or_default().to_owned(),
                ch["unit"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect()
}

fn row(key: &str, name: &str, unit: &str) -> (String, String, String) {
    (key.to_owned(), name.to_owned(), unit.to_owned())
}

#[tokio::test]
async fn parameters_name_the_channels_before_any_poll_and_nothing_secret_appears() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let f = fixture(&app, &mut admin).await;
    let secret = expect!(
        admin
            .post(
                "/api/v1/credentials",
                json!({"name": "exporter token", "credential":
                       {"kind": "secret", "value": "MARKER-token-7731"}})
            )
            .await,
        StatusCode::CREATED
    );
    let g = expect!(
        admin.get(&format!("/api/v1/groups/{}", f.group)).await,
        StatusCode::OK
    );
    expect!(
        admin
            .patch(
                &format!("/api/v1/nodes/group/{}/settings", f.group),
                json!({"version": g.json["group"]["version"],
                       "settings": {"secret_credential": id(&secret.json)}})
            )
            .await,
        StatusCode::OK
    );

    let prom = sensor(
        &mut admin,
        &f.device,
        "prometheus",
        json!({"port": 9100, "auth": {"type": "bearer"}, "select": [
            {"key": "free", "metric": "node_filesystem_avail_bytes",
             "name": "Free space", "unit": "bytes"},
            {"key": "load", "metric": "node_load1"}]}),
    )
    .await;
    let rest = sensor(
        &mut admin,
        &f.device,
        "rest_json",
        json!({"path": "/status", "channels": [
            {"key": "temp", "path": "/t", "name": "Inlet", "unit": "celsius"}]}),
    )
    .await;
    let oid = sensor(
        &mut admin,
        &f.device,
        "snmp_custom_oid",
        json!({"oid": "1.3.6.1.4.1.9999.1.0", "name": "Supply voltage", "unit": "V"}),
    )
    .await;
    let table = sensor(
        &mut admin,
        &f.device,
        "snmp_custom_table",
        json!({"row_index": "3", "columns": [
            {"key": "octets", "oid": "1.3.6.1.2.1.2.2.1.10", "name": "Received", "unit": "B"}]}),
    )
    .await;
    // A kind whose channels the template describes completely.
    let tcp = sensor(&mut admin, &f.device, "tcp_port", json!({"port": 22})).await;

    let d = detail(&mut admin, &prom).await;
    assert!(d.contains(&row("scrape_ms", "Scrape time", "ms")), "{d:?}");
    assert!(d.contains(&row("free", "Free space", "B")), "{d:?}");
    assert!(d.contains(&row("load", "load", "")), "{d:?}");
    assert!(
        detail(&mut admin, &rest)
            .await
            .contains(&row("temp", "Inlet", "°C"))
    );
    let d = detail(&mut admin, &oid).await;
    assert!(d.contains(&row("value", "Supply voltage", "V")), "{d:?}");
    assert!(d.contains(&row("matches", "Text matches", "")), "{d:?}");
    assert!(
        detail(&mut admin, &table)
            .await
            .contains(&row("octets", "Received", "B"))
    );

    let names = expect!(admin.get("/api/v1/channel-names").await, StatusCode::OK);
    let list = names.json.as_array().expect("list");
    let of = |s: &str| {
        list.iter()
            .find(|e| e["sensor_id"] == s)
            .map(|e| e["channels"].clone())
    };
    // Only what the template does not already say is listed.
    let p = of(&prom).expect("prometheus listed");
    let keys: Vec<&str> = p
        .as_array()
        .expect("array")
        .iter()
        .filter_map(|c| c["key"].as_str())
        .collect();
    assert_eq!(keys, ["free", "load"], "{p}");
    assert!(of(&oid).is_some() && of(&rest).is_some() && of(&table).is_some());
    assert!(of(&tcp).is_none(), "{}", names.text);

    // The inherited token is used by the sensor but shown nowhere.
    let all = detail_text(&mut admin, &prom).await;
    for text in [&names.text, &all] {
        assert!(!text.contains("MARKER"), "{text}");
    }
    Ok(())
}

#[tokio::test]
async fn value_labels_declared_in_parameters_reach_the_channel_metadata() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let f = fixture(&app, &mut admin).await;
    let rest = sensor(
        &mut admin,
        &f.device,
        "rest_json",
        json!({"path": "/status", "channels": [{
            "key": "svc", "path": "/svc", "name": "Service",
            "value_map": [{"from": "running", "to": 1}, {"from": "stopped", "to": 0},
                          {"from": 7, "to": 2}]}]}),
    )
    .await;
    let oid = sensor(
        &mut admin,
        &f.device,
        "snmp_custom_oid",
        json!({"oid": "1.3.6.1.4.1.9999.2.0", "value_map": [
            {"value": 1, "label": "Normal", "health": "up"},
            {"value": 2, "label": "Battery", "health": "warning"}]}),
    )
    .await;
    let labels = |c: &Value| -> Vec<(i64, String, Option<String>)> {
        c["value_map"]
            .as_array()
            .expect("value_map")
            .iter()
            .map(|l| {
                (
                    l["value"].as_i64().unwrap_or(-1),
                    l["label"].as_str().unwrap_or_default().to_owned(),
                    l["health"].as_str().map(str::to_owned),
                )
            })
            .collect()
    };
    let r = expect!(
        admin.get(&format!("/api/v1/sensors/{rest}")).await,
        StatusCode::OK
    );
    let svc = r.json["channels"]
        .as_array()
        .and_then(|a| a.iter().find(|c| c["key"] == "svc"))
        .expect("svc");
    // A numeric `from` has no text to use as a label.
    assert_eq!(
        labels(svc),
        [
            (1, "running".to_owned(), None),
            (0, "stopped".to_owned(), None)
        ]
    );
    let r = expect!(
        admin.get(&format!("/api/v1/sensors/{oid}")).await,
        StatusCode::OK
    );
    let value = r.json["channels"]
        .as_array()
        .and_then(|a| a.iter().find(|c| c["key"] == "value"))
        .expect("value");
    assert_eq!(
        labels(value),
        [
            (1, "Normal".to_owned(), Some("up".to_owned())),
            (2, "Battery".to_owned(), Some("warning".to_owned()))
        ]
    );
    // The tree's lookup carries them too.
    let names = expect!(admin.get("/api/v1/channel-names").await, StatusCode::OK);
    let entry = names
        .json
        .as_array()
        .and_then(|a| a.iter().find(|e| e["sensor_id"] == oid))
        .expect("listed");
    assert_eq!(entry["channels"][0]["value_map"][0]["label"], "Normal");
    Ok(())
}

async fn detail_text(c: &mut Client, sensor: &str) -> String {
    c.get(&format!("/api/v1/sensors/{sensor}")).await.text
}

#[tokio::test]
async fn names_a_poll_reported_are_listed_beside_the_templates_and_never_rename_its_channels() -> R
{
    let app = App::new().await;
    let mut admin = app.admin().await;
    let f = fixture(&app, &mut admin).await;
    let script = sensor(
        &mut admin,
        &f.device,
        "script",
        json!({"file": "backup.sh", "output": "native_json"}),
    )
    .await;
    let push = sensor(&mut admin, &f.device, "http_push", json!({})).await;
    let at = chrono::Utc::now();
    let channels = app.state.store.sensor_channels();
    let sid = |s: &str| SensorId(Uuid::parse_str(s).expect("uuid"));
    channels
        .record(
            sid(&script),
            &[
                ChannelDescriptor::new("late_jobs", "Late jobs", "jobs"),
                ChannelDescriptor::new("run_ms", "Hijacked", "furlongs"),
            ],
            at,
        )
        .await?;
    channels
        .record(
            sid(&push),
            &[ChannelDescriptor::new("queue", "Queue depth", "messages")],
            at,
        )
        .await?;

    let d = detail(&mut admin, &script).await;
    assert!(d.contains(&row("late_jobs", "Late jobs", "jobs")), "{d:?}");
    // The curated template wins over text from the monitored side.
    assert!(d.contains(&row("run_ms", "Run time", "ms")), "{d:?}");
    assert!(!d.iter().any(|c| c.1 == "Hijacked"), "{d:?}");
    let d = detail(&mut admin, &push).await;
    assert_eq!(d, [row("queue", "Queue depth", "messages")]);

    let names = expect!(admin.get("/api/v1/channel-names").await, StatusCode::OK);
    let list = names.json.as_array().expect("list");
    assert_eq!(list.len(), 2, "{}", names.text);
    let for_script = list
        .iter()
        .find(|e| e["sensor_id"] == script)
        .expect("script listed");
    // `run_ms` is the template's and is not repeated.
    assert_eq!(
        for_script["channels"],
        json!([{"key": "late_jobs", "name": "Late jobs", "unit": "jobs", "value_map": []}])
    );

    // Gone with the sensor.
    let s = expect!(
        admin.get(&format!("/api/v1/sensors/{push}")).await,
        StatusCode::OK
    );
    expect!(
        admin
            .delete(&format!(
                "/api/v1/nodes/sensor/{push}?version={}",
                s.json["sensor"]["version"]
            ))
            .await,
        StatusCode::OK
    );
    let names = expect!(admin.get("/api/v1/channel-names").await, StatusCode::OK);
    assert_eq!(names.json.as_array().map(Vec::len), Some(1));
    Ok(())
}

#[tokio::test]
async fn the_channel_names_need_a_login() -> R {
    let app = App::new().await;
    let mut anon = app.client();
    expect!(
        anon.get("/api/v1/channel-names").await,
        StatusCode::UNAUTHORIZED
    );
    Ok(())
}

#[tokio::test]
async fn a_branch_user_gets_the_channel_names_of_their_sensors_only() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let f = fixture(&app, &mut admin).await;
    let mine = sensor(
        &mut admin,
        &f.device,
        "rest_json",
        json!({"path": "/s", "channels": [{"key": "temp", "path": "/t", "name": "Inlet", "unit": "celsius"}]}),
    )
    .await;
    // Another group with a device and a sensor the branch user must not learn about.
    let probe = app.local_probe().await;
    let other = expect!(
        admin
            .post(
                "/api/v1/groups",
                json!({"parent": probe, "name": "Elsewhere"})
            )
            .await,
        StatusCode::CREATED
    );
    let dev = expect!(
        admin
            .post(
                "/api/v1/devices",
                json!({"parent": {"type": "group", "id": id(&other.json)},
                       "name": "db-1", "address": "198.51.100.7"}),
            )
            .await,
        StatusCode::CREATED
    );
    let theirs = sensor(
        &mut admin,
        &id(&dev.json),
        "rest_json",
        json!({"path": "/s", "channels": [{"key": "secret_room", "path": "/r", "name": "Vault room", "unit": "celsius"}]}),
    )
    .await;

    let user = expect!(
        admin
            .post(
                "/api/v1/users",
                json!({"username": "branchy", "password": USER_PASSWORD})
            )
            .await,
        StatusCode::CREATED
    );
    expect!(
        admin
            .post(
                "/api/v1/grants",
                json!({"user_id": id(&user.json), "node_kind": "group", "node_id": f.group, "role": "viewer"})
            )
            .await,
        StatusCode::CREATED
    );
    let mut branch = app.client();
    expect!(
        branch
            .post(
                "/api/v1/auth/login",
                json!({"username": "branchy", "password": USER_PASSWORD})
            )
            .await,
        StatusCode::OK
    );

    let all = expect!(admin.get("/api/v1/channel-names").await, StatusCode::OK);
    let ids: Vec<&str> = all
        .json
        .as_array()
        .expect("list")
        .iter()
        .filter_map(|e| e["sensor_id"].as_str())
        .collect();
    assert!(
        ids.contains(&mine.as_str()) && ids.contains(&theirs.as_str()),
        "{}",
        all.text
    );

    let seen = expect!(branch.get("/api/v1/channel-names").await, StatusCode::OK);
    let ids: Vec<&str> = seen
        .json
        .as_array()
        .expect("list")
        .iter()
        .filter_map(|e| e["sensor_id"].as_str())
        .collect();
    assert_eq!(ids, [mine.as_str()], "{}", seen.text);
    assert!(!seen.text.contains("Vault room"), "{}", seen.text);
    Ok(())
}
