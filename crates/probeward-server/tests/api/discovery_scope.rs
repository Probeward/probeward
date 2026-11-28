//! Discovery stays inside the caller's scope: a branch operator who scans the address of a device
//! in a branch they cannot reach learns nothing about it from the preview and cannot merge into it,
//! while an administrator applying the same job still merges into the device.

use crate::common::{App, Client, R, USER_PASSWORD};
use crate::expect;
use axum::http::StatusCode;
use probeward_model::DeviceId;
use probeward_store::{DiscoveryJobId, DiscoveryStatus};
use serde_json::{Value, json};

fn id(v: &Value) -> String {
    v["id"].as_str().unwrap_or_default().to_owned()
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

/// The device's sensors, master check and own settings, straight from the store.
type Snapshot = (usize, Option<String>, Value);

async fn snapshot(
    app: &App,
    d: DeviceId,
) -> Result<Snapshot, Box<dyn std::error::Error + Send + Sync>> {
    let tree = app.state.store.tree();
    let dev = tree.device(d).await?;
    let sensors = tree.sensors_of_device(d).await?;
    Ok((
        sensors.len(),
        dev.master_sensor_id.map(|s| s.0.to_string()),
        serde_json::to_value(&dev.settings)?,
    ))
}

#[tokio::test]
async fn discovery_never_reaches_a_device_outside_the_callers_scope() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let probe = app.local_probe().await;
    let probe_id = probe["id"].as_str().unwrap_or_default().to_owned();
    let mine = id(&post_ok(
        &mut admin,
        "/api/v1/groups",
        json!({"parent": probe, "name": "Branch"}),
    )
    .await);
    let theirs = id(&post_ok(
        &mut admin,
        "/api/v1/groups",
        json!({"parent": probe, "name": "Head office"}),
    )
    .await);
    let hidden = id(&post_ok(
        &mut admin,
        "/api/v1/devices",
        json!({"parent": {"type": "group", "id": theirs}, "name": "secret-core-switch",
               "address": "192.0.2.30"}),
    )
    .await);
    let hidden_id = DeviceId(hidden.parse()?);
    let ssh = id(&post_ok(
        &mut admin,
        "/api/v1/credentials",
        json!({"name": "domain ssh", "credential": {"kind": "ssh_password",
               "username": "probe", "password": "scope-test-password"}}),
    )
    .await);
    let user = id(&post_ok(
        &mut admin,
        "/api/v1/users",
        json!({"username": "oscar", "password": USER_PASSWORD}),
    )
    .await);
    post_ok(
        &mut admin,
        "/api/v1/grants",
        json!({"user_id": user, "node_kind": "group", "node_id": mine, "role": "operator"}),
    )
    .await;
    let mut op = app.client();
    expect!(
        op.post(
            "/api/v1/auth/login",
            json!({"username": "oscar", "password": USER_PASSWORD})
        )
        .await,
        StatusCode::OK
    );

    // The operator scans the hidden device's address into her own group. No credential is
    // offered, so no range check stops the job.
    let job = expect!(
        op.post(
            "/api/v1/discovery/jobs",
            json!({"probe_id": probe_id, "target_group_id": mine, "ranges": ["192.0.2.30"]})
        )
        .await,
        StatusCode::CREATED
    );
    let job_id = DiscoveryJobId(id(&job.json).parse()?);
    let repo = app.state.store.discovery();
    let now = app.state.now();
    repo.start(job_id, now, 1).await?;
    let proposal = json!({
        "device": {"name": "found", "protocol": "ssh", "ssh_credential_id": ssh},
        "sensors": [{"discovery_key": "ping", "kind": "ping", "name": "Ping", "params": {}}],
        "master_check": "ping"
    });
    repo.record_result(
        job_id,
        "192.0.2.30".parse()?,
        true,
        &json!({}),
        &proposal,
        now,
    )
    .await?;
    repo.finish(job_id, now, DiscoveryStatus::Finished, None)
        .await?;
    let before = snapshot(&app, hidden_id).await?;
    assert_eq!(before.0, 0, "the hidden device starts without sensors");
    assert_eq!(before.1, None);

    // The preview says the address is out of reach and nothing about the device.
    let pv = expect!(
        op.get(&format!("/api/v1/discovery/jobs/{job_id}/preview"))
            .await,
        StatusCode::OK
    );
    assert!(!pv.text.contains(&hidden), "{}", pv.text);
    assert!(!pv.text.contains("secret-core-switch"), "{}", pv.text);
    let a = &pv.json["addresses"][0];
    assert!(a["existing_device_id"].is_null(), "{a}");
    assert_eq!(a["outside_access"], true, "{a}");
    for list in ["to_add", "optional", "unchanged", "no_longer_proposed"] {
        assert_eq!(a[list], json!([]), "{list}: {a}");
    }

    // Applying refuses the address, by name or as part of everything, and changes nothing.
    let r = expect!(
        op.post(
            &format!("/api/v1/discovery/jobs/{job_id}/apply"),
            json!({"addresses": ["192.0.2.30"]})
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        r.json["error"]["fields"][0]["field"], "addresses[0]",
        "{}",
        r.text
    );
    assert!(
        r.text.contains("a device outside your access"),
        "{}",
        r.text
    );
    assert!(!r.text.contains(&hidden) && !r.text.contains("secret-core-switch"));
    let r = expect!(
        op.post(&format!("/api/v1/discovery/jobs/{job_id}/apply"), json!({}))
            .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        r.json["error"]["fields"][0]["field"], "addresses",
        "{}",
        r.text
    );
    assert_eq!(snapshot(&app, hidden_id).await?, before);
    let tree = app.state.store.tree().load().await?;
    assert_eq!(
        tree.devices
            .iter()
            .filter(|d| d.address.to_string() == "192.0.2.30")
            .count(),
        1,
        "no second device was created either"
    );

    // An administrator previewing and applying the same job still merges into the device.
    let pv = expect!(
        admin
            .get(&format!("/api/v1/discovery/jobs/{job_id}/preview"))
            .await,
        StatusCode::OK
    );
    let a = &pv.json["addresses"][0];
    assert_eq!(a["existing_device_id"], hidden.as_str(), "{a}");
    assert_eq!(a["outside_access"], false, "{a}");
    assert_eq!(a["to_add"], json!(["ping"]), "{a}");
    let r = expect!(
        admin
            .post(&format!("/api/v1/discovery/jobs/{job_id}/apply"), json!({}))
            .await,
        StatusCode::OK
    );
    let applied = &r.json["applied"][0];
    assert_eq!(applied["device_id"], hidden.as_str(), "{}", r.text);
    assert_eq!(applied["device_created"], false);
    assert_eq!(applied["sensors_created"], 1);
    assert_eq!(applied["master_check_set"], true);
    assert_eq!(applied["credentials_set"], true);
    let after = snapshot(&app, hidden_id).await?;
    assert_eq!(after.0, 1);
    assert!(after.1.is_some());
    assert_eq!(after.2["ssh_credential"], ssh.as_str(), "{}", after.2);
    Ok(())
}
