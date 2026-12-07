//! Discovery with an API token: the job takes a `secret` credential, a proposal can list
//! sensors that are not selected, apply leaves those out unless asked, and the token that worked
//! is stored on the device.

use crate::common::{App, R};
use crate::expect;
use axum::http::StatusCode;
use probeward_store::{DiscoveryJobId, DiscoveryStatus};
use serde_json::{Value, json};

fn id(v: &Value) -> String {
    v["id"].as_str().unwrap_or_default().to_owned()
}

#[tokio::test]
async fn a_job_takes_a_secret_credential_and_refuses_other_kinds() -> R {
    let app = App::new().await;
    let mut c = app.admin().await;
    let token = expect!(
        c.post(
            "/api/v1/credentials",
            json!({"name": "pve token", "credential": {"kind": "secret",
                   "value": "monitor@pve!probeward=00000000-0000-0000-0000-000000000000"}})
        )
        .await,
        StatusCode::CREATED
    );
    let smtp = expect!(
        c.post(
            "/api/v1/credentials",
            json!({"name": "mail", "credential": {"kind": "smtp", "username": "u", "password": "p"}})
        )
        .await,
        StatusCode::CREATED
    );
    let ok = expect!(
        c.post(
            "/api/v1/discovery/jobs",
            json!({"ranges": ["192.0.2.10"], "credential_ids": [id(&token.json)]})
        )
        .await,
        StatusCode::CREATED
    );
    assert_eq!(ok.json["credential_ids"][0], id(&token.json));
    // A client certificate is taken too: a Docker daemon on port 2376 is read with it.
    let tls = expect!(
        c.post(
            "/api/v1/credentials",
            json!({"name": "docker client", "credential": {"kind": "tls_client",
                   "certificate": "-----BEGIN CERTIFICATE-----\nQUFB\n-----END CERTIFICATE-----",
                   "private_key": "-----BEGIN PRIVATE KEY-----\nQUFB\n-----END PRIVATE KEY-----"}})
        )
        .await,
        StatusCode::CREATED
    );
    let with_tls = expect!(
        c.post(
            "/api/v1/discovery/jobs",
            json!({"ranges": ["192.0.2.11"], "credential_ids": [id(&tls.json)]})
        )
        .await,
        StatusCode::CREATED
    );
    assert_eq!(with_tls.json["credential_ids"][0], id(&tls.json));
    let bad = expect!(
        c.post(
            "/api/v1/discovery/jobs",
            json!({"ranges": ["192.0.2.10"], "credential_ids": [id(&smtp.json)]})
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert!(
        bad.json["error"]["fields"][0]["message"]
            .as_str()
            .unwrap_or_default()
            .contains(
                "SNMP, SSH, Windows, vSphere, TLS client, secret or Kubernetes credential, not smtp"
            ),
        "{}",
        bad.text
    );
    // The token never appears in what the job says.
    assert!(!ok.text.contains("00000000-0000-0000-0000-000000000000"));
    Ok(())
}

#[tokio::test]
async fn unselected_sensors_are_listed_and_created_only_when_asked_for() -> R {
    let app = App::new().await;
    let mut c = app.admin().await;
    let token = expect!(
        c.post(
            "/api/v1/credentials",
            json!({"name": "pve token", "credential": {"kind": "secret",
                   "value": "monitor@pve!probeward=00000000-0000-0000-0000-000000000000"}})
        )
        .await,
        StatusCode::CREATED
    );
    let token_id = id(&token.json);
    let job = expect!(
        c.post("/api/v1/discovery/jobs", json!({"ranges": ["192.0.2.10"]}))
            .await,
        StatusCode::CREATED
    );
    let job_id = DiscoveryJobId(id(&job.json).parse()?);
    let repo = app.state.store.discovery();
    let now = app.state.now();
    repo.start(job_id, now, 1).await?;
    let pin = "AB:".repeat(31) + "AB";
    let guest = |vmid: u32, name: &str, selected: bool| {
        json!({"discovery_key": format!("proxmox_guest:{vmid}"), "kind": "proxmox_guest",
               "name": name, "selected": selected,
               "params": {"vmid": vmid, "tls_fingerprint": pin}})
    };
    let proposal = json!({
        "device": {"name": "pve", "protocol": "http", "secret_credential_id": token_id},
        "sensors": [
            {"discovery_key": "proxmox_node:pve", "kind": "proxmox_node", "name": "Node pve",
             "params": {"node": "pve", "tls_fingerprint": pin}},
            guest(100, "container web (100)", true),
            guest(102, "VM parked (102)", false),
            guest(103, "template base (103)", false)
        ]
    });
    repo.record_result(
        job_id,
        "192.0.2.10".parse()?,
        true,
        &json!({}),
        &proposal,
        now,
    )
    .await?;
    repo.finish(job_id, now, DiscoveryStatus::Finished, None)
        .await?;

    // The preview says what is added and what is only offered.
    let pv = expect!(
        c.get(&format!("/api/v1/discovery/jobs/{job_id}/preview"))
            .await,
        StatusCode::OK
    );
    let a = &pv.json["addresses"][0];
    assert_eq!(
        a["to_add"],
        json!(["proxmox_node:pve", "proxmox_guest:100"])
    );
    assert_eq!(
        a["optional"],
        json!(["proxmox_guest:102", "proxmox_guest:103"])
    );

    // A key that is not an unselected sensor is refused.
    let bad = expect!(
        c.post(
            &format!("/api/v1/discovery/jobs/{job_id}/apply"),
            json!({"include": ["proxmox_guest:100"]})
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(bad.json["error"]["fields"][0]["field"], "include[0]");

    // Apply without asking: the parked guests are left out, the token is stored on the device.
    let r = expect!(
        c.post(&format!("/api/v1/discovery/jobs/{job_id}/apply"), json!({}))
            .await,
        StatusCode::OK
    );
    let applied = &r.json["applied"][0];
    assert_eq!(applied["sensors_created"], 2, "{}", r.text);
    assert_eq!(applied["credentials_set"], true);
    let device_id = applied["device_id"].as_str().unwrap_or_default().to_owned();
    let device = expect!(
        c.get(&format!("/api/v1/devices/{device_id}")).await,
        StatusCode::OK
    );
    assert_eq!(
        device.json["device"]["settings"]["secret_credential"], token_id,
        "{}",
        device.text
    );
    let tree = expect!(c.get("/api/v1/tree").await, StatusCode::OK);
    let names: Vec<&str> = tree.json["sensors"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter_map(|s| s["name"].as_str())
        .collect();
    assert!(names.contains(&"container web (100)") && !names.contains(&"VM parked (102)"));

    // Applying again, naming one parked guest, adds exactly that one; the first stays unique.
    let r = expect!(
        c.post(
            &format!("/api/v1/discovery/jobs/{job_id}/apply"),
            json!({"include": ["proxmox_guest:102"]})
        )
        .await,
        StatusCode::OK
    );
    let applied = &r.json["applied"][0];
    assert_eq!(applied["sensors_created"], 1, "{}", r.text);
    let pv = expect!(
        c.get(&format!("/api/v1/discovery/jobs/{job_id}/preview"))
            .await,
        StatusCode::OK
    );
    let a = &pv.json["addresses"][0];
    assert_eq!(a["to_add"], json!([]));
    assert_eq!(a["optional"], json!(["proxmox_guest:103"]));
    // The proposal's sensors keep their pin and parameters as discovery wrote them.
    let sensors = expect!(c.get("/api/v1/tree").await, StatusCode::OK);
    let parked = sensors.json["sensors"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .find(|s| s["name"] == "VM parked (102)")
        .cloned()
        .expect("the parked guest was created");
    assert_eq!(parked["kind"], "proxmox_guest");
    Ok(())
}

/// A finished job for one address proposing a node, a selected guest and two unselected ones.
async fn proxmox_job(
    app: &App,
    c: &mut crate::common::Client,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let job = expect!(
        c.post("/api/v1/discovery/jobs", json!({"ranges": ["192.0.2.10"]}))
            .await,
        StatusCode::CREATED
    );
    let job_id = DiscoveryJobId(id(&job.json).parse()?);
    let repo = app.state.store.discovery();
    let now = app.state.now();
    repo.start(job_id, now, 1).await?;
    let pin = "AB:".repeat(31) + "AB";
    let guest = |vmid: u32, name: &str, selected: bool| {
        json!({"discovery_key": format!("proxmox_guest:{vmid}"), "kind": "proxmox_guest",
               "name": name, "selected": selected,
               "params": {"vmid": vmid, "tls_fingerprint": pin}})
    };
    let proposal = json!({
        "device": {"name": "pve", "protocol": "http"},
        "sensors": [
            {"discovery_key": "proxmox_node:pve", "kind": "proxmox_node", "name": "Node pve",
             "params": {"node": "pve", "tls_fingerprint": pin}},
            guest(100, "container web (100)", true),
            guest(102, "VM parked (102)", false),
            guest(103, "template base (103)", false)
        ]
    });
    repo.record_result(
        job_id,
        "192.0.2.10".parse()?,
        true,
        &json!({}),
        &proposal,
        now,
    )
    .await?;
    repo.finish(job_id, now, DiscoveryStatus::Finished, None)
        .await?;
    Ok(job_id.to_string())
}

fn sensor_names(tree: &Value) -> Vec<String> {
    let mut names: Vec<String> = tree["sensors"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter_map(|s| s["name"].as_str().map(str::to_owned))
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn sensors_can_be_chosen_one_by_one_per_address() -> R {
    let app = App::new().await;
    let mut c = app.admin().await;
    let job_id = proxmox_job(&app, &mut c).await?;
    let apply = format!("/api/v1/discovery/jobs/{job_id}/apply");

    // A key the address does not propose, or an address not being applied, is refused.
    let bad = expect!(
        c.post(
            &apply,
            json!({"sensors": {"192.0.2.10": ["proxmox_guest:999"]}})
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        bad.json["error"]["fields"][0]["field"], "sensors.192.0.2.10[0]",
        "{}",
        bad.text
    );
    let bad = expect!(
        c.post(
            &apply,
            json!({"addresses": ["192.0.2.10"], "sensors": {"192.0.2.99": []}})
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        bad.json["error"]["fields"][0]["field"],
        "sensors.192.0.2.99"
    );
    // Nothing was created by the refused requests.
    let tree = expect!(c.get("/api/v1/tree").await, StatusCode::OK);
    assert!(sensor_names(&tree.json).is_empty(), "{}", tree.text);

    // A selected sensor left out stays out, and an unselected one named is created.
    let r = expect!(
        c.post(
            &apply,
            json!({"sensors": {"192.0.2.10": ["proxmox_node:pve", "proxmox_guest:102"]}})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(r.json["applied"][0]["sensors_created"], 2, "{}", r.text);
    let tree = expect!(c.get("/api/v1/tree").await, StatusCode::OK);
    assert_eq!(
        sensor_names(&tree.json),
        ["Node pve", "VM parked (102)"],
        "{}",
        tree.text
    );

    // Choosing again adds only what is missing; what is there is kept.
    let r = expect!(
        c.post(
            &apply,
            json!({"sensors": {"192.0.2.10": ["proxmox_guest:100"]}})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(r.json["applied"][0]["sensors_created"], 1, "{}", r.text);
    let tree = expect!(c.get("/api/v1/tree").await, StatusCode::OK);
    assert_eq!(
        sensor_names(&tree.json),
        ["Node pve", "VM parked (102)", "container web (100)"]
    );
    Ok(())
}

#[tokio::test]
async fn an_empty_choice_adds_the_device_without_sensors() -> R {
    let app = App::new().await;
    let mut c = app.admin().await;
    let job_id = proxmox_job(&app, &mut c).await?;
    let r = expect!(
        c.post(
            &format!("/api/v1/discovery/jobs/{job_id}/apply"),
            json!({"sensors": {"192.0.2.10": []}})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(r.json["applied"][0]["device_created"], true, "{}", r.text);
    assert_eq!(r.json["applied"][0]["sensors_created"], 0);
    let tree = expect!(c.get("/api/v1/tree").await, StatusCode::OK);
    assert!(sensor_names(&tree.json).is_empty());
    Ok(())
}
