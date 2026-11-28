//! The remote probe API: roles, the pairing token's handling, moving devices and deleting.

use crate::common::{App, fixture};
use axum::http::StatusCode;
use probeward_server::clock::Clock;
use probeward_server::probe::pki::PairingToken;
use serde_json::json;

#[tokio::test]
async fn probes_are_admin_managed_and_the_pairing_token_is_shown_once() {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let mut viewer = app.user(&mut admin, "vera", "viewer").await;
    let mut operator = app.user(&mut admin, "otto", "operator").await;

    let r = viewer.get("/api/v1/probes").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let local = r.json.as_array().cloned().unwrap_or_default();
    assert_eq!(local.len(), 1);
    assert_eq!(local[0]["is_local"], true);
    assert_eq!(local[0]["connection"], "local");
    for c in [&mut viewer, &mut operator] {
        let r = c.post("/api/v1/probes", json!({"name": "Branch"})).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    }

    let r = admin
        .post("/api/v1/probes", json!({"name": "Branch"}))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let id = r.json["probe"]["id"].as_str().expect("id").to_owned();
    let token = r.json["pairing_token"].as_str().expect("token").to_owned();
    assert_eq!(r.json["probe"]["connection"], "not_paired");
    assert!(r.json["expires_at"].is_string());

    // A blank name is refused.
    let r = admin.post("/api/v1/probes", json!({"name": "  "})).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);

    // A new token replaces the old one.
    let r = operator
        .post(&format!("/api/v1/probes/{id}/pairing-token"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = admin
        .post(&format!("/api/v1/probes/{id}/pairing-token"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let token2 = r.json["pairing_token"].as_str().expect("token").to_owned();
    assert_ne!(token, token2);
    let secret = |t: &str| t.split('-').nth(1).unwrap_or_default().to_owned();
    let hash = |t: &str| PairingToken::parse(t).expect("token").hash();
    let probe = probeward_model::ProbeId(id.parse().expect("uuid"));
    let store = app.state.store.probes();
    let now = app.clock.now();
    assert!(
        store
            .token_probe(&hash(&token), now)
            .await
            .expect("lookup")
            .is_none(),
        "the first token no longer pairs"
    );
    assert_eq!(
        store
            .token_probe(&hash(&token2), now)
            .await
            .expect("lookup"),
        Some(probe)
    );

    // Nowhere else: not in the listing, the probe, the audit log or the stored row.
    let listing = viewer.get("/api/v1/probes").await.text;
    let audit: Vec<String> = sqlx::query_scalar("SELECT row_to_json(a)::text FROM audit_log a")
        .fetch_all(app.db.pool())
        .await
        .expect("audit");
    let rows: Vec<String> = sqlx::query_scalar("SELECT row_to_json(p)::text FROM probe_remote p")
        .fetch_all(app.db.pool())
        .await
        .expect("rows");
    for t in [&token, &token2] {
        let s = secret(t);
        assert!(!listing.contains(&s));
        assert!(!audit.iter().any(|a| a.contains(&s)), "{audit:?}");
        assert!(!rows.iter().any(|a| a.contains(&s)));
    }

    // Auto-update is per probe.
    let r = admin
        .put(
            &format!("/api/v1/probes/{id}/auto-update"),
            json!({"enabled": false}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json["auto_update"], false);

    // The local probe is not a remote one.
    let lid = local[0]["id"].as_str().expect("id");
    let r = admin
        .post(&format!("/api/v1/probes/{lid}/revoke"), json!({}))
        .await;
    assert!(r.status.is_client_error(), "{}", r.text);
    let r = admin.delete(&format!("/api/v1/probes/{lid}")).await;
    assert!(r.status.is_client_error(), "{}", r.text);
    app.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn devices_move_between_probes_and_a_probe_with_devices_cannot_be_deleted() {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let f = fixture(&app, &mut admin).await;
    let r = admin
        .post("/api/v1/probes", json!({"name": "Branch"}))
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let id = r.json["probe"]["id"].as_str().expect("id").to_owned();

    let d = admin.get(&format!("/api/v1/devices/{}", f.device)).await;
    let v = d.json["device"]["version"].clone();
    let r = admin
        .post(
            &format!("/api/v1/devices/{}/move", f.device),
            json!({"version": v, "parent": {"type": "probe", "id": id}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);

    let list = admin.get("/api/v1/probes").await;
    let p = list
        .json
        .as_array()
        .and_then(|a| a.iter().find(|p| p["id"] == id.as_str()).cloned())
        .expect("listed");
    assert_eq!(p["devices"], 1, "{p}");
    let tree = admin.get("/api/v1/tree").await;
    assert!(tree.text.contains("not_paired"), "{}", tree.text);

    let r = admin.delete(&format!("/api/v1/probes/{id}")).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);

    // Moved back, the probe can go.
    let local = app.local_probe().await;
    let d = admin.get(&format!("/api/v1/devices/{}", f.device)).await;
    let v = d.json["device"]["version"].clone();
    let r = admin
        .post(
            &format!("/api/v1/devices/{}/move", f.device),
            json!({"version": v, "parent": local}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = admin
        .post(&format!("/api/v1/probes/{id}/revoke"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json["connection"], "revoked");
    let r = admin.delete(&format!("/api/v1/probes/{id}")).await;
    assert!(r.status.is_success(), "{}", r.text);
    let list = admin.get("/api/v1/probes").await;
    assert_eq!(list.json.as_array().map(Vec::len), Some(1));
    app.db.drop_database().await.expect("drop");
}

async fn probe_reporting(
    app: &App,
    admin: &mut crate::common::Client,
    name: &str,
    target: Option<&str>,
) -> String {
    let r = admin.post("/api/v1/probes", json!({"name": name})).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let id = r.json["probe"]["id"].as_str().expect("id").to_owned();
    if let Some(t) = target {
        let status = probeward_store::ProbeStatus {
            target: Some(t.into()),
            ..Default::default()
        };
        app.state
            .store
            .probes()
            .save_status(
                probeward_model::ProbeId(id.parse().expect("uuid")),
                &status,
                app.clock.now(),
            )
            .await
            .expect("status");
    }
    id
}

/// Native WMI only under a Windows probe: refused under the local probe and a probe that
/// reported a Linux target, allowed under one that reported a Windows target and under one
/// that has not connected yet, and kept from moving to a Linux probe.
#[tokio::test]
async fn native_wmi_is_only_accepted_where_a_windows_probe_can_do_it() {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let f = fixture(&app, &mut admin).await;
    let local = app.local_probe().await;
    let windows = probe_reporting(&app, &mut admin, "Windows", Some("x86_64-pc-windows-gnu")).await;
    let linux = probe_reporting(&app, &mut admin, "Linux", Some("x86_64-unknown-linux-musl")).await;
    let fresh = probe_reporting(&app, &mut admin, "New", None).await;

    let list = admin.get("/api/v1/probes").await;
    let platform = |pred: &dyn Fn(&serde_json::Value) -> bool| {
        list.json
            .as_array()
            .and_then(|a| a.iter().find(|p| pred(p)).cloned())
            .map(|p| p["platform"].clone())
    };
    assert_eq!(
        platform(&|p| p["id"] == windows.as_str()),
        Some(json!("windows"))
    );
    assert_eq!(
        platform(&|p| p["id"] == linux.as_str()),
        Some(json!("linux"))
    );
    assert_eq!(
        platform(&|p| p["id"] == fresh.as_str()),
        Some(json!("unknown"))
    );
    assert_eq!(platform(&|p| p["is_local"] == true), Some(json!("linux")));

    let create = |parent: serde_json::Value| {
        json!({"parent": parent, "name": "win-1", "address": "192.0.2.20",
               "windows_transport": "wmi"})
    };
    for parent in [local.clone(), json!({"type": "probe", "id": linux})] {
        let r = admin.post("/api/v1/devices", create(parent)).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
        assert!(r.text.contains("windows_transport"), "{}", r.text);
        assert!(r.text.contains("runs on Windows"), "{}", r.text);
    }
    let r = admin
        .post(
            "/api/v1/devices",
            create(json!({"type": "probe", "id": fresh})),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let r = admin
        .post(
            "/api/v1/devices",
            create(json!({"type": "probe", "id": windows})),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    assert_eq!(r.json["windows_transport"], "wmi");
    let on_windows = r.json["id"].as_str().expect("id").to_owned();

    // Switching the local fixture device to WMI is refused; it stays on WinRM.
    let d = admin.get(&format!("/api/v1/devices/{}", f.device)).await;
    let v = d.json["device"]["version"].clone();
    assert_eq!(d.json["device"]["windows_transport"], "winrm");
    let r = admin
        .patch(
            &format!("/api/v1/devices/{}", f.device),
            json!({"version": v, "windows_transport": "wmi"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);

    // A WMI device cannot move to a Linux probe; back on WinRM it can.
    let d = admin.get(&format!("/api/v1/devices/{on_windows}")).await;
    let v = d.json["device"]["version"].clone();
    let r = admin
        .post(
            &format!("/api/v1/devices/{on_windows}/move"),
            json!({"version": v, "parent": {"type": "probe", "id": linux}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    let r = admin
        .patch(
            &format!("/api/v1/devices/{on_windows}"),
            json!({"version": v, "windows_transport": "winrm"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let r = admin
        .post(
            &format!("/api/v1/devices/{on_windows}/move"),
            json!({"version": r.json["version"], "parent": {"type": "probe", "id": linux}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    app.db.drop_database().await.expect("drop");
}

#[tokio::test]
async fn discovery_under_a_windows_probe_sets_windows_hosts_to_native_wmi() {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let windows = probe_reporting(&app, &mut admin, "Windows", Some("x86_64-pc-windows-gnu")).await;
    let linux = probe_reporting(&app, &mut admin, "Linux", Some("x86_64-unknown-linux-musl")).await;
    let r = admin
        .post(
            "/api/v1/credentials",
            json!({"name": "monitor", "credential": {"kind": "windows", "username": "monitor",
                   "password": "not-a-real-one", "auth": "ntlm"}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let cred = r.json["id"].as_str().expect("id").to_owned();

    let repo = app.state.store.discovery();
    let mut transports = Vec::new();
    for probe in [&windows, &linux] {
        let r = admin
            .post(
                "/api/v1/discovery/jobs",
                json!({"ranges": ["192.0.2.30/31"], "probe_id": probe}),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        let job = probeward_store::DiscoveryJobId(
            r.json["id"].as_str().expect("id").parse().expect("uuid"),
        );
        let now = app.clock.now();
        repo.start(job, now, 2).await.expect("start");
        // One Windows host, found with the Windows credential, and one that is only pingable.
        let windows_host = json!({
            "device": {"name": "win-1", "protocol": "winrm", "windows_credential_id": cred},
            "sensors": [{"discovery_key": "ping", "kind": "ping", "name": "Ping"}]
        });
        let plain_host = json!({
            "device": {"name": "sw-1", "protocol": "icmp"},
            "sensors": [{"discovery_key": "ping", "kind": "ping", "name": "Ping"}]
        });
        for (addr, proposal) in [("192.0.2.30", &windows_host), ("192.0.2.31", &plain_host)] {
            repo.record_result(
                job,
                addr.parse().expect("addr"),
                true,
                &json!({"icmp": true}),
                proposal,
                now,
            )
            .await
            .expect("record");
        }
        repo.finish(job, now, probeward_store::DiscoveryStatus::Finished, None)
            .await
            .expect("finish");
        let r = admin
            .post(
                &format!("/api/v1/discovery/jobs/{job}/apply"),
                json!({"addresses": ["192.0.2.30", "192.0.2.31"]}),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);

        let tree = admin.get("/api/v1/tree").await;
        for name in ["win-1", "sw-1"] {
            let id = tree.json["devices"]
                .as_array()
                .and_then(|a| {
                    a.iter()
                        .find(|d| d["name"] == name && d["parent"]["id"] == probe.as_str())
                        .map(|d| d["id"].clone())
                })
                .unwrap_or_else(|| panic!("{name} under {probe}: {}", tree.text));
            let id = id.as_str().expect("id");
            let d = admin.get(&format!("/api/v1/devices/{id}")).await;
            assert_eq!(d.status, StatusCode::OK, "{}", d.text);
            transports.push((name, d.json["device"]["windows_transport"].clone()));
        }
    }
    assert_eq!(
        transports,
        vec![
            ("win-1", json!("wmi")),
            ("sw-1", json!("winrm")),
            ("win-1", json!("winrm")),
            ("sw-1", json!("winrm")),
        ]
    );
    app.db.drop_database().await.expect("drop");
}
