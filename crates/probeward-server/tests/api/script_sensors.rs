//! Sensors that run programs on the probe host, and the WQL query sensor, are for administrators
//! only, and the secret credential slot that the web API sensors use is inherited like the others.

use crate::common::{App, R, fixture};
use crate::expect;
use axum::http::StatusCode;
use serde_json::{Value, json};

fn id(v: &Value) -> String {
    v["id"].as_str().unwrap_or_default().to_owned()
}

fn script(device: &str) -> Value {
    json!({"device_id": device, "kind": "script", "name": "Backup status",
           "params": {"file": "backup.sh", "output": "native_json"}})
}

fn plugin(device: &str) -> Value {
    json!({"device_id": device, "kind": "nagios_plugin", "name": "Disk",
           "params": {"file": "check_disk", "args": ["-p", "/"]}})
}

#[tokio::test]
async fn only_administrators_attach_script_and_plugin_sensors() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let f = fixture(&app, &mut admin).await;
    let mut operator = app.user(&mut admin, "olga", "operator").await;
    let mut viewer = app.user(&mut admin, "vic", "viewer").await;

    for body in [script(&f.device), plugin(&f.device)] {
        let denied = expect!(
            operator.post("/api/v1/sensors", body.clone()).await,
            StatusCode::FORBIDDEN
        );
        assert!(denied.text.contains("administrators"), "{}", denied.text);
        expect!(
            viewer.post("/api/v1/sensors", body.clone()).await,
            StatusCode::FORBIDDEN
        );
    }
    // The refusal came before anything was created.
    let tree = expect!(admin.get("/api/v1/tree").await, StatusCode::OK);
    assert_eq!(tree.json["sensors"].as_array().map(Vec::len), Some(2));

    // An administrator can, and the other kinds stay open to operators.
    let s = expect!(
        admin.post("/api/v1/sensors", script(&f.device)).await,
        StatusCode::CREATED
    );
    let p = expect!(
        admin.post("/api/v1/sensors", plugin(&f.device)).await,
        StatusCode::CREATED
    );
    expect!(
        operator
            .post(
                "/api/v1/sensors",
                json!({"device_id": f.device, "kind": "dns", "name": "DNS", "params": {"name": "example.org"}})
            )
            .await,
        StatusCode::CREATED
    );
    assert!(
        app.audit_actions()
            .await
            .iter()
            .any(|a| a == "sensor.create")
    );
    let _ = (id(&s.json), id(&p.json));
    Ok(())
}

#[tokio::test]
async fn operators_cannot_change_what_a_script_runs_but_can_rename_and_switch_it_off() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let f = fixture(&app, &mut admin).await;
    let mut operator = app.user(&mut admin, "olga", "operator").await;
    let s = expect!(
        admin.post("/api/v1/sensors", script(&f.device)).await,
        StatusCode::CREATED
    );
    let path = format!("/api/v1/sensors/{}", id(&s.json));
    let version = s.json["version"].clone();

    // New parameters are new code: refused, and nothing changes.
    let evil = json!({"version": version, "params": {"file": "other.sh", "output": "native_json"}});
    expect!(
        operator.patch(&path, evil.clone()).await,
        StatusCode::FORBIDDEN
    );
    let after = expect!(admin.get(&path).await, StatusCode::OK);
    assert_eq!(after.json["sensor"]["params"]["file"], "backup.sh");
    assert_eq!(after.json["sensor"]["version"], version);

    // Renaming and pausing are ordinary operator work.
    let renamed = expect!(
        operator
            .patch(
                &path,
                json!({"version": version, "name": "Nightly backup", "enabled": false})
            )
            .await,
        StatusCode::OK
    );
    assert_eq!(renamed.json["name"], "Nightly backup");
    assert_eq!(renamed.json["enabled"], false);

    // The administrator can change the parameters.
    let v2 = renamed.json["version"].clone();
    let changed = expect!(
        admin
            .patch(
                &path,
                json!({"version": v2, "params": {"file": "other.sh", "output": "incumbent_json"}})
            )
            .await,
        StatusCode::OK
    );
    assert_eq!(changed.json["params"]["file"], "other.sh");
    Ok(())
}

#[tokio::test]
async fn script_parameters_are_validated_at_the_api() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let f = fixture(&app, &mut admin).await;
    for (file, why) in [
        ("../etc/passwd", "file name only"),
        ("/bin/sh", "file name only"),
        ("a b", "may contain only"),
    ] {
        let r = expect!(
            admin
                .post(
                    "/api/v1/sensors",
                    json!({"device_id": f.device, "kind": "script", "name": "x", "params": {"file": file, "output": "native_json"}})
                )
                .await,
            StatusCode::BAD_REQUEST
        );
        assert!(r.text.contains(why), "{file}: {}", r.text);
    }
    Ok(())
}

#[tokio::test]
async fn the_catalogue_marks_the_admin_only_kinds_and_the_secret_slot() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let kinds = expect!(admin.get("/api/v1/sensor-kinds").await, StatusCode::OK);
    let list = kinds
        .json
        .as_array()
        .or(kinds.json["items"].as_array())
        .cloned()
        .unwrap_or_default();
    let find = |k: &str| {
        list.iter()
            .find(|x| x["kind"] == k)
            .cloned()
            .unwrap_or(Value::Null)
    };
    assert_eq!(find("script")["admin_only"], true);
    assert_eq!(find("nagios_plugin")["admin_only"], true);
    assert_eq!(find("win_wql")["admin_only"], true);
    for k in ["postgres_query", "mysql_query", "mssql_query"] {
        assert_eq!(find(k)["admin_only"], true, "{k}");
        assert_eq!(find(k)["credential"]["source"], "secret_credential", "{k}");
        assert_eq!(find(k)["credential"]["required"], true, "{k}");
    }
    assert_eq!(find("http_transaction")["admin_only"], true);
    assert_eq!(
        find("http_transaction")["credential"]["source"],
        "login_credential"
    );
    assert_eq!(find("http_transaction")["credential"]["required"], false);
    assert_eq!(find("http_page_load")["admin_only"], false);
    assert_eq!(find("win_perf")["admin_only"], false);
    assert_eq!(find("dns")["admin_only"], false);
    assert_eq!(
        find("proxmox_node")["credential"]["source"],
        "secret_credential"
    );
    assert_eq!(find("proxmox_node")["credential"]["required"], true);
    assert_eq!(find("prometheus")["credential"]["required"], false);
    Ok(())
}

#[tokio::test]
async fn the_secret_credential_is_inherited_and_must_be_a_secret() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let f = fixture(&app, &mut admin).await;
    let token = expect!(
        admin
            .post(
                "/api/v1/credentials",
                json!({"name": "pve token", "credential": {"kind": "secret", "value": "MARKER-token-4471"}})
            )
            .await,
        StatusCode::CREATED
    );
    assert!(!token.text.contains("MARKER"));
    let ssh = expect!(
        admin
            .post(
                "/api/v1/credentials",
                json!({"name": "ssh", "credential": {"kind": "ssh_password", "username": "u", "password": "MARKER-ssh-9"}})
            )
            .await,
        StatusCode::CREATED
    );
    let g = expect!(
        admin.get(&format!("/api/v1/groups/{}", f.group)).await,
        StatusCode::OK
    );
    let version = g.json["group"]["version"].clone();
    // An SSH credential in the secret slot is refused.
    let bad = expect!(
        admin
            .patch(
                &format!("/api/v1/nodes/group/{}/settings", f.group),
                json!({"version": version, "settings": {"secret_credential": id(&ssh.json)}})
            )
            .await,
        StatusCode::BAD_REQUEST
    );
    assert!(
        bad.text.contains("secret_credential") && bad.text.contains("ssh_password"),
        "{}",
        bad.text
    );
    expect!(
        admin
            .patch(
                &format!("/api/v1/nodes/group/{}/settings", f.group),
                json!({"version": version, "settings": {"secret_credential": id(&token.json)}})
            )
            .await,
        StatusCode::OK
    );
    // The device below the group inherits it and names the group as the source.
    let d = expect!(
        admin.get(&format!("/api/v1/devices/{}", f.device)).await,
        StatusCode::OK
    );
    let eff = &d.json["effective"]["secret_credential"];
    assert_eq!(eff["value"], id(&token.json));
    assert_eq!(eff["source"]["from"], "node");
    // And the value never appears in any response.
    assert!(!d.text.contains("MARKER"), "{}", d.text);
    Ok(())
}

fn wql(device: &str, query: &str) -> Value {
    json!({"device_id": device, "kind": "win_wql", "name": "Free space",
           "params": {"query": query, "channels": [{"key": "free", "property": "FreeSpace", "unit": "B"}]}})
}

#[tokio::test]
async fn only_administrators_attach_or_change_a_wql_query() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let f = fixture(&app, &mut admin).await;
    let mut operator = app.user(&mut admin, "olga", "operator").await;
    let query = "SELECT FreeSpace FROM Win32_LogicalDisk WHERE DeviceID='C:'";

    let denied = expect!(
        operator
            .post("/api/v1/sensors", wql(&f.device, query))
            .await,
        StatusCode::FORBIDDEN
    );
    assert!(denied.text.contains("administrators"), "{}", denied.text);

    let made = expect!(
        admin.post("/api/v1/sensors", wql(&f.device, query)).await,
        StatusCode::CREATED
    );
    let path = format!("/api/v1/sensors/{}", id(&made.json));
    let version = made.json["version"].clone();
    // A different query is a different thing to read: refused for the operator, nothing changes.
    let other = wql(&f.device, "SELECT FreeSpace FROM Win32_LogicalDisk")["params"].clone();
    expect!(
        operator
            .patch(&path, json!({"version": version, "params": other}))
            .await,
        StatusCode::FORBIDDEN
    );
    let after = expect!(admin.get(&path).await, StatusCode::OK);
    assert_eq!(after.json["sensor"]["params"]["query"], query);

    // The performance counter sensor reads fixed classes only and stays open to operators.
    expect!(
        operator
            .post(
                "/api/v1/sensors",
                json!({"device_id": f.device, "kind": "win_perf", "name": "Memory",
                       "params": {"class": "Win32_PerfFormattedData_PerfOS_Memory",
                                  "counters": [{"key": "avail", "property": "AvailableMBytes"}]}})
            )
            .await,
        StatusCode::CREATED
    );
    Ok(())
}

#[tokio::test]
async fn a_query_that_is_not_one_select_is_refused_at_the_api() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let f = fixture(&app, &mut admin).await;
    for query in [
        "SELECT FreeSpace FROM Win32_LogicalDisk; DELETE FROM Win32_Share",
        "DELETE FROM Win32_Share",
        "ASSOCIATORS OF {Win32_Service.Name='x'}",
    ] {
        let r = expect!(
            admin.post("/api/v1/sensors", wql(&f.device, query)).await,
            StatusCode::BAD_REQUEST
        );
        assert!(r.text.contains("query"), "{query}: {}", r.text);
    }
    Ok(())
}

#[tokio::test]
async fn only_administrators_attach_a_database_query_and_it_must_read_only() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let f = fixture(&app, &mut admin).await;
    let mut operator = app.user(&mut admin, "olga", "operator").await;
    for (kind, query) in [
        ("postgres_query", "SELECT count(*) FROM jobs"),
        ("mysql_query", "SELECT count(*) FROM jobs"),
        ("mssql_query", "SELECT COUNT(*) FROM sys.dm_exec_sessions"),
    ] {
        let body = |query: &str| json!({"device_id": f.device, "kind": kind, "name": "Jobs", "params": {"query": query}});
        let denied = expect!(
            operator.post("/api/v1/sensors", body(query)).await,
            StatusCode::FORBIDDEN
        );
        assert!(
            denied.text.contains("administrators"),
            "{kind}: {}",
            denied.text
        );
        expect!(
            admin.post("/api/v1/sensors", body(query)).await,
            StatusCode::CREATED
        );
        for bad in [
            "DELETE FROM jobs",
            "SELECT 1; SELECT 2",
            "SELECT * INTO x FROM jobs",
        ] {
            let r = expect!(
                admin.post("/api/v1/sensors", body(bad)).await,
                StatusCode::BAD_REQUEST
            );
            assert!(r.text.contains("query"), "{kind} {bad}: {}", r.text);
        }
    }
    Ok(())
}
