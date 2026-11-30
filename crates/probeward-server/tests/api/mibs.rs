//! Importing MIB files: the catalogue, the drafts, who may use them, and what they refuse.

use crate::common::{App, R, fixture};
use crate::expect;
use axum::http::StatusCode;
use serde_json::{Value, json};

const MIB: &str = "EXAMPLE-API-MIB DEFINITIONS ::= BEGIN
IMPORTS OBJECT-TYPE, Integer32, Gauge32, enterprises FROM SNMPv2-SMI
        DisplayString FROM SNMPv2-TC;
exApi OBJECT IDENTIFIER ::= { enterprises 99997 }
exTemp OBJECT-TYPE
    SYNTAX Integer32
    UNITS \"tenths of a degree Celsius\"
    MAX-ACCESS read-only
    STATUS current
    DESCRIPTION \"Intake temperature.\"
    ::= { exApi 1 }
exState OBJECT-TYPE
    SYNTAX INTEGER { ok(1), failed(2) }
    MAX-ACCESS read-only
    STATUS current
    DESCRIPTION \"Overall state.\"
    ::= { exApi 2 }
exFanTable OBJECT-TYPE
    SYNTAX SEQUENCE OF ExFanEntry
    MAX-ACCESS not-accessible
    STATUS current
    DESCRIPTION \"Fans.\"
    ::= { exApi 3 }
exFanEntry OBJECT-TYPE
    SYNTAX ExFanEntry
    MAX-ACCESS not-accessible
    STATUS current
    DESCRIPTION \"A fan.\"
    INDEX { exFanIndex }
    ::= { exFanTable 1 }
ExFanEntry ::= SEQUENCE { exFanIndex Integer32, exFanName DisplayString, exFanRpm Gauge32 }
exFanIndex OBJECT-TYPE
    SYNTAX Integer32
    MAX-ACCESS not-accessible
    STATUS current
    DESCRIPTION \"Index.\"
    ::= { exFanEntry 1 }
exFanName OBJECT-TYPE
    SYNTAX DisplayString
    MAX-ACCESS read-only
    STATUS current
    DESCRIPTION \"Name.\"
    ::= { exFanEntry 2 }
exFanRpm OBJECT-TYPE
    SYNTAX Gauge32
    UNITS \"rpm\"
    MAX-ACCESS read-only
    STATUS current
    DESCRIPTION \"Speed.\"
    ::= { exFanEntry 3 }
END
";

fn inspect_path(device: &str) -> String {
    format!("/api/v1/devices/{device}/mib/inspect")
}

fn drafts_path(device: &str) -> String {
    format!("/api/v1/devices/{device}/mib/drafts")
}

#[tokio::test]
async fn a_mib_is_listed_and_its_choices_become_sensors_the_api_accepts() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let f = fixture(&app, &mut admin).await;
    let files = json!([{"name": "example.mib", "text": MIB}]);

    let cat = expect!(
        admin
            .post(&inspect_path(&f.device), json!({"files": files}))
            .await,
        StatusCode::OK
    )
    .json;
    let names: Vec<&str> = cat["scalars"]
        .as_array()
        .map(|a| a.iter().filter_map(|s| s["name"].as_str()).collect())
        .unwrap_or_default();
    assert_eq!(names, ["exTemp", "exState"]);
    assert_eq!(cat["scalars"][0]["oid"], "1.3.6.1.4.1.99997.1.0");
    assert_eq!(cat["scalars"][0]["unit"], "°C");
    assert_eq!(cat["scalars"][0]["scale"], 0.1);
    assert_eq!(cat["scalars"][1]["states"][1]["health"], "down");
    assert_eq!(cat["tables"][0]["name"], "exFanTable");
    assert_eq!(cat["tables"][0]["name_column"], "exFanName");
    assert_eq!(cat["modules"][0]["name"], "EXAMPLE-API-MIB");
    assert!(
        cat["builtin_modules"]
            .as_array()
            .is_some_and(|a| a.iter().any(|m| m == "IF-MIB"))
    );

    let made = expect!(
        admin
            .post(
                &drafts_path(&f.device),
                json!({"files": files, "selections": [
                    {"type": "scalar", "name": "exTemp"},
                    {"type": "table", "table": "exFanTable", "columns": ["exFanRpm"],
                     "row": {"by": "name", "name": "fan 1"}},
                    {"type": "scalar", "name": "nothing"},
                ]})
            )
            .await,
        StatusCode::OK
    )
    .json;
    assert_eq!(made["drafts"].as_array().map(Vec::len), Some(2));
    assert_eq!(made["errors"][0]["index"], 2);
    // What the drafts say is what the sensors API takes, as it is.
    for d in made["drafts"].as_array().cloned().unwrap_or_default() {
        let created = expect!(
            admin
                .post(
                    "/api/v1/sensors",
                    json!({"device_id": f.device, "kind": d["kind"], "name": d["name"],
                           "params": d["params"]})
                )
                .await,
            StatusCode::CREATED
        );
        assert_eq!(created.json["name"], d["name"]);
    }
    Ok(())
}

#[tokio::test]
async fn built_in_modules_can_be_listed_without_a_file() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let f = fixture(&app, &mut admin).await;
    let cat = expect!(
        admin
            .post(&inspect_path(&f.device), json!({"builtin": ["IF-MIB"]}))
            .await,
        StatusCode::OK
    )
    .json;
    assert_eq!(cat["modules"][0]["name"], "IF-MIB");
    assert_eq!(cat["modules"][0]["builtin"], true);
    assert!(cat["tables"].as_array().is_some_and(|t| !t.is_empty()));

    expect!(
        admin
            .post(&inspect_path(&f.device), json!({"builtin": ["NOT-A-MIB"]}))
            .await,
        StatusCode::BAD_REQUEST
    );
    expect!(
        admin.post(&inspect_path(&f.device), json!({})).await,
        StatusCode::BAD_REQUEST
    );
    Ok(())
}

#[tokio::test]
async fn bad_input_is_refused_with_the_field_and_a_line() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let f = fixture(&app, &mut admin).await;
    let bad = expect!(
        admin
            .post(
                &inspect_path(&f.device),
                json!({"files": [{"name": "broken.mib", "text": "X DEFINITIONS ::= BEGIN a \"open"}]})
            )
            .await,
        StatusCode::BAD_REQUEST
    );
    let field = bad.json["error"]["fields"][0]["field"]
        .as_str()
        .unwrap_or_default();
    assert_eq!(field, "files[0].text");
    let msg = bad.json["error"]["fields"][0]["message"]
        .as_str()
        .unwrap_or_default();
    assert!(
        msg.contains("broken.mib") && msg.contains("line 1"),
        "{msg}"
    );

    // Garbage is an error, never a crash, and the server keeps answering.
    for text in ["", "\0\0\0", "{{{{{{{{{{", &"(".repeat(200_000)] {
        let r = admin
            .post(&inspect_path(&f.device), json!({"files": [{"text": text}]}))
            .await;
        assert!(
            r.status == StatusCode::BAD_REQUEST || r.status == StatusCode::OK,
            "{}",
            r.status
        );
    }
    expect!(admin.get("/api/v1/tree").await, StatusCode::OK);

    // A body over the limit is refused as too large.
    let huge = "a ".repeat(9 * 1024 * 1024);
    let r = admin
        .post(
            &inspect_path(&f.device),
            json!({"files": [{"text": huge.clone()}, {"text": huge}]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE, "{}", r.text);
    Ok(())
}

#[tokio::test]
async fn only_those_who_may_configure_the_device_can_use_it() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let f = fixture(&app, &mut admin).await;
    let mut operator = app.user(&mut admin, "olga", "operator").await;
    let mut viewer = app.user(&mut admin, "vic", "viewer").await;
    let body: Value = json!({"files": [{"text": MIB}]});
    expect!(
        operator.post(&inspect_path(&f.device), body.clone()).await,
        StatusCode::OK
    );
    expect!(
        viewer.post(&inspect_path(&f.device), body.clone()).await,
        StatusCode::FORBIDDEN
    );
    expect!(
        viewer.post(&drafts_path(&f.device), body.clone()).await,
        StatusCode::FORBIDDEN
    );
    let missing = format!("/api/v1/devices/{}/mib/inspect", uuid::Uuid::now_v7());
    expect!(admin.post(&missing, body).await, StatusCode::NOT_FOUND);
    // Nothing was stored: reading a MIB changes no configuration, so it writes no audit entry.
    assert!(
        !app.audit_actions()
            .await
            .iter()
            .any(|a| a.starts_with("mib"))
    );
    Ok(())
}
