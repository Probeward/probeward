//! Schedules and maintenance windows through the API: roles, validation, use in settings,
//! end early and extend on the injected clock, and the audit trail.

use crate::common::{App, R, fixture};
use crate::expect;
use axum::http::StatusCode;
use chrono::{TimeDelta, TimeZone, Utc};
use serde_json::{Value, json};

fn id(v: &Value) -> String {
    v["id"].as_str().unwrap_or_default().to_owned()
}

fn office_hours() -> Value {
    json!({
        "name": "Office hours",
        "spec": {
            "time_zone": "Europe/Sarajevo",
            "ranges": [{"days": ["mon", "tue", "wed", "thu", "fri"], "start": "08:00", "end": "17:00"}],
            "exceptions": ["2026-12-25"]
        }
    })
}

#[tokio::test]
async fn admins_edit_schedules_and_operators_attach_them() -> R {
    let app = App::new().await;
    // Wednesday 2 December 2026, 10:00 in Sarajevo.
    app.clock
        .set(Utc.with_ymd_and_hms(2026, 12, 2, 9, 0, 0).unwrap());
    let mut a = app.admin().await;
    let mut op = app.user(&mut a, "olga", "operator").await;
    let mut viewer = app.user(&mut a, "vera", "viewer").await;
    let f = fixture(&app, &mut a).await;

    expect!(
        op.post("/api/v1/schedules", office_hours()).await,
        StatusCode::FORBIDDEN
    );
    let s = expect!(
        a.post("/api/v1/schedules", office_hours()).await,
        StatusCode::CREATED
    );
    let sid = id(&s.json);
    assert_eq!(s.json["open_now"], true);
    assert_eq!(s.json["next_change"], "2026-12-02T16:00:00Z");
    assert_eq!(s.json["spec"]["ranges"][0]["start"], "08:00");

    // Names are unique, ignoring case.
    let mut dup = office_hours();
    dup["name"] = json!("office HOURS");
    expect!(a.post("/api/v1/schedules", dup).await, StatusCode::CONFLICT);

    // Bad definitions name the field.
    let mut bad = office_hours();
    bad["name"] = json!("Bad");
    bad["spec"]["time_zone"] = json!("Mars/Olympus");
    let r = expect!(
        a.post("/api/v1/schedules", bad).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(r.json["error"]["fields"][0]["field"], "spec.time_zone");
    let mut bad = office_hours();
    bad["name"] = json!("Bad");
    bad["spec"]["ranges"][0]["end"] = json!("08:00");
    let r = expect!(
        a.post("/api/v1/schedules", bad).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(r.json["error"]["fields"][0]["field"], "spec.ranges[0]");

    // Everyone reads; the zone list is there for the editor.
    let l = expect!(viewer.get("/api/v1/schedules").await, StatusCode::OK);
    assert_eq!(l.json.as_array().map(Vec::len), Some(1));
    let z = expect!(viewer.get("/api/v1/time-zones").await, StatusCode::OK);
    let zones = z.json.as_array().cloned().unwrap_or_default();
    assert!(zones.iter().any(|v| v == "Europe/Sarajevo"));
    assert!(zones.iter().any(|v| v == "America/New_York"));

    // An operator attaches it to the group; the sensor inherits it and shows where from.
    let g = expect!(
        op.get(&format!("/api/v1/groups/{}", f.group)).await,
        StatusCode::OK
    );
    let r = expect!(
        op.patch(
            &format!("/api/v1/nodes/group/{}/settings", f.group),
            json!({"version": g.json["group"]["version"], "settings": {"monitoring_schedule": {"schedule": sid}}})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(r.json["settings"]["monitoring_schedule"]["schedule"], sid);
    let s = expect!(
        op.get(&format!("/api/v1/sensors/{}", f.ping)).await,
        StatusCode::OK
    );
    let eff = &s.json["effective"]["monitoring_schedule"];
    assert_eq!(eff["value"], sid);
    assert_eq!(eff["source"]["node"]["type"], "group");
    assert_eq!(eff["source"]["node_name"], "Servers");

    // The device opts out with "always"; its sensors are monitored at all times.
    let d = expect!(
        op.get(&format!("/api/v1/devices/{}", f.device)).await,
        StatusCode::OK
    );
    expect!(
        op.patch(
            &format!("/api/v1/nodes/device/{}/settings", f.device),
            json!({"version": d.json["device"]["version"], "settings": {
                "monitoring_schedule": "always"
            }})
        )
        .await,
        StatusCode::OK
    );
    let s = expect!(
        op.get(&format!("/api/v1/sensors/{}", f.ping)).await,
        StatusCode::OK
    );
    assert_eq!(
        s.json["effective"]["monitoring_schedule"]["value"],
        Value::Null
    );
    assert_eq!(
        s.json["effective"]["monitoring_schedule"]["source"]["node"]["type"],
        "device"
    );

    // A schedule that does not exist is refused.
    let d = expect!(
        op.get(&format!("/api/v1/devices/{}", f.device)).await,
        StatusCode::OK
    );
    let r = expect!(
        op.patch(
            &format!("/api/v1/nodes/device/{}/settings", f.device),
            json!({"version": d.json["device"]["version"], "settings": {"monitoring_schedule": {"schedule": uuid::Uuid::from_u128(0xdead)}}})
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        r.json["error"]["fields"][0]["field"],
        "settings.monitoring_schedule"
    );

    // In use: deleting is refused and names the users.
    let s = expect!(
        a.get(&format!("/api/v1/schedules/{sid}")).await,
        StatusCode::OK
    );
    assert_eq!(s.json["used_by"][0]["name"], "Servers");
    assert_eq!(s.json["used_by"][0]["monitoring"], true);
    let v = s.json["version"].clone();
    let r = expect!(
        a.delete(&format!("/api/v1/schedules/{sid}?version={v}"))
            .await,
        StatusCode::CONFLICT
    );
    assert_eq!(r.json["error"]["code"], "in_use");
    assert_eq!(r.json["error"]["usage"][0]["object_type"], "group");

    // Renaming is an admin's job; an operator is refused.
    expect!(
        op.patch(
            &format!("/api/v1/schedules/{sid}"),
            json!({"version": v, "name": "Business hours"})
        )
        .await,
        StatusCode::FORBIDDEN
    );
    let r = expect!(
        a.patch(
            &format!("/api/v1/schedules/{sid}"),
            json!({"version": v, "name": "Business hours"})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(r.json["name"], "Business hours");
    expect!(
        a.patch(
            &format!("/api/v1/schedules/{sid}"),
            json!({"version": v, "name": "Stale"})
        )
        .await,
        StatusCode::CONFLICT
    );

    // Once nothing uses it, it can go.
    let g = expect!(
        op.get(&format!("/api/v1/groups/{}", f.group)).await,
        StatusCode::OK
    );
    expect!(
        op.patch(
            &format!("/api/v1/nodes/group/{}/settings", f.group),
            json!({"version": g.json["group"]["version"], "settings": {"monitoring_schedule": null}})
        )
        .await,
        StatusCode::OK
    );
    let v = r.json["version"].clone();
    expect!(
        a.delete(&format!("/api/v1/schedules/{sid}?version={v}"))
            .await,
        StatusCode::NO_CONTENT
    );

    let actions = app.audit_actions().await;
    for want in ["schedule.create", "schedule.update", "schedule.delete"] {
        assert!(actions.iter().any(|a| a == want), "{want} not audited");
    }
    Ok(())
}

#[tokio::test]
async fn notification_rules_name_a_schedule() -> R {
    let app = App::new().await;
    let mut a = app.admin().await;
    let f = fixture(&app, &mut a).await;
    let s = expect!(
        a.post("/api/v1/schedules", office_hours()).await,
        StatusCode::CREATED
    );
    let sid = id(&s.json);
    let dest = expect!(
        a.post(
            "/api/v1/destinations",
            json!({"name": "Ops", "kind": "email", "config": {"to": ["ops@example.org"]}})
        )
        .await,
        StatusCode::CREATED
    );
    let g = expect!(
        a.get(&format!("/api/v1/groups/{}", f.group)).await,
        StatusCode::OK
    );
    let r = expect!(
        a.patch(
            &format!("/api/v1/nodes/group/{}/settings", f.group),
            json!({"version": g.json["group"]["version"], "settings": {"notify": [
                {"destination": id(&dest.json), "on_warning": false, "schedule": sid}
            ]}})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(r.json["settings"]["notify"][0]["schedule"], sid);
    let u = expect!(
        a.get(&format!("/api/v1/schedules/{sid}")).await,
        StatusCode::OK
    );
    assert_eq!(u.json["used_by"][0]["notification"], true);
    assert_eq!(u.json["used_by"][0]["monitoring"], false);

    let r = expect!(
        a.patch(
            &format!("/api/v1/nodes/group/{}/settings", f.group),
            json!({"version": r.json["version"], "settings": {"notify": [
                {"destination": id(&dest.json), "schedule": uuid::Uuid::from_u128(0xdead)}
            ]}})
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        r.json["error"]["fields"][0]["field"],
        "settings.notify[0].schedule"
    );
    Ok(())
}

#[tokio::test]
async fn operators_run_maintenance_windows_on_the_injected_clock() -> R {
    let app = App::new().await;
    let t0 = Utc.with_ymd_and_hms(2026, 12, 2, 9, 0, 0).unwrap();
    app.clock.set(t0);
    let mut a = app.admin().await;
    let mut op = app.user(&mut a, "olga", "operator").await;
    let mut viewer = app.user(&mut a, "vera", "viewer").await;
    let f = fixture(&app, &mut a).await;
    let rev0 = expect!(a.get("/api/v1/tree").await, StatusCode::OK).json["revision"]
        .as_i64()
        .unwrap_or_default();

    let body = json!({
        "name": "Firmware upgrade",
        "reason": "Vendor advisory",
        "node": {"type": "device", "id": f.device},
        "timing": {"type": "once", "start": "2026-12-02T09:00:00Z", "end": "2026-12-02T10:00:00Z"}
    });
    expect!(
        viewer
            .post("/api/v1/maintenance-windows", body.clone())
            .await,
        StatusCode::FORBIDDEN
    );
    let w = expect!(
        op.post("/api/v1/maintenance-windows", body).await,
        StatusCode::CREATED
    );
    let wid = id(&w.json);
    assert_eq!(w.json["active"], true);
    assert_eq!(w.json["node_name"], "web-1");
    assert_eq!(w.json["created_by_name"], "olga");
    assert_eq!(w.json["stop_polling"], false);
    assert_eq!(w.json["current"]["end"], "2026-12-02T10:00:00Z");
    // The change reaches the engine through the configuration revision.
    let rev1 = expect!(a.get("/api/v1/tree").await, StatusCode::OK).json["revision"]
        .as_i64()
        .unwrap_or_default();
    assert!(rev1 > rev0);

    // Extend by 30 minutes, then end early 10 minutes later.
    let r = expect!(
        op.post(
            &format!("/api/v1/maintenance-windows/{wid}/extend"),
            json!({"version": w.json["version"], "minutes": 30})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(r.json["current"]["end"], "2026-12-02T10:30:00Z");
    app.clock.advance(TimeDelta::minutes(10));
    let r = expect!(
        op.post(
            &format!("/api/v1/maintenance-windows/{wid}/end"),
            json!({"version": r.json["version"]})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(r.json["active"], false);
    assert_eq!(r.json["timing"]["end"], "2026-12-02T09:10:00Z");
    let r2 = expect!(
        op.post(
            &format!("/api/v1/maintenance-windows/{wid}/end"),
            json!({"version": r.json["version"]})
        )
        .await,
        StatusCode::CONFLICT
    );
    assert_eq!(r2.json["error"]["code"], "not_active");

    // A recurring window: ending early adjusts only the occurrence in force.
    let w = expect!(
        op.post(
            "/api/v1/maintenance-windows",
            json!({
                "name": "Nightly backup",
                "reason": "Backup saturates the link",
                "node": {"type": "group", "id": f.group},
                "timing": {"type": "weekly", "time_zone": "Europe/Sarajevo", "days": ["wed"], "start": "10:00", "duration_minutes": 120},
                "stop_polling": true
            })
        )
        .await,
        StatusCode::CREATED
    );
    let rid = id(&w.json);
    assert_eq!(w.json["active"], true);
    assert_eq!(w.json["current"]["start"], "2026-12-02T09:00:00Z");
    assert_eq!(w.json["upcoming"][1]["start"], "2026-12-09T09:00:00Z");
    let r = expect!(
        op.post(
            &format!("/api/v1/maintenance-windows/{rid}/end"),
            json!({"version": w.json["version"]})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(r.json["active"], false);
    assert_eq!(r.json["upcoming"][0]["start"], "2026-12-09T09:00:00Z");
    assert_eq!(r.json["upcoming"][0]["end"], "2026-12-09T11:00:00Z");

    // Filtering by node, and validation.
    let l = expect!(
        viewer
            .get(&format!(
                "/api/v1/maintenance-windows?node_type=group&node_id={}",
                f.group
            ))
            .await,
        StatusCode::OK
    );
    assert_eq!(l.json.as_array().map(Vec::len), Some(1));
    let r = expect!(
        op.post(
            "/api/v1/maintenance-windows",
            json!({
                "name": "Nope",
                "reason": "x",
                "node": {"type": "device", "id": f.device},
                "timing": {"type": "once", "start": "2026-12-02T12:00:00Z", "end": "2026-12-02T11:00:00Z"}
            })
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(r.json["error"]["fields"][0]["field"], "timing.end");
    let r = expect!(
        op.post(
            "/api/v1/maintenance-windows",
            json!({
                "name": "Nope",
                "reason": " ",
                "node": {"type": "device", "id": f.device},
                "timing": {"type": "once", "start": "2026-12-02T12:00:00Z", "end": "2026-12-02T13:00:00Z"}
            })
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(r.json["error"]["fields"][0]["field"], "reason");
    expect!(
        op.post(
            "/api/v1/maintenance-windows",
            json!({
                "name": "Ghost",
                "reason": "x",
                "node": {"type": "device", "id": uuid::Uuid::from_u128(0xdead)},
                "timing": {"type": "once", "start": "2026-12-02T12:00:00Z", "end": "2026-12-02T13:00:00Z"}
            })
        )
        .await,
        StatusCode::BAD_REQUEST
    );

    // Edit and delete.
    let g = expect!(
        op.get(&format!("/api/v1/maintenance-windows/{rid}")).await,
        StatusCode::OK
    );
    let r = expect!(
        op.patch(
            &format!("/api/v1/maintenance-windows/{rid}"),
            json!({"version": g.json["version"], "stop_polling": false, "reason": "Backups moved"})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(r.json["stop_polling"], false);
    expect!(
        op.delete(&format!(
            "/api/v1/maintenance-windows/{rid}?version={}",
            r.json["version"]
        ))
        .await,
        StatusCode::NO_CONTENT
    );

    let actions = app.audit_actions().await;
    for want in [
        "maintenance_window.create",
        "maintenance_window.extend",
        "maintenance_window.end_early",
        "maintenance_window.update",
        "maintenance_window.delete",
    ] {
        assert!(actions.iter().any(|a| a == want), "{want} not audited");
    }
    Ok(())
}
