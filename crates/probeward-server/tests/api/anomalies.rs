//! Anomaly detection through the API: settings, re-baselining, the band for the graph and the
//! list of active anomalies. The engine's own behaviour is tested in the engine crate.

use crate::common::{App, Client, R, USER_PASSWORD, fixture};
use crate::expect;
use async_trait::async_trait;
use axum::http::StatusCode;
use chrono::{DateTime, TimeZone, Utc};
use probeward_engine::AckTarget;
use probeward_engine::AnomalyRecord;
use probeward_model::{Breach, ChannelKey, DestinationId, DeviceId, SensorId, Timestamp, UserId};
use probeward_server::anomalies::ActiveAnomaly;
use probeward_server::clock::Clock;
use probeward_server::control::{ControlError, ControlPlane, RuntimeHealth};
use serde_json::{Value, json};
use std::sync::Arc;
use uuid::Uuid;

/// A control plane that only reports a list of active anomalies the test fills in.
struct Anomalous(Arc<std::sync::Mutex<Vec<ActiveAnomaly>>>);

#[async_trait]
impl ControlPlane for Anomalous {
    async fn scan_now(&self, _: SensorId, _: Option<UserId>) -> Result<(), ControlError> {
        Ok(())
    }
    async fn acknowledge(
        &self,
        _: AckTarget,
        _: UserId,
        _: Option<String>,
    ) -> Result<(), ControlError> {
        Ok(())
    }
    async fn simulate_error(&self, _: SensorId, _: UserId) -> Result<(), ControlError> {
        Ok(())
    }
    async fn clear_simulation(&self, _: SensorId, _: UserId) -> Result<(), ControlError> {
        Ok(())
    }
    async fn send_test_notification(
        &self,
        _: DestinationId,
        _: UserId,
    ) -> Result<(), ControlError> {
        Ok(())
    }
    fn active_anomalies(&self) -> Vec<ActiveAnomaly> {
        self.0.lock().map(|g| g.clone()).unwrap_or_default()
    }
    fn health(&self) -> RuntimeHealth {
        RuntimeHealth::default()
    }
}

fn uuid_of(v: &Value) -> Uuid {
    v["id"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .unwrap_or_default()
}

async fn make(c: &mut Client, path: &str, body: Value) -> Value {
    expect!(c.post(path, body).await, StatusCode::CREATED).json
}

async fn interface(c: &mut Client, device: &str, name: &str) -> Value {
    make(
        c,
        "/api/v1/sensors",
        json!({"device_id": device, "kind": "snmp_interface", "name": name,
               "params": {"if_index": 3, "if_name": "Gi0/3"}}),
    )
    .await
}

fn record(sensor: Uuid, device: Uuid, channel: &str, at: Timestamp) -> ActiveAnomaly {
    AnomalyRecord {
        sensor: SensorId(sensor),
        device: DeviceId(device),
        channel: ChannelKey::new(channel),
        at,
        breach: Breach::Above,
        value: 400_000_000.0,
        lower: 20_000_000.0,
        usual: 50_000_000.0,
        upper: 70_000_000.0,
    }
}

#[tokio::test]
async fn settings_are_validated_naming_the_channel_and_effective_settings_overlay_the_defaults() -> R
{
    let app = App::new().await;
    let mut admin = app.admin().await;
    let f = fixture(&app, &mut admin).await;
    let iface = interface(&mut admin, &f.device, "Uplink").await;
    let id = iface["id"].as_str().unwrap_or_default().to_owned();
    // Created without overrides: the kind's defaults are what applies.
    assert_eq!(iface["channel_anomaly"], json!({}));
    assert_eq!(iface["effective_anomaly"]["in_bps"]["direction"], "both");

    let got = expect!(
        admin.get(&format!("/api/v1/sensors/{id}")).await,
        StatusCode::OK
    );
    let eff = &got.json["sensor"]["effective_anomaly"];
    for ch in ["in_bps", "out_bps"] {
        assert_eq!(eff[ch]["direction"], "both", "{eff}");
        assert_eq!(eff[ch]["sensitivity"], "medium");
        assert_eq!(eff[ch]["min_deviation"], 1_000_000.0);
        assert_eq!(
            (eff[ch]["persist_n"].as_u64(), eff[ch]["persist_m"].as_u64()),
            (Some(3), Some(5))
        );
    }
    assert!(got.json["sensor"]["anomaly_rebaseline_at"].is_null());

    // Invalid settings are a 422 that names the channel.
    for (bad, needle) in [
        (
            json!({"in_bps": {"direction": "above", "persist_n": 6, "persist_m": 5}}),
            "persist_n",
        ),
        (
            json!({"in_bps": {"direction": "above", "min_deviation": -1.0}}),
            "min_deviation",
        ),
        (
            json!({"in_bps": {"direction": "above", "persist_m": 21}}),
            "persist_m",
        ),
    ] {
        let r = admin
            .patch(
                &format!("/api/v1/sensors/{id}"),
                json!({"version": 1, "channel_anomaly": bad}),
            )
            .await;
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
        assert!(r.text.contains("channel_anomaly.in_bps"), "{}", r.text);
        assert!(r.text.contains(needle), "{}", r.text);
    }
    // An unknown field of the settings is refused like any other body field.
    let r = admin
        .patch(
            &format!("/api/v1/sensors/{id}"),
            json!({"version": 1, "channel_anomaly": {"in_bps": {"colour": 1}}}),
        )
        .await;
    assert!(r.status.is_client_error(), "{}", r.text);

    // An override replaces the default for that channel as a whole; the other keeps its default.
    let r = expect!(
        admin
            .patch(
                &format!("/api/v1/sensors/{id}"),
                json!({"version": 1, "channel_anomaly": {
                    "in_bps": {"direction": "below", "sensitivity": "high", "persist_n": 2, "persist_m": 4},
                    "out_bps": {"direction": "off"}}}),
            )
            .await,
        StatusCode::OK
    );
    assert_eq!(r.json["channel_anomaly"]["in_bps"]["direction"], "below");
    assert_eq!(r.json["effective_anomaly"]["in_bps"]["min_deviation"], 0.0);
    assert_eq!(r.json["effective_anomaly"]["out_bps"]["direction"], "off");
    assert_eq!(r.json["version"], 2);
    // Omitting the field leaves the overrides alone; an empty object clears them.
    let r = expect!(
        admin
            .patch(
                &format!("/api/v1/sensors/{id}"),
                json!({"version": 2, "name": "Uplink 1"})
            )
            .await,
        StatusCode::OK
    );
    assert_eq!(r.json["channel_anomaly"]["in_bps"]["direction"], "below");
    let r = expect!(
        admin
            .patch(
                &format!("/api/v1/sensors/{id}"),
                json!({"version": 3, "channel_anomaly": {}})
            )
            .await,
        StatusCode::OK
    );
    assert_eq!(r.json["effective_anomaly"]["in_bps"]["direction"], "both");

    // A sensor can be created with overrides, and bad ones are refused.
    let r = admin
        .post(
            "/api/v1/sensors",
            json!({"device_id": f.device, "kind": "ping", "name": "P2",
                   "channel_anomaly": {"rtt_avg_ms": {"direction": "above", "persist_n": 0}}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    assert!(r.text.contains("channel_anomaly.rtt_avg_ms"), "{}", r.text);
    Ok(())
}

#[tokio::test]
async fn rebaseline_needs_the_right_to_edit_and_is_audited() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let f = fixture(&app, &mut admin).await;
    let mut viewer = app.user(&mut admin, "vera", "viewer").await;
    let mut operator = app.user(&mut admin, "olga", "operator").await;

    let r = viewer
        .post(&format!("/api/v1/sensors/{}/rebaseline", f.ping), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    let before = expect!(
        admin.get(&format!("/api/v1/sensors/{}", f.ping)).await,
        StatusCode::OK
    );
    assert!(before.json["sensor"]["anomaly_rebaseline_at"].is_null());

    let r = admin
        .post(&format!("/api/v1/sensors/{}/rebaseline", f.ping), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
    assert!(r.text.is_empty());
    let after = expect!(
        admin.get(&format!("/api/v1/sensors/{}", f.ping)).await,
        StatusCode::OK
    );
    let at: DateTime<Utc> = after.json["sensor"]["anomaly_rebaseline_at"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .expect("a timestamp");
    assert!((at - app.clock.now()).num_seconds().abs() < 5);
    assert!(
        app.audit_actions()
            .await
            .contains(&"sensor.rebaseline".to_owned())
    );
    let line: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM timeline WHERE kind = 'control_action' AND summary LIKE '%re-baselined%'",
    )
    .fetch_one(app.db.pool())
    .await?;
    assert_eq!(line, 1, "one line for the admin's re-baseline");

    // An operator has the right to configure, so may re-baseline too.
    let r = operator
        .post(&format!("/api/v1/sensors/{}/rebaseline", f.port), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);

    let r = admin
        .post(
            &format!("/api/v1/sensors/{}/rebaseline", Uuid::from_u128(77)),
            json!({}),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text);
    Ok(())
}

async fn seed_band(app: &App, sensor: &str, channel: &str, mode: &str, days: i32) {
    let (lower, usual, upper) = if mode == "learning" {
        (
            "'{}'::real[]".to_owned(),
            "'{}'::real[]".to_owned(),
            "'{}'::real[]".to_owned(),
        )
    } else {
        // The slot index is the value, so the test can read the slot arithmetic back.
        (
            "ARRAY(SELECT g::real FROM generate_series(0, 2015) g)".to_owned(),
            "ARRAY(SELECT (g + 10000)::real FROM generate_series(0, 2015) g)".to_owned(),
            "ARRAY(SELECT (g + 20000)::real FROM generate_series(0, 2015) g)".to_owned(),
        )
    };
    sqlx::query(&format!(
        "INSERT INTO channel_baselines (sensor_id, channel_key, mode, learned_days, computed_at, lower, usual, upper)
         VALUES ($1, $2, $3, $4, now(), {lower}, {usual}, {upper})"
    ))
    .bind(sensor.parse::<Uuid>().unwrap_or_default())
    .bind(channel)
    .bind(mode)
    .bind(days)
    .execute(app.db.pool())
    .await
    .expect("seed baseline");
}

#[tokio::test]
async fn the_band_is_expanded_over_the_range_in_five_minute_steps() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let f = fixture(&app, &mut admin).await;
    let iface = interface(&mut admin, &f.device, "Uplink").await;
    let id = iface["id"].as_str().unwrap_or_default().to_owned();

    // Before any row exists a watched channel is learning, with no points.
    let r = expect!(
        admin
            .get(&format!("/api/v1/sensors/{id}/band?channel=in_bps"))
            .await,
        StatusCode::OK
    );
    assert_eq!(r.json["mode"], "learning");
    assert_eq!(r.json["learned_days"], 0);
    assert_eq!(r.json["points"], json!([]));

    seed_band(&app, &id, "in_bps", "weekly", 30).await;
    // Monday 2026-03-02 00:10 to 00:30 UTC: slots 2 to 5.
    let from = Utc
        .with_ymd_and_hms(2026, 3, 2, 0, 10, 0)
        .unwrap()
        .to_rfc3339();
    let to = Utc
        .with_ymd_and_hms(2026, 3, 2, 0, 30, 0)
        .unwrap()
        .to_rfc3339();
    let r = expect!(
        admin
            .get(&format!(
                "/api/v1/sensors/{id}/band?channel=in_bps&from={}&to={}",
                from.replace('+', "%2B"),
                to.replace('+', "%2B")
            ))
            .await,
        StatusCode::OK
    );
    assert_eq!(r.json["channel"], "in_bps");
    assert_eq!(r.json["mode"], "weekly");
    assert_eq!(r.json["learned_days"], 30);
    let points = r.json["points"].as_array().cloned().unwrap_or_default();
    assert_eq!(points.len(), 4, "{points:?}");
    assert_eq!(points[0]["t"], "2026-03-02T00:10:00Z");
    assert_eq!(points[0]["lower"], 2.0);
    assert_eq!(points[0]["usual"], 10_002.0);
    assert_eq!(points[3]["upper"], 20_005.0);

    // A week later reads the same slots.
    let from = Utc
        .with_ymd_and_hms(2026, 3, 9, 0, 10, 0)
        .unwrap()
        .to_rfc3339();
    let to = Utc
        .with_ymd_and_hms(2026, 3, 9, 0, 15, 0)
        .unwrap()
        .to_rfc3339();
    let r = expect!(
        admin
            .get(&format!(
                "/api/v1/sensors/{id}/band?channel=in_bps&from={}&to={}",
                from.replace('+', "%2B"),
                to.replace('+', "%2B")
            ))
            .await,
        StatusCode::OK
    );
    assert_eq!(r.json["points"][0]["lower"], 2.0);

    // At most 31 days, and the end after the start.
    let from = Utc
        .with_ymd_and_hms(2026, 3, 1, 0, 0, 0)
        .unwrap()
        .to_rfc3339();
    let long = Utc
        .with_ymd_and_hms(2026, 4, 5, 0, 0, 0)
        .unwrap()
        .to_rfc3339();
    let r = admin
        .get(&format!(
            "/api/v1/sensors/{id}/band?channel=in_bps&from={}&to={}",
            from.replace('+', "%2B"),
            long.replace('+', "%2B")
        ))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    let r = admin
        .get(&format!(
            "/api/v1/sensors/{id}/band?channel=in_bps&from={}&to={}",
            to.replace('+', "%2B"),
            from.replace('+', "%2B")
        ))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);

    // Not watched: a channel with no settings, and one the operator switched off.
    let r = admin
        .get(&format!("/api/v1/sensors/{id}/band?channel=status"))
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text);
    expect!(
        admin
            .patch(
                &format!("/api/v1/sensors/{id}"),
                json!({"version": 1, "channel_anomaly": {"in_bps": {"direction": "off"}}}),
            )
            .await,
        StatusCode::OK
    );
    let r = admin
        .get(&format!("/api/v1/sensors/{id}/band?channel=in_bps"))
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text);

    // A learning row has no points.
    seed_band(&app, &id, "out_bps", "learning", 3).await;
    let r = expect!(
        admin
            .get(&format!("/api/v1/sensors/{id}/band?channel=out_bps"))
            .await,
        StatusCode::OK
    );
    assert_eq!(
        (r.json["mode"].as_str(), r.json["learned_days"].as_i64()),
        (Some("learning"), Some(3))
    );
    assert_eq!(r.json["points"], json!([]));
    Ok(())
}

#[tokio::test]
async fn the_band_is_for_readers_of_the_sensor_only() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let f = fixture(&app, &mut admin).await;
    let iface = interface(&mut admin, &f.device, "Uplink").await;
    let id = iface["id"].as_str().unwrap_or_default().to_owned();
    let u = expect!(
        admin
            .post(
                "/api/v1/users",
                json!({"username": "nina", "password": USER_PASSWORD}),
            )
            .await,
        StatusCode::CREATED
    );
    let mut nina = app.client();
    expect!(
        nina.post(
            "/api/v1/auth/login",
            json!({"username": "nina", "password": USER_PASSWORD})
        )
        .await,
        StatusCode::OK
    );
    let r = nina
        .get(&format!("/api/v1/sensors/{id}/band?channel=in_bps"))
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text);
    expect!(
        admin
            .post(
                "/api/v1/grants",
                json!({"user_id": uuid_of(&u.json), "node_kind": "group", "node_id": f.group, "role": "viewer"}),
            )
            .await,
        StatusCode::CREATED
    );
    expect!(
        nina.get(&format!("/api/v1/sensors/{id}/band?channel=in_bps"))
            .await,
        StatusCode::OK
    );
    Ok(())
}

#[tokio::test]
async fn active_anomalies_are_grouped_by_device_and_filtered_by_what_the_caller_may_see() -> R {
    let slot: Arc<std::sync::Mutex<Vec<ActiveAnomaly>>> = Arc::default();
    let shared = slot.clone();
    let app = App::with(move |s| s.with_control(Arc::new(Anomalous(shared)))).await;
    let mut admin = app.admin().await;
    let probe = app.local_probe().await;

    let ga = make(
        &mut admin,
        "/api/v1/groups",
        json!({"parent": probe, "name": "Core"}),
    )
    .await;
    let ga_id = ga["id"].as_str().unwrap_or_default().to_owned();
    let inner = make(
        &mut admin,
        "/api/v1/groups",
        json!({"parent": {"type": "group", "id": ga_id}, "name": "Rack 1"}),
    )
    .await;
    let inner_id = inner["id"].as_str().unwrap_or_default().to_owned();
    let gb = make(
        &mut admin,
        "/api/v1/groups",
        json!({"parent": probe, "name": "Branch"}),
    )
    .await;
    let gb_id = gb["id"].as_str().unwrap_or_default().to_owned();
    let d1 = make(
        &mut admin,
        "/api/v1/devices",
        json!({"parent": {"type": "group", "id": inner_id}, "name": "core-sw", "address": "192.0.2.1"}),
    )
    .await;
    let d2 = make(
        &mut admin,
        "/api/v1/devices",
        json!({"parent": {"type": "group", "id": gb_id}, "name": "branch-sw", "address": "192.0.2.2"}),
    )
    .await;
    let d1_id = d1["id"].as_str().unwrap_or_default().to_owned();
    let d2_id = d2["id"].as_str().unwrap_or_default().to_owned();
    let s1 = interface(&mut admin, &d1_id, "Gi0/1").await;
    let s2 = interface(&mut admin, &d1_id, "Gi0/2").await;
    let s3 = interface(&mut admin, &d2_id, "Gi0/9").await;
    let at = Utc.with_ymd_and_hms(2026, 3, 2, 9, 0, 0).unwrap();
    {
        let mut g = slot.lock().expect("lock");
        g.push(record(uuid_of(&s3), d2_id.parse()?, "out_bps", at));
        g.push(record(uuid_of(&s1), d1_id.parse()?, "in_bps", at));
        g.push(record(
            uuid_of(&s2),
            d1_id.parse()?,
            "in_bps",
            at + chrono::TimeDelta::minutes(5),
        ));
        g.push(record(uuid_of(&s2), d1_id.parse()?, "out_bps", at));
    }

    let r = expect!(admin.get("/api/v1/anomalies").await, StatusCode::OK);
    let devices = r.json["devices"].as_array().cloned().unwrap_or_default();
    assert_eq!(devices.len(), 2, "{}", r.text);
    // The device with the most anomalies comes first.
    assert_eq!(devices[0]["device_name"], "core-sw");
    assert_eq!(devices[0]["group_path"], json!(["Core", "Rack 1"]));
    assert_eq!(devices[0]["anomalies"].as_array().map(Vec::len), Some(3));
    assert_eq!(devices[1]["device_name"], "branch-sw");
    assert_eq!(devices[1]["group_path"], json!(["Branch"]));
    let first = &devices[1]["anomalies"][0];
    assert_eq!(first["sensor_name"], "Gi0/9");
    assert_eq!(first["channel"], "out_bps");
    assert_eq!(first["channel_name"], "Traffic out");
    assert_eq!(first["unit"], "bit/s");
    assert_eq!(first["breach"], "above");
    assert_eq!(first["since"], "2026-03-02T09:00:00Z");
    assert_eq!(first["value"], 400_000_000.0);
    assert_eq!(first["lower"], 20_000_000.0);
    assert_eq!(first["usual"], 50_000_000.0);
    assert_eq!(first["upper"], 70_000_000.0);

    // A user who sees only the branch group sees only its device; nobody else's is counted.
    let u = expect!(
        admin
            .post(
                "/api/v1/users",
                json!({"username": "bob", "password": USER_PASSWORD})
            )
            .await,
        StatusCode::CREATED
    );
    let mut bob = app.client();
    expect!(
        bob.post(
            "/api/v1/auth/login",
            json!({"username": "bob", "password": USER_PASSWORD})
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        expect!(bob.get("/api/v1/anomalies").await, StatusCode::OK).json["devices"],
        json!([])
    );
    expect!(
        admin
            .post(
                "/api/v1/grants",
                json!({"user_id": uuid_of(&u.json), "node_kind": "group", "node_id": gb_id, "role": "viewer"}),
            )
            .await,
        StatusCode::CREATED
    );
    let r = expect!(bob.get("/api/v1/anomalies").await, StatusCode::OK);
    let devices = r.json["devices"].as_array().cloned().unwrap_or_default();
    assert_eq!(devices.len(), 1, "{}", r.text);
    assert_eq!(devices[0]["device_name"], "branch-sw");
    assert!(!r.text.contains("core-sw") && !r.text.contains("Gi0/1"));

    Ok(())
}
