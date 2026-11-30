//! The API side of the derived sensors: what a combined sensor or a business process may read.
//! Sources must exist and be visible to the caller, and sensors that read each other in a
//! circle are refused.

use crate::common::{App, Client, R, USER_PASSWORD};
use crate::expect;
use axum::http::StatusCode;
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

async fn group(admin: &mut Client, parent: Value, name: &str) -> String {
    id(&post_ok(
        admin,
        "/api/v1/groups",
        json!({"parent": parent, "name": name}),
    )
    .await)
}

async fn device(admin: &mut Client, group: &str, name: &str, address: &str) -> String {
    id(&post_ok(
        admin,
        "/api/v1/devices",
        json!({"parent": {"type": "group", "id": group}, "name": name, "address": address}),
    )
    .await)
}

fn process(sources: &[&str]) -> Value {
    json!({"sources": sources})
}

async fn sensor(c: &mut Client, device: &str, kind: &str, name: &str, params: Value) -> Value {
    c.post(
        "/api/v1/sensors",
        json!({"device_id": device, "kind": kind, "name": name, "params": params}),
    )
    .await
    .json
}

#[tokio::test]
async fn sources_must_exist_and_derived_sensors_cannot_read_each_other_in_a_circle() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let probe = app.local_probe().await;
    let g = group(&mut admin, probe, "Estate").await;
    let d = device(&mut admin, &g, "web1", "192.0.2.10").await;
    let http = id(&sensor(&mut admin, &d, "tcp_port", "HTTP", json!({"port": 80})).await);

    // A sensor that is not there.
    let ghost = "01234567-89ab-7def-8123-456789abcdef";
    let r = admin
        .post(
            "/api/v1/sensors",
            json!({"device_id": d, "kind": "business_process", "name": "Checkout", "params": process(&[ghost])}),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    assert!(r.text.contains("params.sources"), "{}", r.text);

    // A rule that cannot hold, and a function the sensor does not have.
    let r = admin
        .post(
            "/api/v1/sensors",
            json!({"device_id": d, "kind": "business_process", "name": "Checkout",
                   "params": {"sources": [http], "down_when": {"states": ["down"], "at_least": 2}}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    assert!(r.text.contains("down_when.at_least"), "{}", r.text);

    // A real one is created, and the combined kind declares its channels.
    let a = sensor(
        &mut admin,
        &d,
        "business_process",
        "Checkout",
        process(&[&http]),
    )
    .await;
    assert!(a["id"].is_string(), "{a}");
    let combined = sensor(
        &mut admin,
        &d,
        "combined",
        "Traffic",
        json!({"channels": [{"key": "total", "name": "Total traffic", "unit": "bit/s", "function": "sum",
                "inputs": [{"sensor": http, "channel": "response_time"}]}]}),
    )
    .await;
    assert!(combined["id"].is_string(), "{combined}");
    let shown = admin
        .get(&format!("/api/v1/sensors/{}", id(&combined)))
        .await;
    let channels = shown.json["channels"].to_string();
    assert!(channels.contains("Total traffic"), "{channels}");

    // B reads A is fine; A reading B afterwards would close the circle.
    let b = id(&sensor(
        &mut admin,
        &d,
        "business_process",
        "Board",
        process(&[&id(&a)]),
    )
    .await);
    let v = admin.get(&format!("/api/v1/sensors/{}", id(&a))).await;
    let r = admin
        .patch(
            &format!("/api/v1/sensors/{}", id(&a)),
            json!({"version": v.json["sensor"]["version"], "params": process(&[&b])}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    assert_eq!(r.code(), "source_cycle");
    assert!(
        r.text.contains("Checkout") && r.text.contains("Board"),
        "{}",
        r.text
    );
    // A sensor reading itself is the same circle.
    let r = admin
        .patch(
            &format!("/api/v1/sensors/{}", id(&a)),
            json!({"version": v.json["sensor"]["version"], "params": process(&[&id(&a)])}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);

    // A derived sensor cannot be a dependency: nothing can ask it to confirm.
    let r = admin
        .post(
            "/api/v1/dependencies",
            json!({"dependent": {"type": "sensor", "id": http}, "health_check": id(&a)}),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    Ok(())
}

#[tokio::test]
async fn a_branch_operator_cannot_read_a_sensor_outside_the_branch_through_one_of_their_own() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let probe = app.local_probe().await;
    let mine = group(&mut admin, probe.clone(), "Mine").await;
    let other = group(&mut admin, probe, "Other").await;
    let my_dev = device(&mut admin, &mine, "mine-1", "192.0.2.20").await;
    let other_dev = device(&mut admin, &other, "other-1", "192.0.2.30").await;
    let my_sensor = id(&sensor(&mut admin, &my_dev, "tcp_port", "Mine", json!({"port": 80})).await);
    let secret = id(&sensor(
        &mut admin,
        &other_dev,
        "tcp_port",
        "Payroll",
        json!({"port": 443}),
    )
    .await);

    let u = post_ok(
        &mut admin,
        "/api/v1/users",
        json!({"username": "oscar", "password": USER_PASSWORD}),
    )
    .await;
    post_ok(
        &mut admin,
        "/api/v1/grants",
        json!({"user_id": id(&u), "node_kind": "group", "node_id": mine, "role": "operator"}),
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

    // Inside the branch it works.
    let r = op
        .post(
            "/api/v1/sensors",
            json!({"device_id": my_dev, "kind": "business_process", "name": "Service", "params": process(&[&my_sensor])}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let own = id(&r.json);
    // A sensor outside it is answered exactly as one that does not exist.
    let r = op
        .post(
            "/api/v1/sensors",
            json!({"device_id": my_dev, "kind": "business_process", "name": "Spy", "params": process(&[&secret])}),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    assert!(
        !r.text.contains("Payroll") && !r.text.contains("other-1"),
        "{}",
        r.text
    );
    // Nor can an existing sensor be edited to read it.
    let v = op.get(&format!("/api/v1/sensors/{own}")).await;
    let r = op
        .patch(
            &format!("/api/v1/sensors/{own}"),
            json!({"version": v.json["sensor"]["version"], "params": process(&[&my_sensor, &secret])}),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    Ok(())
}
