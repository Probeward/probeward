//! An open event stream follows every change of its user's access: nothing about a node the
//! user can no longer see arrives once the change is committed, and events about what they still
//! see keep coming.

use crate::common::{App, Client, R, USER_PASSWORD};
use crate::expect;
use crate::sse::Events;
use axum::http::StatusCode;
use probeward_model::{DeviceId, GroupId, SensorId};
use probeward_server::dto::SensorStatusDto;
use probeward_server::events::ServerEvent;
use serde_json::{Value, json};
use std::time::Duration;

fn id(v: &Value) -> String {
    v["id"].as_str().unwrap_or_default().to_owned()
}

async fn post_ok(c: &mut Client, path: &str, body: Value) -> Value {
    let r = c.post(path, body).await;
    assert!(r.status.is_success(), "{path}: {} {}", r.status, r.text);
    r.json
}

/// Two branches with a device and a sensor each, a third device in the first branch, and a user
/// with a viewer grant on the first branch and one on a device in the second.
struct World {
    app: App,
    admin: Client,
    user_id: String,
    user: Client,
    grant_a: String,
    a: String,
    b: String,
    /// In branch A; it is moved out in one test.
    leaving: String,
    leaving_sensor: String,
    /// In branch A; stays visible while the grant on A lasts.
    staying_sensor: String,
    /// In branch B, granted on its own; stays visible when the grant on A goes.
    kept_sensor: String,
}

async fn device(admin: &mut Client, group: &str, name: &str, address: &str) -> String {
    let body = json!({"parent": {"type": "group", "id": group}, "name": name, "address": address});
    id(&post_ok(admin, "/api/v1/devices", body).await)
}

async fn sensor(admin: &mut Client, device: &str) -> String {
    let body = json!({"device_id": device, "kind": "ping", "name": "Ping"});
    id(&post_ok(admin, "/api/v1/sensors", body).await)
}

async fn world() -> World {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let probe = app.local_probe().await;
    let a = id(&post_ok(
        &mut admin,
        "/api/v1/groups",
        json!({"parent": probe, "name": "Branch"}),
    )
    .await);
    let b = id(&post_ok(
        &mut admin,
        "/api/v1/groups",
        json!({"parent": probe, "name": "Head office"}),
    )
    .await);
    let leaving = device(&mut admin, &a, "leaving", "192.0.2.21").await;
    let staying = device(&mut admin, &a, "staying", "192.0.2.22").await;
    let kept = device(&mut admin, &b, "kept", "198.51.100.23").await;
    let leaving_sensor = sensor(&mut admin, &leaving).await;
    let staying_sensor = sensor(&mut admin, &staying).await;
    let kept_sensor = sensor(&mut admin, &kept).await;
    let u = post_ok(
        &mut admin,
        "/api/v1/users",
        json!({"username": "sasha", "password": USER_PASSWORD}),
    )
    .await;
    let user_id = id(&u);
    let grant = |node_kind: &str, node: &str| json!({"user_id": user_id, "node_kind": node_kind, "node_id": node, "role": "viewer"});
    let grant_a = id(&post_ok(&mut admin, "/api/v1/grants", grant("group", &a)).await);
    post_ok(&mut admin, "/api/v1/grants", grant("device", &kept)).await;
    let mut user = app.client();
    expect!(
        user.post(
            "/api/v1/auth/login",
            json!({"username": "sasha", "password": USER_PASSWORD})
        )
        .await,
        StatusCode::OK
    );
    World {
        app,
        admin,
        user_id,
        user,
        grant_a,
        a,
        b,
        leaving,
        leaving_sensor,
        staying_sensor,
        kept_sensor,
    }
}

async fn open(c: &Client) -> Events {
    let resp = c.raw_get("/api/v1/events").await;
    assert_eq!(resp.status(), StatusCode::OK);
    Events::new(resp.into_body())
}

fn status(app: &App, sensor: &str) -> ServerEvent {
    let sid = SensorId(sensor.parse().unwrap_or_default());
    ServerEvent::SensorStatusChanged {
        sensor_id: sid.0,
        status: SensorStatusDto::from(&probeward_store::SensorStatus::unknown(
            sid,
            "scripted",
            app.state.now(),
        )),
    }
}

/// The next event about a sensor, skipping the announcements of the change itself.
async fn next_sensor(ev: &mut Events) -> Option<String> {
    loop {
        let (name, data) = ev.next().await?;
        if name == "sensor_status_changed" {
            return Some(data["sensor_id"].as_str().unwrap_or_default().to_owned());
        }
    }
}

/// Before any change, both of the user's branches reach the stream.
async fn both_arrive(w: &World, ev: &mut Events) {
    for s in [&w.leaving_sensor, &w.kept_sensor] {
        w.app.state.events.publish(status(&w.app, s));
        assert_eq!(next_sensor(ev).await.as_deref(), Some(s.as_str()));
    }
}

async fn version(c: &mut Client, path: &str, key: &str) -> Value {
    let r = expect!(c.get(path).await, StatusCode::OK);
    r.json[key]["version"].clone()
}

#[tokio::test]
async fn a_removed_grant_stops_the_events_of_its_branch_at_once() -> R {
    let mut w = world().await;
    let mut ev = open(&w.user).await;
    both_arrive(&w, &mut ev).await;

    let r = w
        .admin
        .delete(&format!("/api/v1/grants/{}", w.grant_a))
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
    let bus = &w.app.state.events;
    bus.publish(status(&w.app, &w.leaving_sensor));
    bus.publish(status(&w.app, &w.staying_sensor));
    bus.publish(status(&w.app, &w.kept_sensor));
    assert_eq!(next_sensor(&mut ev).await, Some(w.kept_sensor.clone()));
    Ok(())
}

#[tokio::test]
async fn a_device_moved_out_of_the_branch_stops_its_events_at_once() -> R {
    let mut w = world().await;
    let mut ev = open(&w.user).await;
    both_arrive(&w, &mut ev).await;

    let v = version(
        &mut w.admin,
        &format!("/api/v1/devices/{}", w.leaving),
        "device",
    )
    .await;
    let r = w
        .admin
        .post(
            &format!("/api/v1/devices/{}/move", w.leaving),
            json!({"version": v, "parent": {"type": "group", "id": w.b}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let bus = &w.app.state.events;
    bus.publish(status(&w.app, &w.leaving_sensor));
    bus.publish(status(&w.app, &w.staying_sensor));
    assert_eq!(next_sensor(&mut ev).await, Some(w.staying_sensor.clone()));
    // Still a grant on branch A: moved back, its events come again.
    let v = version(
        &mut w.admin,
        &format!("/api/v1/devices/{}", w.leaving),
        "device",
    )
    .await;
    let r = w
        .admin
        .post(
            &format!("/api/v1/devices/{}/move", w.leaving),
            json!({"version": v, "parent": {"type": "group", "id": w.a}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    bus.publish(status(&w.app, &w.leaving_sensor));
    assert_eq!(next_sensor(&mut ev).await, Some(w.leaving_sensor.clone()));
    Ok(())
}

#[tokio::test]
async fn disabling_the_user_ends_the_stream_before_another_event() -> R {
    let mut w = world().await;
    let mut ev = open(&w.user).await;
    both_arrive(&w, &mut ev).await;
    // A second stream of an administrator keeps getting everything.
    let mut admin_ev = open(&w.admin).await;

    let u = expect!(
        w.admin.get(&format!("/api/v1/users/{}", w.user_id)).await,
        StatusCode::OK
    );
    let v = u.json["version"].clone();
    let r = w
        .admin
        .patch(
            &format!("/api/v1/users/{}", w.user_id),
            json!({"version": v, "disabled": true}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    w.app.state.events.publish(status(&w.app, &w.kept_sensor));
    assert_eq!(next_sensor(&mut ev).await, None, "the stream must end");
    assert_eq!(
        next_sensor(&mut admin_ev).await,
        Some(w.kept_sensor.clone())
    );
    Ok(())
}

#[tokio::test]
async fn an_ended_session_ends_its_stream_before_another_event() -> R {
    let mut w = world().await;
    let mut ev = open(&w.user).await;
    both_arrive(&w, &mut ev).await;
    // The same user signed in elsewhere keeps their stream.
    let mut other = w.app.client();
    expect!(
        other
            .post(
                "/api/v1/auth/login",
                json!({"username": "sasha", "password": USER_PASSWORD})
            )
            .await,
        StatusCode::OK
    );
    let mut other_ev = open(&other).await;

    expect!(
        w.user.post("/api/v1/auth/logout", json!({})).await,
        StatusCode::OK
    );
    w.app.state.events.publish(status(&w.app, &w.kept_sensor));
    assert_eq!(next_sensor(&mut ev).await, None, "the stream must end");
    assert_eq!(
        next_sensor(&mut other_ev).await,
        Some(w.kept_sensor.clone())
    );
    Ok(())
}

#[tokio::test]
async fn a_token_never_holds_a_stream_and_a_revoked_one_does_nothing() -> R {
    let mut w = world().await;
    let t = post_ok(
        &mut w.user,
        "/api/v1/tokens",
        json!({"name": "script", "role": "viewer"}),
    )
    .await;
    let mut bearer = w.app.client();
    bearer.bearer = Some(t["secret"].as_str().unwrap_or_default().to_owned());
    bearer.csrf = false;
    // Streams belong to sessions: there is nothing open for a revocation to leave behind.
    expect!(bearer.get("/api/v1/events").await, StatusCode::FORBIDDEN);
    expect!(
        bearer
            .get(&format!("/api/v1/sensors/{}", w.kept_sensor))
            .await,
        StatusCode::OK
    );
    let r = w.user.delete(&format!("/api/v1/tokens/{}", id(&t))).await;
    assert!(r.status.is_success(), "{}", r.text);
    expect!(
        bearer
            .get(&format!("/api/v1/sensors/{}", w.kept_sensor))
            .await,
        StatusCode::UNAUTHORIZED
    );
    // Any bearer is turned away from the stream before it is looked at.
    expect!(bearer.get("/api/v1/events").await, StatusCode::FORBIDDEN);
    Ok(())
}

/// The window between a change's commit and its announcement: an event judged in it would see
/// the old access. The stream waits instead, and judges it against the new one.
#[tokio::test]
async fn an_event_published_between_commit_and_announcement_is_judged_afterwards() -> R {
    let mut w = world().await;
    let mut ev = open(&w.user).await;
    both_arrive(&w, &mut ev).await;

    let change = probeward_server::api::access_change(&w.app.state).await;
    let v = version(
        &mut w.admin,
        &format!("/api/v1/devices/{}", w.leaving),
        "device",
    )
    .await;
    w.app
        .state
        .store
        .tree()
        .move_device(
            DeviceId(w.leaving.parse().unwrap_or_default()),
            v.as_i64().unwrap_or_default(),
            probeward_store::ParentRef::Group(GroupId(w.b.parse().unwrap_or_default())),
        )
        .await?;
    // Committed, not yet announced. The event about the moved device is read now.
    w.app
        .state
        .events
        .publish(status(&w.app, &w.leaving_sensor));
    let reader = tokio::spawn(async move { (next_sensor(&mut ev).await, ev) });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !reader.is_finished(),
        "an event was judged against the old access"
    );
    probeward_server::api::publish_tree_changed(&w.app.state).await;
    drop(change);
    w.app
        .state
        .events
        .publish(status(&w.app, &w.staying_sensor));
    let (got, _) = reader.await?;
    assert_eq!(got, Some(w.staying_sensor.clone()));
    Ok(())
}
