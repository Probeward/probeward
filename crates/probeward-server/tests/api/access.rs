//! Tree-scoped grants: inheritance, moves (also under an open event stream), what a branch
//! user can and cannot learn about the rest of the tree, scoped tokens and the last-admin rule.

use crate::common::{ADMIN_PASSWORD, App, Client, R, USER_PASSWORD};
use crate::expect;
use crate::sse::Events;
use axum::http::StatusCode;
use probeward_model::{IncidentId, SensorId};
use probeward_server::events::ServerEvent;
use probeward_store::{Actor, IncidentSubject, NewIncident, NewTimelineEntry, TimelineKind};
use serde_json::{Value, json};

fn id(v: &Value) -> String {
    v["id"].as_str().unwrap_or_default().to_owned()
}

fn ver(v: &Value) -> Value {
    if v["version"].is_i64() {
        return v["version"].clone();
    }
    v.as_object()
        .and_then(|o| o.values().find(|x| x["version"].is_i64()))
        .map(|x| x["version"].clone())
        .unwrap_or(Value::Null)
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

/// A user without a global role, logged in.
async fn branch_user(app: &App, admin: &mut Client, name: &str) -> (String, Client) {
    let u = post_ok(
        admin,
        "/api/v1/users",
        json!({"username": name, "password": USER_PASSWORD}),
    )
    .await;
    let mut c = app.client();
    expect!(
        c.post(
            "/api/v1/auth/login",
            json!({"username": name, "password": USER_PASSWORD})
        )
        .await,
        StatusCode::OK
    );
    (id(&u), c)
}

async fn grant(admin: &mut Client, user: &str, kind: &str, node: &str, role: &str) -> String {
    id(&post_ok(
        admin,
        "/api/v1/grants",
        json!({"user_id": user, "node_kind": kind, "node_id": node, "role": role}),
    )
    .await)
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

async fn sensor(admin: &mut Client, device: &str, name: &str) -> String {
    id(&post_ok(
        admin,
        "/api/v1/sensors",
        json!({"device_id": device, "kind": "ping", "name": name}),
    )
    .await)
}

async fn move_to(admin: &mut Client, what: &str, node: &str, parent_group: &str) {
    let cur = admin.get(&format!("/api/v1/{what}s/{node}")).await;
    let r = admin
        .post(
            &format!("/api/v1/{what}s/{node}/move"),
            json!({"version": ver(&cur.json), "parent": {"type": "group", "id": parent_group}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
}

#[tokio::test]
async fn grants_are_inherited_and_moves_carry_access_with_them() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let probe = app.local_probe().await;
    let a = group(&mut admin, probe.clone(), "Granted").await;
    let a1 = group(
        &mut admin,
        json!({"type": "group", "id": a}),
        "Granted child",
    )
    .await;
    let b = group(&mut admin, probe.clone(), "Elsewhere").await;
    let d = device(&mut admin, &a1, "deep-device", "192.0.2.10").await;
    let s = sensor(&mut admin, &d, "deep-sensor").await;
    let e = device(&mut admin, &b, "other-device", "192.0.2.11").await;
    let (vid, mut v) = branch_user(&app, &mut admin, "vera").await;
    grant(&mut admin, &vid, "group", &a, "viewer").await;

    // Two levels down from the grant: visible, readable, not changeable.
    expect!(v.get(&format!("/api/v1/devices/{d}")).await, StatusCode::OK);
    expect!(
        v.get(&format!("/api/v1/sensors/{s}/series")).await,
        StatusCode::OK
    );
    let r = v
        .patch(
            &format!("/api/v1/devices/{d}"),
            json!({"version": 1, "name": "x"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    // A sibling branch does not exist for her.
    expect!(
        v.get(&format!("/api/v1/devices/{e}")).await,
        StatusCode::NOT_FOUND
    );
    let missing = v
        .get(&format!("/api/v1/devices/{}", uuid::Uuid::from_u128(77)))
        .await;
    let hidden = v.get(&format!("/api/v1/devices/{e}")).await;
    assert_eq!(missing.status, hidden.status);
    assert_eq!(
        missing.json["error"]["code"], hidden.json["error"]["code"],
        "a hidden device answers like a missing one"
    );
    let tree = expect!(v.get("/api/v1/tree").await, StatusCode::OK);
    assert!(tree.text.contains("deep-sensor"));
    assert!(!tree.text.contains("other-device"));
    assert!(!tree.text.contains("Elsewhere"));

    // The device moves out of the branch: gone for her, with its sensor.
    move_to(&mut admin, "device", &d, &b).await;
    expect!(
        v.get(&format!("/api/v1/devices/{d}")).await,
        StatusCode::NOT_FOUND
    );
    expect!(
        v.get(&format!("/api/v1/sensors/{s}/series")).await,
        StatusCode::NOT_FOUND
    );
    let tree = expect!(v.get("/api/v1/tree").await, StatusCode::OK);
    assert!(!tree.text.contains("deep-sensor"));

    // A group moves in: everything below it comes with it.
    move_to(&mut admin, "group", &b, &a).await;
    expect!(v.get(&format!("/api/v1/devices/{d}")).await, StatusCode::OK);
    expect!(v.get(&format!("/api/v1/devices/{e}")).await, StatusCode::OK);

    // A higher grant further down adds to what is inherited; nothing takes it away.
    grant(&mut admin, &vid, "device", &e, "operator").await;
    let r = v
        .post(&format!("/api/v1/sensors/{s}/scan-now"), json!({}))
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    let es = sensor(&mut admin, &e, "other-sensor").await;
    let r = v
        .post(&format!("/api/v1/sensors/{es}/scan-now"), json!({}))
        .await;
    assert_ne!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    assert_ne!(r.status, StatusCode::NOT_FOUND, "{}", r.text);
    Ok(())
}

/// The next event that is not a tree change (moves publish several).
async fn next_event(ev: &mut Events) -> (String, Value) {
    loop {
        let Some((name, data)) = ev.next().await else {
            panic!("the stream ended");
        };
        if name != "tree_changed" {
            return (name, data);
        }
    }
}

fn progress(job: &str) -> ServerEvent {
    ServerEvent::DiscoveryProgress {
        job_id: job.parse().unwrap_or_default(),
        status: "running".into(),
        addresses_total: 4,
        addresses_scanned: 1,
        addresses_responded: 0,
    }
}

#[tokio::test]
async fn an_open_event_stream_follows_moves_and_grant_changes() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let probe = app.local_probe().await;
    let a = group(&mut admin, probe.clone(), "Granted").await;
    let b = group(&mut admin, probe.clone(), "Elsewhere").await;
    let x = group(&mut admin, json!({"type": "group", "id": b}), "Wanderer").await;
    let p = probe["id"].as_str().unwrap_or_default().to_owned();
    let job = |g: &str| json!({"probe_id": p, "target_group_id": g, "ranges": ["192.0.2.64/30"]});
    let job_a = id(&post_ok(&mut admin, "/api/v1/discovery/jobs", job(&a)).await);
    let job_x = id(&post_ok(&mut admin, "/api/v1/discovery/jobs", job(&x)).await);
    let (vid, v) = branch_user(&app, &mut admin, "vera").await;
    let (other, _) = branch_user(&app, &mut admin, "otto").await;
    let g = grant(&mut admin, &vid, "group", &a, "viewer").await;

    let resp = v.raw_get("/api/v1/events").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let mut ev = Events::new(resp.into_body());
    let bus = &app.state.events;

    // Outside the branch: not sent. The next visible event is.
    bus.publish(progress(&job_x));
    bus.publish(progress(&job_a));
    let (name, data) = next_event(&mut ev).await;
    assert_eq!(name, "discovery_progress");
    assert_eq!(data["job_id"], job_a.as_str());

    // Somebody else's grants change: not her business.
    grant(&mut admin, &other, "group", &b, "viewer").await;
    bus.publish(ServerEvent::SettingsChanged);
    let (name, _) = next_event(&mut ev).await;
    assert_eq!(name, "settings_changed");

    // The group moves into her branch while the stream is open: its events now reach her.
    move_to(&mut admin, "group", &x, &a).await;
    bus.publish(progress(&job_x));
    let (name, data) = next_event(&mut ev).await;
    assert_eq!(name, "discovery_progress");
    assert_eq!(data["job_id"], job_x.as_str());

    // And out again: they stop at once.
    move_to(&mut admin, "group", &x, &b).await;
    bus.publish(progress(&job_x));
    bus.publish(progress(&job_a));
    let (_, data) = next_event(&mut ev).await;
    assert_eq!(data["job_id"], job_a.as_str());

    // Her grant is withdrawn: she is told, and nothing about the branch follows.
    let r = admin.delete(&format!("/api/v1/grants/{g}")).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
    let (name, data) = next_event(&mut ev).await;
    assert_eq!(name, "access_changed");
    assert_eq!(data["user_id"], vid.as_str());
    bus.publish(progress(&job_a));
    bus.publish(ServerEvent::SettingsChanged);
    let (name, _) = next_event(&mut ev).await;
    assert_eq!(name, "settings_changed");
    Ok(())
}

#[tokio::test]
async fn a_branch_user_learns_nothing_about_the_rest_of_the_tree() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let probe = app.local_probe().await;
    let a = group(&mut admin, probe.clone(), "Granted").await;
    let b = group(&mut admin, probe.clone(), "secret-group").await;
    let da = device(&mut admin, &a, "app-server", "192.0.2.10").await;
    let db = device(&mut admin, &b, "secret-switch", "192.0.2.1").await;
    let sa = sensor(&mut admin, &da, "app-ping").await;
    let sb = sensor(&mut admin, &db, "secret-uplink").await;
    // A dependency across the boundary: the visible device waits on a hidden switch.
    post_ok(
        &mut admin,
        "/api/v1/dependencies",
        json!({"dependent": {"type": "device", "id": da}, "health_check": sb}),
    )
    .await;
    // A credential used only outside, and one inherited inside.
    let cred = |name: &str| json!({"name": name, "credential": {"kind": "snmp_v2c", "community": "leak-test-community"}});
    let c_out = id(&post_ok(&mut admin, "/api/v1/credentials", cred("secret-cred")).await);
    let c_in = id(&post_ok(&mut admin, "/api/v1/credentials", cred("shared-cred")).await);
    for (node, c) in [(&b, &c_out), (&a, &c_in)] {
        let g = admin.get(&format!("/api/v1/groups/{node}")).await;
        expect!(
            admin
                .patch(
                    &format!("/api/v1/nodes/group/{node}/settings"),
                    json!({"version": ver(&g.json), "settings": {"snmp_credential": c}})
                )
                .await,
            StatusCode::OK
        );
    }
    // The shared credential is also used outside; that use must not be counted for her.
    let gb = admin.get(&format!("/api/v1/devices/{db}")).await;
    expect!(
        admin
            .patch(
                &format!("/api/v1/nodes/device/{db}/settings"),
                json!({"version": ver(&gb.json), "settings": {"snmp_credential": c_in}})
            )
            .await,
        StatusCode::OK
    );
    // Incidents and timeline entries on both sides.
    let now = app.state.now();
    for (s, summary) in [(&sa, "app-ping down"), (&sb, "secret-uplink down")] {
        app.state
            .store
            .incidents()
            .open(&NewIncident {
                id: IncidentId::new(),
                subject: IncidentSubject::Sensor(SensorId(s.parse()?)),
                severity: "down".into(),
                summary: summary.into(),
                opened_at: now,
                simulated: false,
                facts: json!({}),
            })
            .await?;
    }
    let mut suppressed = NewTimelineEntry::new(
        now,
        TimelineKind::Suppression,
        "app-server / app-ping is failing but suppressed by secret-switch / secret-uplink: dependency secret-switch / secret-uplink is failing",
    );
    suppressed.sensor_id = Some(SensorId(sa.parse()?));
    suppressed.actor = Actor::System;
    suppressed.detail = json!({"type": "suppressed", "by": sb, "root": sb, "reason": "dependency secret-switch / secret-uplink is failing"});
    let mut outside =
        NewTimelineEntry::new(now, TimelineKind::StateChange, "secret-uplink: up → down");
    outside.sensor_id = Some(SensorId(sb.parse()?));
    let mut nowhere = NewTimelineEntry::new(now, TimelineKind::StateChange, "secret-removed-node");
    nowhere.actor = Actor::System;
    app.state
        .store
        .timeline()
        .append(&[suppressed, outside, nowhere])
        .await?;

    let (vid, mut v) = branch_user(&app, &mut admin, "vera").await;
    grant(&mut admin, &vid, "group", &a, "operator").await;

    let secrets = [
        "secret-group",
        "secret-switch",
        "secret-uplink",
        "secret-cred",
        "secret-removed-node",
        "192.0.2.1\"",
        &db,
        &sb,
        &c_out,
    ];
    let pages = [
        "/api/v1/tree",
        "/api/v1/probes",
        "/api/v1/incidents",
        "/api/v1/incidents?state=closed",
        "/api/v1/deliveries/attention",
        "/api/v1/timeline?limit=500",
        "/api/v1/credentials",
        "/api/v1/discovery/jobs",
        "/api/v1/maintenance-windows",
        "/api/v1/schedules",
        &format!("/api/v1/devices/{da}"),
        &format!("/api/v1/sensors/{sa}"),
        &format!("/api/v1/sensors/{sa}/series"),
        &format!("/api/v1/credentials/{c_in}"),
        &format!("/api/v1/credentials/{c_in}/usage"),
    ];
    for page in pages {
        let r = v.get(page).await;
        assert_eq!(r.status, StatusCode::OK, "{page}: {}", r.text);
        for s in secrets {
            assert!(!r.text.contains(s), "{page} shows {s:?}: {}", r.text);
        }
    }

    // Counts are over what she sees.
    let inc = v.get("/api/v1/incidents").await;
    assert_eq!(
        inc.json["items"].as_array().map(Vec::len),
        Some(1),
        "{}",
        inc.text
    );
    let creds = v.get("/api/v1/credentials").await;
    let list = creds.json.as_array().cloned().unwrap_or_default();
    assert_eq!(list.len(), 1, "{}", creds.text);
    assert_eq!(list[0]["in_use"], 1, "only the use she can see is counted");
    // The hidden health check is named as such, without an id.
    let dev = v.get(&format!("/api/v1/devices/{da}")).await;
    assert!(dev.text.contains("a device you cannot see"), "{}", dev.text);
    let tl = v.get("/api/v1/timeline?limit=500").await;
    assert!(
        tl.text
            .contains("is failing but suppressed by a device you cannot see"),
        "{}",
        tl.text
    );

    // Global pages are refused outright; hidden objects answer like missing ones.
    for page in [
        "/api/v1/audit",
        "/api/v1/settings",
        "/api/v1/system/status",
        "/api/v1/users",
    ] {
        assert_eq!(v.get(page).await.status, StatusCode::FORBIDDEN, "{page}");
    }
    for page in [
        format!("/api/v1/devices/{db}"),
        format!("/api/v1/sensors/{sb}/series"),
        format!("/api/v1/credentials/{c_out}"),
        format!("/api/v1/timeline?node_type=device&node_id={db}"),
        format!("/api/v1/incidents?node_type=group&node_id={b}"),
    ] {
        let r = v.get(&page).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{page}: {}", r.text);
    }
    // She cannot point a dependency at the hidden switch either.
    let r = v
        .post(
            "/api/v1/dependencies",
            json!({"dependent": {"type": "sensor", "id": sa}, "health_check": sb}),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text);
    Ok(())
}

#[tokio::test]
async fn credentials_stay_on_their_targets() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let probe = app.local_probe().await;
    let a = group(&mut admin, probe.clone(), "Granted").await;
    let ranged = id(&post_ok(
        &mut admin,
        "/api/v1/credentials",
        json!({"name": "lab ssh", "credential": {"kind": "ssh_password", "username": "probe", "password": "range-test-password"},
               "allowed_ranges": ["192.0.2.0/24"]}),
    )
    .await);
    let g = admin.get(&format!("/api/v1/groups/{a}")).await;
    expect!(
        admin
            .patch(
                &format!("/api/v1/nodes/group/{a}/settings"),
                json!({"version": ver(&g.json), "settings": {"ssh_credential": ranged}})
            )
            .await,
        StatusCode::OK
    );
    let (uid, mut op) = branch_user(&app, &mut admin, "oscar").await;
    grant(&mut admin, &uid, "group", &a, "operator").await;

    // Inside the ranges: fine.
    let parent = json!({"type": "group", "id": a});
    let r = op
        .post(
            "/api/v1/devices",
            json!({"parent": parent, "name": "lab-1", "address": "192.0.2.20"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let dev = id(&r.json);
    // Outside them: refused, naming the credential and never its value.
    let r = op
        .post(
            "/api/v1/devices",
            json!({"parent": parent, "name": "mine", "address": "203.0.113.5"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    assert_eq!(r.code(), "credential_out_of_range");
    assert!(r.text.contains("lab ssh"));
    assert!(!r.text.contains("range-test-password"));
    // Re-addressing an existing device is the same change.
    let d = op.get(&format!("/api/v1/devices/{dev}")).await;
    let r = op
        .patch(
            &format!("/api/v1/devices/{dev}"),
            json!({"version": ver(&d.json), "address": "203.0.113.5"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    // Operators never set credential fields themselves.
    let r = op
        .patch(
            &format!("/api/v1/nodes/device/{dev}/settings"),
            json!({"version": ver(&d.json), "settings": {"ssh_credential": ranged}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    // Discovery with the credential only over addresses it covers.
    let p = probe["id"].as_str().unwrap_or_default();
    let r = op
        .post(
            "/api/v1/discovery/jobs",
            json!({"probe_id": p, "target_group_id": a, "ranges": ["198.51.100.0/30"], "credential_ids": [ranged]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    let r = op
        .post(
            "/api/v1/discovery/jobs",
            json!({"probe_id": p, "target_group_id": a, "ranges": ["192.0.2.64/30"], "credential_ids": [ranged]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    // An administrator is not limited by the ranges when placing devices.
    let r = admin
        .post(
            "/api/v1/devices",
            json!({"parent": parent, "name": "admin-placed", "address": "203.0.113.6"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    Ok(())
}

/// Sensors put the host name into the URL and connect to the stored address. A host name that
/// is an address in any spelling, or carries user information, would send an inherited
/// credential to a place the ranges never checked, so it is refused as a field error.
#[tokio::test]
async fn a_host_name_cannot_aim_a_credential_off_its_target() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let probe = app.local_probe().await;
    let a = group(&mut admin, probe.clone(), "Granted").await;
    let ranged = id(&post_ok(
        &mut admin,
        "/api/v1/credentials",
        json!({"name": "lab api", "credential": {"kind": "secret", "value": "host-name-test-secret"},
               "allowed_ranges": ["192.0.2.0/24"]}),
    )
    .await);
    let g = admin.get(&format!("/api/v1/groups/{a}")).await;
    expect!(
        admin
            .patch(
                &format!("/api/v1/nodes/group/{a}/settings"),
                json!({"version": ver(&g.json), "settings": {"secret_credential": ranged}})
            )
            .await,
        StatusCode::OK
    );
    let (uid, mut op) = branch_user(&app, &mut admin, "oscar").await;
    grant(&mut admin, &uid, "group", &a, "operator").await;
    let parent = json!({"type": "group", "id": a});
    let r = op
        .post(
            "/api/v1/devices",
            json!({"parent": parent, "name": "lab-1", "address": "192.0.2.20", "hostname": "lab-1.example.org"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let dev = id(&r.json);

    let bad = [
        "203.0.113.66",
        "x@203.0.113.66",
        "user:pw@203.0.113.66",
        "3405803842",
        "0xcb007142",
        "203.0.113.066",
        "2001:db8::66",
        "[2001:db8::66]",
        "lab-1.example.org:8443",
        "lab-1.example.org/x",
        "lab 1.example.org",
    ];
    for h in bad {
        let d = op.get(&format!("/api/v1/devices/{dev}")).await;
        let r = op
            .patch(
                &format!("/api/v1/devices/{dev}"),
                json!({"version": ver(&d.json), "hostname": h}),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{h}: {}", r.text);
        assert_eq!(r.json["error"]["fields"][0]["field"], "hostname", "{h}");
        assert!(!r.text.contains("host-name-test-secret"));
        let r = op
            .post(
                "/api/v1/devices",
                json!({"parent": parent, "name": "other", "address": "192.0.2.21", "hostname": h}),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{h}: {}", r.text);
        assert_eq!(r.json["error"]["fields"][0]["field"], "hostname", "{h}");
    }
    let d = op.get(&format!("/api/v1/devices/{dev}")).await;
    assert_eq!(d.json["device"]["hostname"], "lab-1.example.org");

    // A plain name is still fine, surrounding blanks are dropped and a blank one clears it.
    let r = op
        .patch(
            &format!("/api/v1/devices/{dev}"),
            json!({"version": ver(&d.json), "hostname": " lab-2.example.org "}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json["hostname"], "lab-2.example.org");
    let r = op
        .patch(
            &format!("/api/v1/devices/{dev}"),
            json!({"version": ver(&r.json), "hostname": ""}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.json["hostname"].is_null(), "{}", r.text);
    Ok(())
}

#[tokio::test]
async fn scoped_tokens_stay_within_their_owners_current_rights() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let probe = app.local_probe().await;
    let a = group(&mut admin, probe.clone(), "Granted").await;
    let b = group(&mut admin, probe.clone(), "Elsewhere").await;
    let d = device(&mut admin, &a, "inside", "192.0.2.10").await;
    let s = sensor(&mut admin, &d, "inside-ping").await;
    let (uid, mut op) = branch_user(&app, &mut admin, "oscar").await;
    let g = grant(&mut admin, &uid, "group", &a, "operator").await;

    // Not more than she has: a role above hers, a node she cannot see, actions she lacks.
    let r = op
        .post(
            "/api/v1/tokens",
            json!({"name": "too much", "role": "admin", "scope": {"kind": "group", "id": a}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    let r = op
        .post(
            "/api/v1/tokens",
            json!({"name": "elsewhere", "role": "viewer", "scope": {"kind": "group", "id": b}}),
        )
        .await;
    // Answered like a group that does not exist.
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    let missing = op
        .post(
            "/api/v1/tokens",
            json!({"name": "nowhere", "role": "viewer", "scope": {"kind": "group", "id": uuid::Uuid::from_u128(9)}}),
        )
        .await;
    assert_eq!(
        r.text.replace(&b, "ID"),
        missing
            .text
            .replace(&uuid::Uuid::from_u128(9).to_string(), "ID")
    );
    let r = op
        .post(
            "/api/v1/tokens",
            json!({"name": "manage", "role": "operator", "actions": ["manage"]}),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);

    let t = post_ok(
        &mut op,
        "/api/v1/tokens",
        json!({"name": "scanner", "role": "operator", "scope": {"kind": "device", "id": d}, "actions": ["read", "control"]}),
    )
    .await;
    assert_eq!(t["scope"]["kind"], "device");
    assert!(!t.to_string().contains("pwt_") || t["secret"].is_string());
    let mut tok = app.client();
    tok.bearer = Some(t["secret"].as_str().unwrap_or_default().to_owned());
    let scan = format!("/api/v1/sensors/{s}/scan-now");
    let r = tok.post(&scan, json!({})).await;
    assert!(
        r.status != StatusCode::FORBIDDEN && r.status != StatusCode::NOT_FOUND,
        "{}",
        r.text
    );
    // Configure was not given to the token.
    let r = tok
        .patch(
            &format!("/api/v1/sensors/{s}"),
            json!({"version": 1, "name": "x"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    // The group above the token's device is out of its scope.
    assert_eq!(
        tok.get(&format!("/api/v1/groups/{a}")).await.status,
        StatusCode::NOT_FOUND
    );

    // Her grant drops to viewer: the token loses control on its next use.
    expect!(
        admin.delete(&format!("/api/v1/grants/{g}")).await,
        StatusCode::NO_CONTENT
    );
    let g = grant(&mut admin, &uid, "group", &a, "viewer").await;
    assert_eq!(
        tok.post(&scan, json!({})).await.status,
        StatusCode::FORBIDDEN
    );
    // And with no grant at all it reaches nothing.
    expect!(
        admin.delete(&format!("/api/v1/grants/{g}")).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        tok.get(&format!("/api/v1/sensors/{s}")).await.status,
        StatusCode::NOT_FOUND
    );
    // The device is deleted: the token is shown as acting nowhere, and still does nothing.
    let dd = admin.get(&format!("/api/v1/devices/{d}")).await;
    expect!(
        admin
            .delete(&format!(
                "/api/v1/nodes/device/{d}?version={}",
                ver(&dd.json)
            ))
            .await,
        StatusCode::OK
    );
    let list = expect!(op.get("/api/v1/tokens").await, StatusCode::OK);
    assert!(list.text.contains("\"gone\""), "{}", list.text);
    Ok(())
}

#[tokio::test]
async fn the_last_administrator_cannot_be_locked_out() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let me = expect!(admin.get("/api/v1/auth/session").await, StatusCode::OK);
    let admin_id = me.json["user"]["id"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let oidc = |require: bool| {
        json!({"enabled": true, "issuer": "https://sso.example.org/realms/ops", "client_id": "probeward",
               "client_secret": "not-a-real-secret", "require_oidc": require})
    };

    // The only admin is not break-glass: requiring single sign-on would lock everyone out.
    let r = admin.put("/api/v1/settings/oidc", oidc(true)).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
    assert_eq!(r.code(), "last_admin");
    // Demoting or disabling the last admin is refused as before.
    let u = admin.get(&format!("/api/v1/users/{admin_id}")).await;
    for change in [
        json!({"role": "operator"}),
        json!({"role": null}),
        json!({"disabled": true}),
    ] {
        let mut body = change.clone();
        body["version"] = ver(&u.json);
        let r = admin
            .patch(&format!("/api/v1/users/{admin_id}"), body)
            .await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{change}: {}", r.text);
    }

    // Marked break-glass, the admin keeps the password login while it is required.
    let r = admin
        .patch(
            &format!("/api/v1/users/{admin_id}"),
            json!({"version": ver(&u.json), "break_glass": true}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let u = r.json;
    let r = admin.put("/api/v1/settings/oidc", oidc(true)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(!r.text.contains("not-a-real-secret"));
    let mut again = app.client();
    let r = again
        .post(
            "/api/v1/auth/login",
            json!({"username": "admin", "password": ADMIN_PASSWORD}),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    // Taking break-glass away from the last one is refused while it is required.
    let r = admin
        .patch(
            &format!("/api/v1/users/{admin_id}"),
            json!({"version": ver(&u), "break_glass": false}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT, "{}", r.text);
    // Other local users cannot use their passwords any more.
    let r = admin
        .post(
            "/api/v1/users",
            json!({"username": "olive", "password": USER_PASSWORD, "role": "operator"}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let r = app
        .client()
        .post(
            "/api/v1/auth/login",
            json!({"username": "olive", "password": USER_PASSWORD}),
        )
        .await;
    // The same answer as a wrong password, so the account's state is not given away.
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text);
    Ok(())
}
