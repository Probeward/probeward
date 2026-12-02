//! The plan an import shows, and what applying it does: create, change, move, rename, remove
//! with and without prune; history kept across a move and a rename; a stale plan refused; all
//! or nothing; files written by hand; clones; permissions that hold whatever the route allows.

use crate::common::{App, R};
use crate::config_files::{admin, apply_of, export_all, plan_of, provide_credentials, rich};
use chrono::Utc;
use probeward_model::{ChannelValue, Health, NodeSettings, SensorId};
use probeward_server::configfiles::doc::Layout;
use probeward_server::configfiles::import::{Importer, Options, Under};
use probeward_server::configfiles::layout::FileSet;
use probeward_server::configfiles::plan::{Action, Plan};
use probeward_server::configfiles::service::{self, ApplyResult, PlanResult};
use probeward_server::configfiles::yaml;
use probeward_store::metrics::{MetricsStore, Scan, ScanOutcome};
use probeward_store::{NewDevice, NewGroup, NewSensor, ParentRef};
use serde_json::{Value, json};

pub struct Small {
    pub group: probeward_model::GroupId,
    pub device: probeward_model::DeviceId,
    pub ping: SensorId,
    pub port: SensorId,
}

/// One group with one device and two sensors, and history for the first sensor.
pub async fn small(app: &App) -> Small {
    let tree = app.state.store.tree();
    let local = tree.local_probe().await.expect("q").expect("local");
    let mut g = NewGroup::new(ParentRef::Probe(local.id), "Edge");
    g.settings = NodeSettings {
        interval_secs: Some(30),
        ..NodeSettings::default()
    };
    let group = tree.create_group(&g).await.expect("group");
    let device = tree
        .create_device(&NewDevice::new(
            ParentRef::Group(group.id),
            "fw",
            "192.0.2.1".parse().expect("ip"),
        ))
        .await
        .expect("device");
    let ping = tree
        .create_sensor(&NewSensor::new(device.id, "ping", "Ping"))
        .await
        .expect("sensor");
    let mut p = NewSensor::new(device.id, "tcp_port", "Port");
    p.params = json!({"port": 22});
    let port = tree.create_sensor(&p).await.expect("sensor");
    let now = Utc::now();
    let scans: Vec<Scan> = (0..5)
        .map(|i| Scan {
            sensor_id: ping.id,
            ts: now - chrono::TimeDelta::minutes(i),
            outcome: ScanOutcome::Ok,
            health: Some(Health::Up),
            duration_ms: 3,
            channels: vec![ChannelValue {
                key: "rtt_ms".into(),
                value: Some(1.5),
            }],
        })
        .collect();
    app.state.metrics.insert(now, &scans).await.expect("scans");
    Small {
        group: group.id,
        device: device.id,
        ping: ping.id,
        port: port.id,
    }
}

pub fn doc(files: &FileSet) -> Value {
    yaml::parse(&files["probeward.yaml"], &yaml::YamlLimits::default())
        .expect("parse")
        .value
}

pub fn files_of(v: &Value) -> FileSet {
    let mut f = FileSet::new();
    f.insert(
        "probeward.yaml".into(),
        format!("# edited\n{}", yaml::emit(v)),
    );
    f
}

fn path_to(v: &Value, name: &str, out: &mut Vec<(&'static str, usize)>) -> bool {
    if v.get("name").and_then(Value::as_str) == Some(name) {
        return true;
    }
    for key in ["sites", "groups", "devices", "sensors"] {
        if let Some(Value::Array(a)) = v.get(key) {
            for (i, x) in a.iter().enumerate() {
                out.push((key, i));
                if path_to(x, name, out) {
                    return true;
                }
                out.pop();
            }
        }
    }
    false
}

/// The first object named `name` anywhere in the document.
pub fn find<'a>(v: &'a mut Value, name: &str) -> Option<&'a mut Value> {
    let mut path = Vec::new();
    if !path_to(v, name, &mut path) {
        return None;
    }
    let mut cur = v;
    for (key, i) in path {
        cur = &mut cur[key][i];
    }
    Some(cur)
}

fn kinds(plan: &Plan, action: Action) -> Vec<(String, String)> {
    plan.items
        .iter()
        .filter(|i| i.action == action)
        .map(|i| (i.kind.to_owned(), i.name.clone()))
        .collect()
}

async fn count_scans(app: &App, sensor: SensorId) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM scans WHERE sensor_id = $1")
        .bind(sensor.0)
        .fetch_one(app.db.pool())
        .await
        .expect("count")
}

#[tokio::test]
async fn the_plan_names_every_kind_of_change_field_by_field() -> R {
    let app = App::new().await;
    let s = small(&app).await;
    let files = export_all(&app, Layout::Single).await;
    let mut d = doc(&files);
    find(&mut d, "Edge").expect("g")["settings"]["interval_secs"] = json!(45);
    find(&mut d, "Ping").expect("s")["name"] = json!("Ping main");
    // Move the device into a new group and add a device without an id.
    let device = find(&mut d, "fw").expect("d").clone();
    let edge = find(&mut d, "Edge").expect("g");
    edge["devices"] = json!([]);
    edge["groups"] = json!([{"name": "Moved here", "devices": [device]}]);
    edge["devices"] = json!([{"name": "fresh", "address": "192.0.2.77", "sensors": [{"name": "Ping", "kind": "ping"}]}]);
    let files = files_of(&d);

    let plan = plan_of(&app, &files, &Options::default()).await;
    assert!(plan.applicable);
    let changed = plan.items.iter().find(|i| i.name == "Edge").expect("Edge");
    assert_eq!(changed.action, Action::Changed);
    assert_eq!(changed.changes.len(), 1, "{:?}", changed.changes);
    assert_eq!(changed.changes[0].field, "settings.interval_secs");
    assert_eq!(changed.changes[0].old, Some(json!(30)));
    assert_eq!(changed.changes[0].new, Some(json!(45)));
    let moved = kinds(&plan, Action::Moved);
    assert_eq!(
        moved,
        vec![("device".to_owned(), "fw".to_owned())],
        "{:#?}",
        plan.items
    );
    let renamed = plan
        .items
        .iter()
        .find(|i| i.action == Action::Renamed)
        .expect("rename");
    assert_eq!(
        (renamed.name.as_str(), renamed.renamed_from.as_deref()),
        ("Ping main", Some("Ping"))
    );
    let created: Vec<String> = kinds(&plan, Action::Created)
        .into_iter()
        .map(|(k, n)| format!("{k}:{n}"))
        .collect();
    assert!(
        created.contains(&"group:Moved here".to_owned()),
        "{created:?}"
    );
    assert!(
        created.contains(&"device:fresh".to_owned()) && created.contains(&"sensor:Ping".to_owned()),
        "{created:?}"
    );
    // Without prune nothing is removed; the sensor the files left out is only counted.
    assert!(kinds(&plan, Action::Removed).is_empty());
    assert_eq!(
        plan.left_alone.get("sensor"),
        None,
        "the port sensor travelled with the device: {:?}",
        plan.left_alone
    );

    // Apply, and look at what happened.
    match apply_of(&app, &files, &Options::default(), &plan.plan_id).await {
        ApplyResult::Applied(..) => {}
        other => panic!("{other:#?}"),
    }
    let tree = app.state.store.tree();
    assert_eq!(tree.sensor(s.ping).await?.name, "Ping main");
    assert_eq!(
        count_scans(&app, s.ping).await,
        5,
        "history stays with the renamed sensor"
    );
    let dev = tree.device(s.device).await?;
    assert_ne!(dev.group_id, Some(s.group), "the device moved");
    assert_eq!(tree.group(s.group).await?.settings.interval_secs, Some(45));
    let audit = app.audit_actions().await;
    assert!(audit.iter().any(|a| a == "config.import"), "{audit:?}");
    assert!(audit.iter().any(|a| a == "device.move"), "{audit:?}");
    assert!(audit.iter().any(|a| a == "sensor.update"), "{audit:?}");
    // Every entry of the import carries the import id.
    let with_id: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE after::text LIKE '%import_id%'")
            .fetch_one(app.db.pool())
            .await?;
    assert!(with_id >= 5, "{with_id}");
    Ok(())
}

#[tokio::test]
async fn prune_removes_only_below_the_root_and_says_what_history_goes() -> R {
    let app = App::new().await;
    let s = small(&app).await;
    let files = export_all(&app, Layout::Single).await;
    let mut d = doc(&files);
    // The files no longer mention the Ping sensor, which has history.
    let dev = find(&mut d, "fw").expect("d");
    dev["sensors"] = json!([dev["sensors"][1].clone()]);
    let files = files_of(&d);

    let keep = plan_of(&app, &files, &Options::default()).await;
    assert!(keep.items.is_empty(), "{:#?}", keep.items);
    assert_eq!(keep.left_alone.get("sensor"), Some(&1));

    let opts = Options {
        prune: true,
        ..Options::default()
    };
    let plan = plan_of(&app, &files, &opts).await;
    assert_eq!(
        kinds(&plan, Action::Removed),
        vec![("sensor".to_owned(), "Ping".to_owned())]
    );
    assert_eq!(plan.history_loss.sensors, 1);
    assert_eq!(plan.history_loss.scans, 5);
    match apply_of(&app, &files, &opts, &plan.plan_id).await {
        ApplyResult::Applied(_, stats) => assert_eq!(stats.scans_removed, 5),
        other => panic!("{other:#?}"),
    }
    assert!(app.state.store.tree().sensor(s.ping).await.is_err());
    assert_eq!(count_scans(&app, s.ping).await, 0);
    assert!(app.state.store.tree().sensor(s.port).await.is_ok());
    Ok(())
}

#[tokio::test]
async fn prune_stays_inside_the_imported_group() -> R {
    let app = App::new().await;
    small(&app).await;
    let tree = app.state.store.tree();
    let local = tree.local_probe().await?.expect("local");
    let other = tree
        .create_group(&NewGroup::new(ParentRef::Probe(local.id), "Elsewhere"))
        .await?;
    let edge = tree.group(small_group(&app).await).await?;
    let files = service::export_files(
        &app.state,
        probeward_server::configfiles::export::Target::Node(probeward_store::NodeRef::Group(
            edge.id,
        )),
        Layout::Single,
    )
    .await
    .expect("export");
    let mut d = doc(&files);
    let g = &mut d["groups"][0];
    g["devices"] = json!([]);
    let files = files_of(&d);
    let opts = Options {
        prune: true,
        ..Options::default()
    };
    let plan = plan_of(&app, &files, &opts).await;
    assert_eq!(
        kinds(&plan, Action::Removed),
        vec![
            ("device".to_owned(), "fw".to_owned()),
            ("sensor".to_owned(), "Ping".to_owned()),
            ("sensor".to_owned(), "Port".to_owned())
        ]
    );
    match apply_of(&app, &files, &opts, &plan.plan_id).await {
        ApplyResult::Applied(..) => {}
        other => panic!("{other:#?}"),
    }
    assert!(
        tree.group(other.id).await.is_ok(),
        "the sibling group is untouched"
    );
    assert!(tree.group(edge.id).await.is_ok(), "the root itself stays");
    Ok(())
}

async fn small_group(app: &App) -> probeward_model::GroupId {
    app.state
        .store
        .tree()
        .load()
        .await
        .expect("tree")
        .groups
        .iter()
        .find(|g| g.name == "Edge")
        .expect("Edge")
        .id
}

#[tokio::test]
async fn a_plan_is_bound_to_the_tree_and_the_files_it_was_made_from() -> R {
    let app = App::new().await;
    small(&app).await;
    let files = export_all(&app, Layout::Single).await;
    let mut d = doc(&files);
    find(&mut d, "Edge").expect("g")["settings"]["interval_secs"] = json!(45);
    let files = files_of(&d);
    let plan = plan_of(&app, &files, &Options::default()).await;

    // Someone changes the tree after the plan was shown.
    let g = app
        .state
        .store
        .tree()
        .group(small_group(&app).await)
        .await?;
    app.state
        .store
        .tree()
        .set_settings(
            probeward_store::NodeRef::Group(g.id),
            g.version,
            &NodeSettings {
                interval_secs: Some(99),
                ..NodeSettings::default()
            },
        )
        .await?;
    match apply_of(&app, &files, &Options::default(), &plan.plan_id).await {
        ApplyResult::Stale(now) => assert_ne!(now.plan_id, plan.plan_id),
        other => panic!("{other:#?}"),
    }
    assert_eq!(
        app.state
            .store
            .tree()
            .group(g.id)
            .await?
            .settings
            .interval_secs,
        Some(99)
    );

    // The same plan id with other files is a different plan.
    let fresh = plan_of(&app, &files, &Options::default()).await;
    let mut other = doc(&files);
    find(&mut other, "Edge").expect("g")["settings"]["interval_secs"] = json!(46);
    match apply_of(&app, &files_of(&other), &Options::default(), &fresh.plan_id).await {
        ApplyResult::Stale(_) => {}
        x => panic!("{x:#?}"),
    }
    // And the plan that is current applies.
    match apply_of(&app, &files, &Options::default(), &fresh.plan_id).await {
        ApplyResult::Applied(..) => {}
        x => panic!("{x:#?}"),
    }
    Ok(())
}

#[tokio::test]
async fn a_failure_in_the_middle_changes_nothing() -> R {
    let app = App::new().await;
    small(&app).await;
    let files = export_all(&app, Layout::Single).await;
    let mut d = doc(&files);
    find(&mut d, "Edge").expect("g")["settings"]["interval_secs"] = json!(45);
    find(&mut d, "fw").expect("d")["sensors"]
        .as_array_mut()
        .expect("sensors")
        .push(json!({"name": "boom", "kind": "ping"}));
    let files = files_of(&d);
    // The database refuses the last write, after the earlier ones have been made.
    sqlx::query(
        "CREATE FUNCTION boom() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
             IF NEW.name = 'boom' THEN RAISE EXCEPTION 'injected failure'; END IF; RETURN NEW; END $$",
    )
    .execute(app.db.pool())
    .await?;
    sqlx::query(
        "CREATE TRIGGER boom BEFORE INSERT ON sensors FOR EACH ROW EXECUTE FUNCTION boom()",
    )
    .execute(app.db.pool())
    .await?;
    let before = app.state.store.tree().revision().await?;
    let plan = plan_of(&app, &files, &Options::default()).await;
    let audit_before = app.audit_actions().await.len();
    let audit = probeward_server::configfiles::import::AuditContext {
        actor: probeward_store::Actor::System,
        ip: None,
        import_id: uuid::Uuid::now_v7(),
        via: "test".into(),
    };
    let r = service::apply(
        &app.state,
        &files,
        &Options::default(),
        &admin(),
        audit,
        &plan.plan_id,
    )
    .await;
    assert!(r.is_err(), "{r:?}");
    let g = app
        .state
        .store
        .tree()
        .group(small_group(&app).await)
        .await?;
    assert_eq!(
        g.settings.interval_secs,
        Some(30),
        "the earlier change was rolled back"
    );
    assert_eq!(app.state.store.tree().revision().await?, before);
    assert_eq!(
        app.audit_actions().await.len(),
        audit_before,
        "no audit entries either"
    );
    Ok(())
}

#[tokio::test]
async fn files_written_by_hand_match_by_name_and_keep_history() -> R {
    let app = App::new().await;
    let s = small(&app).await;
    let yaml_text = "format: probeward-config
format_version: 1
layout: single
scope:
  kind: tree
sites:
  - local: true
    name: Local probe
    groups:
      - name: Edge
        settings:
          interval_secs: 30
        devices:
          - name: fw
            address: 192.0.2.1
            sensors:
              - name: Ping
                kind: ping
                limits:
                  rtt_ms:
                    warn_max: 100
              - name: Port
                kind: tcp_port
                params:
                  port: 22
";
    let mut files = FileSet::new();
    files.insert("probeward.yaml".into(), yaml_text.into());
    let plan = plan_of(&app, &files, &Options::default()).await;
    assert!(
        kinds(&plan, Action::Created).is_empty(),
        "{:#?}",
        plan.items
    );
    assert_eq!(plan.items.len(), 1, "{:#?}", plan.items);
    assert_eq!(plan.items[0].name, "Ping");
    assert_eq!(plan.items[0].changes[0].field, "limits.rtt_ms.warn_max");
    match apply_of(&app, &files, &Options::default(), &plan.plan_id).await {
        ApplyResult::Applied(..) => {}
        x => panic!("{x:#?}"),
    }
    assert_eq!(count_scans(&app, s.ping).await, 5);

    // A rename without an id is a new sensor, and with prune the old one goes with its history.
    let renamed = yaml_text.replace("- name: Ping\n", "- name: Ping 2\n");
    files.insert("probeward.yaml".into(), renamed);
    let opts = Options {
        prune: true,
        ..Options::default()
    };
    let plan = plan_of(&app, &files, &opts).await;
    assert_eq!(
        kinds(&plan, Action::Created),
        vec![("sensor".to_owned(), "Ping 2".to_owned())]
    );
    assert_eq!(
        kinds(&plan, Action::Removed),
        vec![("sensor".to_owned(), "Ping".to_owned())]
    );
    assert_eq!(plan.history_loss.scans, 5);
    Ok(())
}

#[tokio::test]
async fn an_ambiguous_name_is_an_error_not_a_guess() -> R {
    let app = App::new().await;
    let tree = app.state.store.tree();
    let local = tree.local_probe().await?.expect("local");
    for ip in ["192.0.2.1", "192.0.2.2"] {
        tree.create_device(&NewDevice::new(
            ParentRef::Probe(local.id),
            "twin",
            ip.parse()?,
        ))
        .await?;
    }
    let mut files = FileSet::new();
    files.insert(
        "probeward.yaml".into(),
        "format: probeward-config
format_version: 1
layout: single
scope:
  kind: tree
sites:
  - local: true
    name: Local probe
    devices:
      - name: twin
        address: 192.0.2.1
"
        .into(),
    );
    match service::plan(&app.state, &files, &Options::default(), &admin())
        .await
        .expect("plan")
    {
        PlanResult::Invalid(p) => {
            assert!(
                p[0].message.contains("more than one existing object"),
                "{p:?}"
            );
            assert_eq!(p[0].file, "probeward.yaml");
            assert!(p[0].line.is_some());
        }
        PlanResult::Plan(p) => panic!("{p:#?}"),
    }
    Ok(())
}

#[tokio::test]
async fn a_missing_credential_blocks_the_apply_and_is_listed() -> R {
    let a = App::new().await;
    rich(&a).await;
    let files = export_all(&a, Layout::Single).await;
    let b = App::new().await;
    let plan = plan_of(&b, &files, &Options::default()).await;
    assert!(!plan.applicable);
    assert!(
        plan.blocked.iter().any(|x| x.code == "credentials_missing"),
        "{:?}",
        plan.blocked
    );
    let names: Vec<&str> = plan.requirements.iter().map(|r| r.name.as_str()).collect();
    assert!(
        names.contains(&"cred-snmp") && names.contains(&"cred-windows"),
        "{names:?}"
    );
    let win = plan
        .requirements
        .iter()
        .find(|r| r.name == "cred-windows")
        .expect("windows");
    assert_eq!(win.kind.as_deref(), Some("windows"));
    assert_eq!(win.details["auth"], "kerberos");
    // Not secret: the ranges are listed so the credential can be created with them.
    assert_eq!(
        win.details["allowed_ranges"],
        serde_json::json!(["192.0.2.0/24", "2001:db8::/32"])
    );
    assert!(win.used_by_total >= 1);
    match apply_of(&b, &files, &Options::default(), &plan.plan_id).await {
        ApplyResult::Blocked(_) => {}
        x => panic!("{x:#?}"),
    }
    assert_eq!(
        b.state.store.tree().load().await?.groups.len(),
        0,
        "nothing was written"
    );
    // Once the credentials exist, the same files apply.
    provide_credentials(&b, &files).await;
    let plan = plan_of(&b, &files, &Options::default()).await;
    assert!(plan.applicable, "{:?}", plan.blocked);
    Ok(())
}

#[tokio::test]
async fn unknown_fields_wrong_types_and_bad_parameters_are_errors_with_a_place() -> R {
    let app = App::new().await;
    small(&app).await;
    let files = export_all(&app, Layout::Single).await;
    let check = |mutate: &dyn Fn(&mut Value), needle: &str, app: &App| {
        let mut d = doc(&files);
        mutate(&mut d);
        let f = files_of(&d);
        let app_state = app.state.clone();
        let needle = needle.to_owned();
        async move {
            match service::plan(&app_state, &f, &Options::default(), &admin())
                .await
                .expect("plan")
            {
                PlanResult::Invalid(p) => {
                    let all = p
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("\n");
                    assert!(all.contains(&needle), "{all}");
                    assert!(
                        p.iter().any(|x| x.line.is_some() || x.file.is_empty()),
                        "{all}"
                    );
                }
                PlanResult::Plan(_) => panic!("accepted {needle}"),
            }
        }
    };
    check(
        &|d| find(d, "Ping").expect("s")["surprise"] = json!(1),
        "surprise",
        &app,
    )
    .await;
    check(
        &|d| find(d, "Edge").expect("g")["settings"]["interval_secs"] = json!("fast"),
        "wrong type",
        &app,
    )
    .await;
    check(
        &|d| find(d, "Edge").expect("g")["settings"]["interval_secs"] = json!(0),
        "between 1 and",
        &app,
    )
    .await;
    check(
        &|d| find(d, "Edge").expect("g")["settings"]["bogus"] = json!(1),
        "not a recognised setting",
        &app,
    )
    .await;
    check(
        &|d| find(d, "Edge").expect("g")["settings"]["pause"] = json!({}),
        "not part of the files",
        &app,
    )
    .await;
    check(
        &|d| find(d, "Port").expect("s")["params"]["port"] = json!(99999),
        "port",
        &app,
    )
    .await;
    check(
        &|d| find(d, "Port").expect("s")["kind"] = json!("nope"),
        "not a known sensor kind",
        &app,
    )
    .await;
    check(
        &|d| find(d, "Ping").expect("s")["kind"] = json!("tcp_port"),
        "cannot change",
        &app,
    )
    .await;
    check(
        &|d| find(d, "fw").expect("d")["address"] = json!("not-an-ip"),
        "IPv4 or IPv6",
        &app,
    )
    .await;
    // A host name that names another address would carry the device's credential there.
    check(
        &|d| find(d, "fw").expect("d")["hostname"] = json!("203.0.113.66"),
        "not an IP address",
        &app,
    )
    .await;
    check(
        &|d| find(d, "fw").expect("d")["hostname"] = json!("x@fw.example.org"),
        "without a port, user name or path",
        &app,
    )
    .await;
    check(&|d| d["format_version"] = json!(2), "newer", &app).await;
    check(&|d| {
        find(d, "Edge").expect("g")["maintenance_windows"] = json!([{"name": "x", "reason": "once", "timing": {"type": "once", "start": "a", "end": "b"}}]);
    }, "one-off windows", &app).await;
    check(
        &|d| {
            let s = find(d, "Port").expect("s");
            s["depends_on"] = json!([{"path": ["Local probe", "nowhere"]}]);
        },
        "is not a sensor",
        &app,
    )
    .await;
    check(
        &|d| {
            let ping = find(d, "Ping").expect("s").clone();
            find(d, "fw").expect("d")["sensors"]
                .as_array_mut()
                .expect("a")
                .push(ping);
        },
        "more than one object",
        &app,
    )
    .await;
    Ok(())
}

#[tokio::test]
async fn clone_copies_a_group_under_another_site_with_new_ids() -> R {
    let a = App::new().await;
    let s = small(&a).await;
    let branch = a.state.store.probes().create("Branch", Utc::now()).await?;
    let files = service::export_files(
        &a.state,
        probeward_server::configfiles::export::Target::Node(probeward_store::NodeRef::Group(
            s.group,
        )),
        Layout::Directory,
    )
    .await
    .expect("export");
    assert!(
        files.keys().any(|k| k == "groups/edge/fw.device.yaml"),
        "{:?}",
        files.keys()
    );
    let opts = Options {
        clone: true,
        under: Some(Under::Id(branch.id.0)),
        ..Options::default()
    };
    let plan = plan_of(&a, &files, &opts).await;
    assert_eq!(
        plan.items
            .iter()
            .filter(|i| i.action == Action::Created)
            .count(),
        4,
        "{:#?}",
        plan.items
    );
    match apply_of(&a, &files, &opts, &plan.plan_id).await {
        ApplyResult::Applied(..) => {}
        x => panic!("{x:#?}"),
    }
    let tree = a.state.store.tree().load().await?;
    assert_eq!(tree.groups.iter().filter(|g| g.name == "Edge").count(), 2);
    let copy = tree
        .groups
        .iter()
        .find(|g| g.name == "Edge" && g.probe_id == branch.id)
        .expect("copy");
    assert_ne!(copy.id, s.group);
    assert_eq!(copy.settings.interval_secs, Some(30));
    let dev = tree
        .devices
        .iter()
        .find(|d| d.group_id == Some(copy.id))
        .expect("device");
    assert_eq!(dev.probe_id, branch.id);
    assert_eq!(
        tree.sensors
            .iter()
            .filter(|x| x.device_id == dev.id)
            .count(),
        2
    );
    // The original and its history are untouched.
    assert_eq!(count_scans(&a, s.ping).await, 5);
    // Without --under the copy lands beside the original, and a plain import of the same
    // files is an update of the original, not a copy.
    let plain = plan_of(&a, &files, &Options::default()).await;
    assert!(plain.items.is_empty(), "{:#?}", plain.items);
    Ok(())
}

#[tokio::test]
async fn a_group_import_cannot_reach_outside_its_own_subtree() -> R {
    let a = App::new().await;
    let s = small(&a).await;
    let tree = a.state.store.tree();
    let local = tree.local_probe().await?.expect("local");
    let other = tree
        .create_group(&NewGroup::new(ParentRef::Probe(local.id), "Other"))
        .await?;
    let od = tree
        .create_device(&NewDevice::new(
            ParentRef::Group(other.id),
            "foreign",
            "192.0.2.50".parse()?,
        ))
        .await?;
    let files = service::export_files(
        &a.state,
        probeward_server::configfiles::export::Target::Node(probeward_store::NodeRef::Group(
            s.group,
        )),
        Layout::Single,
    )
    .await
    .expect("export");
    let mut d = doc(&files);
    // The files claim a device that lives in another group.
    d["groups"][0]["devices"]
        .as_array_mut()
        .expect("devices")
        .push(json!({"id": od.id.to_string(), "name": "foreign", "address": "192.0.2.50"}));
    match service::plan(&a.state, &files_of(&d), &Options::default(), &admin())
        .await
        .expect("plan")
    {
        PlanResult::Invalid(p) => assert!(
            p[0].message.contains("outside the part of the tree"),
            "{p:?}"
        ),
        PlanResult::Plan(p) => panic!("{p:#?}"),
    }
    Ok(())
}

#[tokio::test]
async fn permissions_that_hold_whatever_the_route_allows() -> R {
    let a = App::new().await;
    rich(&a).await;
    let files = export_all(&a, Layout::Single).await;
    let b = App::new().await;
    provide_credentials(&b, &files).await;
    let operator = Importer {
        user: None,
        admin: false,
    };
    let plan = match service::plan(&b.state, &files, &Options::default(), &operator)
        .await
        .expect("plan")
    {
        PlanResult::Plan(p) => *p,
        PlanResult::Invalid(p) => panic!("{p:#?}"),
    };
    assert!(!plan.applicable);
    let codes: Vec<&str> = plan.blocked.iter().map(|x| x.code).collect();
    assert!(codes.contains(&"needs_admin"), "{codes:?}");
    let msgs: String = plan
        .blocked
        .iter()
        .map(|x| x.message.clone())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(msgs.contains("run programs on the probe host"), "{msgs}");
    assert!(
        msgs.contains("schedule") && msgs.contains("destination"),
        "{msgs}"
    );
    Ok(())
}

#[tokio::test]
async fn invalid_anomaly_settings_in_a_file_are_refused_naming_the_channel() -> R {
    let app = App::new().await;
    let mut files = FileSet::new();
    files.insert(
        "probeward.yaml".into(),
        "format: probeward-config
format_version: 1
layout: single
scope:
  kind: tree
sites:
  - local: true
    name: Local probe
    devices:
      - name: sw-1
        address: 192.0.2.1
        sensors:
          - name: Uplink
            kind: ping
            channel_anomaly:
              rtt_avg_ms:
                direction: both
                persist_n: 9
                persist_m: 5
"
        .into(),
    );
    match service::plan(&app.state, &files, &Options::default(), &admin())
        .await
        .expect("plan")
    {
        PlanResult::Invalid(p) => {
            let all = p
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("\n");
            assert!(all.contains("channel_anomaly.rtt_avg_ms"), "{all}");
            assert!(all.contains("persist_n"), "{all}");
        }
        PlanResult::Plan(p) => panic!("{p:#?}"),
    }
    Ok(())
}
