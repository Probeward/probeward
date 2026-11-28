//! More ways an import meets existing history and references.

use crate::common::{App, R};
use crate::config_files::{admin, apply_of, export_all, plan_of};
use crate::config_import::{doc, files_of, find, small};
use probeward_server::configfiles::doc::Layout;
use probeward_server::configfiles::export::Target;
use probeward_server::configfiles::import::{Options, Under};
use probeward_server::configfiles::plan::Action;
use probeward_server::configfiles::service::{self, ApplyResult, PlanResult};
use probeward_store::{Dependent, NewDevice, NewGroup, NewSensor, NodeRef, ParentRef};
use serde_json::json;

#[tokio::test]
async fn a_sensor_that_moves_to_another_device_keeps_its_history() -> R {
    let app = App::new().await;
    let s = small(&app).await;
    let tree = app.state.store.tree();
    let other = tree
        .create_device(&NewDevice::new(
            ParentRef::Group(s.group),
            "fw2",
            "192.0.2.2".parse()?,
        ))
        .await?;
    // The Ping sensor is the master check of fw; moving it must clear that.
    let dev = tree.device(s.device).await?;
    tree.set_master_sensor(s.device, dev.version, Some(s.ping))
        .await?;
    let files = export_all(&app, Layout::Single).await;
    let mut d = doc(&files);
    let ping = {
        let fw = find(&mut d, "fw").expect("fw");
        let sensors = fw["sensors"].as_array_mut().expect("sensors");
        let i = sensors
            .iter()
            .position(|x| x["name"] == "Ping")
            .expect("ping");
        let mut p = sensors.remove(i);
        p.as_object_mut().expect("object").remove("master");
        p
    };
    find(&mut d, "fw2").expect("fw2")["sensors"] = json!([ping]);
    let files = files_of(&d);
    let plan = plan_of(&app, &files, &Options::default()).await;
    let moved: Vec<_> = plan
        .items
        .iter()
        .filter(|i| i.action == Action::Moved)
        .collect();
    assert_eq!(moved.len(), 1, "{:#?}", plan.items);
    assert_eq!(moved[0].moved_from.as_deref().map(<[String]>::len), Some(4));
    match apply_of(&app, &files, &Options::default(), &plan.plan_id).await {
        ApplyResult::Applied(..) => {}
        other => panic!("{other:#?}"),
    }
    let sensor = tree.sensor(s.ping).await?;
    assert_eq!(sensor.device_id, other.id);
    assert_eq!(tree.device(s.device).await?.master_sensor_id, None);
    let scans: i64 = sqlx::query_scalar("SELECT count(*) FROM scans WHERE sensor_id = $1")
        .bind(s.ping.0)
        .fetch_one(app.db.pool())
        .await?;
    assert_eq!(scans, 5);
    Ok(())
}

#[tokio::test]
async fn a_group_moves_between_sites_in_a_whole_tree_import() -> R {
    let app = App::new().await;
    let s = small(&app).await;
    let branch = app
        .state
        .store
        .probes()
        .create("Branch", chrono::Utc::now())
        .await?;
    let files = export_all(&app, Layout::Single).await;
    let mut d = doc(&files);
    let edge = find(&mut d, "Edge").expect("edge").clone();
    for site in d["sites"].as_array_mut().expect("sites") {
        if let Some(g) = site.get_mut("groups") {
            *g = json!([]);
        }
        if site["name"] == "Branch" {
            site["groups"] = json!([edge.clone()]);
        }
    }
    let plan = plan_of(&app, &files_of(&d), &Options::default()).await;
    assert_eq!(plan.items.len(), 1, "{:#?}", plan.items);
    assert_eq!(plan.items[0].action, Action::Moved);
    let f = files_of(&d);
    match apply_of(&app, &f, &Options::default(), &plan.plan_id).await {
        ApplyResult::Applied(..) => {}
        other => panic!("{other:#?}"),
    }
    let tree = app.state.store.tree().load().await?;
    let g = tree.groups.iter().find(|g| g.id == s.group).expect("group");
    assert_eq!(g.probe_id, branch.id);
    let dev = tree
        .devices
        .iter()
        .find(|d| d.id == s.device)
        .expect("device");
    assert_eq!(dev.probe_id, branch.id, "what is below follows");
    Ok(())
}

#[tokio::test]
async fn a_dependency_on_a_sensor_outside_the_export_is_found_by_path_elsewhere() -> R {
    // Installation A: a switch in group "Core" and a server in group "Servers" that depends on
    // the switch's ping.
    let a = App::new().await;
    let tree = a.state.store.tree();
    let local = tree.local_probe().await?.expect("local");
    let core = tree
        .create_group(&NewGroup::new(ParentRef::Probe(local.id), "Core"))
        .await?;
    let servers = tree
        .create_group(&NewGroup::new(ParentRef::Probe(local.id), "Servers"))
        .await?;
    let sw = tree
        .create_device(&NewDevice::new(
            ParentRef::Group(core.id),
            "sw1",
            "192.0.2.1".parse()?,
        ))
        .await?;
    let sw_ping = tree
        .create_sensor(&NewSensor::new(sw.id, "ping", "Ping"))
        .await?;
    let srv = tree
        .create_device(&NewDevice::new(
            ParentRef::Group(servers.id),
            "srv1",
            "192.0.2.10".parse()?,
        ))
        .await?;
    tree.create_sensor(&NewSensor::new(srv.id, "ping", "Ping"))
        .await?;
    tree.add_dependency(Dependent::Device(srv.id), sw_ping.id)
        .await?;
    let files = service::export_files(
        &a.state,
        Target::Node(NodeRef::Group(servers.id)),
        Layout::Single,
    )
    .await
    .expect("export");
    let text = &files["probeward.yaml"];
    assert!(
        text.contains("depends_on") && text.contains(&sw_ping.id.to_string()),
        "{text}"
    );
    assert!(
        text.contains("sw1"),
        "the path is there for people and for other installations"
    );

    // Installation B has the same switch under other ids, but no servers.
    let b = App::new().await;
    let t = b.state.store.tree();
    let lb = t.local_probe().await?.expect("local");
    let core_b = t
        .create_group(&NewGroup::new(ParentRef::Probe(lb.id), "Core"))
        .await?;
    let sw_b = t
        .create_device(&NewDevice::new(
            ParentRef::Group(core_b.id),
            "sw1",
            "192.0.2.1".parse()?,
        ))
        .await?;
    let ping_b = t
        .create_sensor(&NewSensor::new(sw_b.id, "ping", "Ping"))
        .await?;
    // The files say where they belong by path: the local site of B has the same name here.
    let opts = Options {
        under: Some(Under::Path(vec!["Local probe".into()])),
        ..Options::default()
    };
    let plan = plan_of(&b, &files, &opts).await;
    assert!(plan.applicable, "{:#?}", plan.blocked);
    match apply_of(&b, &files, &opts, &plan.plan_id).await {
        ApplyResult::Applied(..) => {}
        other => panic!("{other:#?}"),
    }
    let loaded = t.load().await?;
    assert_eq!(loaded.dependencies.len(), 1);
    assert_eq!(
        loaded.dependencies[0].health_check, ping_b.id,
        "found by names, not by the other installation's id"
    );

    // And a path that matches nothing is an error that says so.
    let c = App::new().await;
    match service::plan(&c.state, &files, &opts, &admin())
        .await
        .expect("plan")
    {
        PlanResult::Invalid(p) => {
            let all: String = p
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                all.contains("is not a sensor in this installation or in the files"),
                "{all}"
            );
        }
        PlanResult::Plan(p) => panic!("{p:#?}"),
    }
    Ok(())
}
