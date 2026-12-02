use crate::{R, db, small_tree};
use probeward_model::{
    AnomalyDirection, AnomalySettings, BaselineMode, ChannelKey, Limits, NodeSettings, SensorId,
};
use probeward_store::{
    Dependent, DeviceUpdate, Error, GroupUpdate, NewDevice, NewGroup, NewSensor, NodeRef,
    ParentRef, SensorUpdate,
};
use std::time::Instant;

#[tokio::test]
async fn local_probe_is_created_once() -> R {
    let db = db().await;
    let tree = db.store().tree();
    let (a, b) = tokio::join!(
        tree.ensure_local_probe("Local"),
        tree.ensure_local_probe("Other")
    );
    let (a, b) = (a?, b?);
    assert_eq!(a.id, b.id);
    assert!(a.is_local);
    assert_eq!(db.store().tree().load().await?.probes.len(), 1);
    Ok(())
}

#[tokio::test]
async fn nodes_round_trip_with_settings_and_limits() -> R {
    let db = db().await;
    let store = db.store();
    let tree = store.tree();
    let s = small_tree(store).await;

    let mut dev = DeviceUpdate::from(&tree.device(s.device).await?);
    dev.protocol = Some("snmp".into());
    dev.template_id = Some("linux-server".into());
    dev.address = "2001:db8::5".parse()?;
    let device = tree.update_device(s.device, 1, &dev).await?;
    assert_eq!(device.address.to_string(), "2001:db8::5");
    assert_eq!(device.protocol.as_deref(), Some("snmp"));
    assert_eq!(device.version, 2);
    assert_eq!(
        tree.devices_by_address(s.probe, "2001:db8::5".parse()?)
            .await?
            .len(),
        1
    );

    let mut upd = SensorUpdate::from(&tree.sensor(s.http).await?);
    upd.params = serde_json::json!({"url": "https://example.test/", "expect": 200});
    upd.enabled = false;
    upd.channel_limits.insert(
        ChannelKey::new("response_ms"),
        Limits {
            warn_max: Some(500.0),
            error_max: Some(2000.0),
            ..Limits::default()
        },
    );
    upd.settings = NodeSettings {
        interval_secs: Some(30),
        ..NodeSettings::default()
    };
    let sensor = tree.update_sensor(s.http, 1, &upd).await?;
    let loaded = tree.sensor(s.http).await?;
    assert_eq!(sensor, loaded);
    assert!(!loaded.enabled);
    assert_eq!(loaded.settings.interval_secs, Some(30));
    assert_eq!(
        loaded
            .channel_limits
            .get(&ChannelKey::new("response_ms"))
            .and_then(|l| l.warn_max),
        Some(500.0)
    );

    // Master sensor: own sensor accepted, another device's sensor refused.
    let device = tree
        .set_master_sensor(s.device, device.version, Some(s.ping))
        .await?;
    assert_eq!(device.master_sensor_id, Some(s.ping));
    let other = tree
        .create_device(&NewDevice::new(
            ParentRef::Probe(s.probe),
            "other",
            "192.0.2.99".parse()?,
        ))
        .await?;
    let foreign = tree
        .create_sensor(&NewSensor::new(other.id, "ping", "Ping"))
        .await?;
    let err = tree
        .set_master_sensor(s.device, device.version, Some(foreign.id))
        .await;
    assert!(matches!(err, Err(Error::Invalid(_))), "{err:?}");
    // Deleting the master sensor clears the reference rather than failing.
    tree.delete(NodeRef::Sensor(s.ping), 1).await?;
    assert_eq!(tree.device(s.device).await?.master_sensor_id, None);
    Ok(())
}

#[tokio::test]
async fn stale_versions_are_refused() -> R {
    let db = db().await;
    let store = db.store();
    let tree = store.tree();
    let s = small_tree(store).await;
    let g = tree.group(s.group).await?;
    let upd = GroupUpdate {
        name: "Renamed".into(),
        settings: g.settings.clone(),
        position: 0,
    };
    tree.update_group(s.group, g.version, &upd).await?;
    let again = tree.update_group(s.group, g.version, &upd).await;
    assert!(
        matches!(again, Err(Error::VersionConflict { .. })),
        "{again:?}"
    );
    let settings = NodeSettings {
        failure_count: Some(3),
        ..NodeSettings::default()
    };
    let stale = tree
        .set_settings(NodeRef::Group(s.group), g.version, &settings)
        .await;
    assert!(
        matches!(stale, Err(Error::VersionConflict { .. })),
        "{stale:?}"
    );
    let v = tree
        .set_settings(NodeRef::Group(s.group), g.version + 1, &settings)
        .await?;
    assert_eq!(v, g.version + 2);
    let missing = tree.sensor(SensorId::new()).await;
    assert!(
        matches!(missing, Err(Error::NotFound { .. })),
        "{missing:?}"
    );
    let del = tree.delete(NodeRef::Device(s.device), 99).await;
    assert!(matches!(del, Err(Error::VersionConflict { .. })), "{del:?}");
    Ok(())
}

#[tokio::test]
async fn discovery_key_is_unique_per_device() -> R {
    let db = db().await;
    let store = db.store();
    let tree = store.tree();
    let s = small_tree(store).await;
    let mut n = NewSensor::new(s.device, "snmp_interface", "eth0");
    n.discovery_key = Some("ifIndex:2".into());
    let first = tree.create_sensor(&n).await?;
    let mut dup = NewSensor::new(s.device, "snmp_interface", "eth0 again");
    dup.discovery_key = Some("ifIndex:2".into());
    let err = tree.create_sensor(&dup).await;
    assert!(matches!(err, Err(Error::Conflict(_))), "{err:?}");
    let (got, created) = tree.create_or_get_discovered(&dup).await?;
    assert!(!created);
    assert_eq!(got.id, first.id);
    let found = tree.sensor_by_discovery_key(s.device, "ifIndex:2").await?;
    assert_eq!(found.map(|x| x.id), Some(first.id));
    // The same key on another device is fine.
    let other = tree
        .create_device(&NewDevice::new(
            ParentRef::Probe(s.probe),
            "b",
            "192.0.2.2".parse()?,
        ))
        .await?;
    let mut elsewhere = NewSensor::new(other.id, "snmp_interface", "eth0");
    elsewhere.discovery_key = Some("ifIndex:2".into());
    let (_, created) = tree.create_or_get_discovered(&elsewhere).await?;
    assert!(created);
    Ok(())
}

#[tokio::test]
async fn moving_a_group_under_its_own_descendant_is_refused() -> R {
    let db = db().await;
    let store = db.store();
    let tree = store.tree();
    let s = small_tree(store).await;
    let a = tree
        .create_group(&NewGroup::new(ParentRef::Group(s.group), "A"))
        .await?;
    let b = tree
        .create_group(&NewGroup::new(ParentRef::Group(a.id), "B"))
        .await?;
    let top = tree.group(s.group).await?;
    for target in [s.group, a.id, b.id] {
        let r = tree
            .move_group(s.group, top.version, ParentRef::Group(target))
            .await;
        assert!(
            matches!(r, Err(Error::Invalid(_))),
            "move under {target}: {r:?}"
        );
    }
    // A legal move: B to the probe root, then the device into B.
    let b = tree
        .move_group(b.id, b.version, ParentRef::Probe(s.probe))
        .await?;
    assert_eq!(b.parent_group_id, None);
    let d = tree.device(s.device).await?;
    let d = tree
        .move_device(s.device, d.version, ParentRef::Group(b.id))
        .await?;
    assert_eq!(d.group_id, Some(b.id));
    let path = tree.path_to_root(NodeRef::Sensor(s.http)).await?;
    let names: Vec<&str> = path.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["HTTP", "web-1", "B", "Local probe"]);
    Ok(())
}

#[tokio::test]
async fn concurrent_crossing_moves_cannot_create_a_cycle() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let tree = store.tree();
    for _ in 0..10 {
        let a = tree
            .create_group(&NewGroup::new(ParentRef::Probe(s.probe), "A"))
            .await?;
        let b = tree
            .create_group(&NewGroup::new(ParentRef::Probe(s.probe), "B"))
            .await?;
        let (store1, store2) = (store.clone(), store.clone());
        let ab = tokio::spawn(async move {
            store1
                .tree()
                .move_group(a.id, a.version, ParentRef::Group(b.id))
                .await
        });
        let ba = tokio::spawn(async move {
            store2
                .tree()
                .move_group(b.id, b.version, ParentRef::Group(a.id))
                .await
        });
        let (ab, ba) = (ab.await?, ba.await?);
        assert!(
            ab.is_ok() != ba.is_ok(),
            "exactly one move may win: {ab:?} {ba:?}"
        );
        // Whichever won, both still reach the probe.
        for g in [a.id, b.id] {
            let path = tree.path_to_root(NodeRef::Group(g)).await?;
            assert!(matches!(
                path.last().map(|p| p.node),
                Some(NodeRef::Probe(_))
            ));
        }
    }
    Ok(())
}

#[tokio::test]
async fn path_to_root_carries_settings_for_inheritance() -> R {
    let db = db().await;
    let store = db.store();
    let tree = store.tree();
    let s = small_tree(store).await;
    let inner = tree
        .create_group(&NewGroup::new(ParentRef::Group(s.group), "Inner"))
        .await?;
    let d = tree.device(s.device).await?;
    tree.move_device(s.device, d.version, ParentRef::Group(inner.id))
        .await?;
    let g = tree.group(s.group).await?;
    tree.set_settings(
        NodeRef::Group(s.group),
        g.version,
        &NodeSettings {
            interval_secs: Some(120),
            ..NodeSettings::default()
        },
    )
    .await?;
    let path = tree.path_to_root(NodeRef::Sensor(s.ping)).await?;
    let nodes: Vec<NodeRef> = path.iter().map(|p| p.node).collect();
    assert_eq!(
        nodes,
        [
            NodeRef::Sensor(s.ping),
            NodeRef::Device(s.device),
            NodeRef::Group(inner.id),
            NodeRef::Group(s.group),
            NodeRef::Probe(s.probe)
        ]
    );
    assert_eq!(path[3].settings.interval_secs, Some(120));
    assert_eq!(path[2].settings.interval_secs, None);
    Ok(())
}

#[tokio::test]
async fn revision_increases_on_every_structural_change_only() -> R {
    let db = db().await;
    let store = db.store();
    let tree = store.tree();
    let r0 = tree.revision().await?;
    let s = small_tree(store).await;
    let r1 = tree.revision().await?;
    assert!(r1 > r0);
    let sensor = tree.sensor(s.ping).await?;
    let mut upd = SensorUpdate::from(&sensor);
    upd.name = "Ping 2".into();
    tree.update_sensor(s.ping, sensor.version, &upd).await?;
    let r2 = tree.revision().await?;
    assert!(r2 > r1);
    // Writing history does not touch the configuration revision.
    store.users().count().await?;
    store
        .sensor_statuses()
        .upsert(&[probeward_store::SensorStatus::unknown(
            s.ping,
            "new",
            crate::t0(),
        )])
        .await?;
    assert_eq!(tree.revision().await?, r2);
    let dep = tree
        .add_dependency(Dependent::Sensor(s.http), s.ping)
        .await?;
    let r3 = tree.revision().await?;
    assert!(r3 > r2);
    tree.remove_dependency(dep.id).await?;
    let r4 = tree.revision().await?;
    assert!(r4 > r3);
    assert_eq!(tree.load().await?.revision, r4);
    Ok(())
}

#[tokio::test]
async fn dependencies_are_validated_and_listed() -> R {
    let db = db().await;
    let store = db.store();
    let tree = store.tree();
    let s = small_tree(store).await;
    let d1 = tree
        .add_dependency(Dependent::Sensor(s.http), s.ping)
        .await?;
    let d2 = tree
        .add_dependency(Dependent::Device(s.device), s.ping)
        .await?;
    let dup = tree.add_dependency(Dependent::Sensor(s.http), s.ping).await;
    assert!(matches!(dup, Err(Error::Conflict(_))), "{dup:?}");
    let own = tree.add_dependency(Dependent::Sensor(s.ping), s.ping).await;
    assert!(matches!(own, Err(Error::Invalid(_))), "{own:?}");
    let missing = tree
        .add_dependency(Dependent::Sensor(s.http), SensorId::new())
        .await;
    assert!(missing.is_err());
    let loaded = tree.load().await?;
    let mut ids: Vec<_> = loaded.dependencies.iter().map(|d| d.id).collect();
    ids.sort();
    let mut want = vec![d1.id, d2.id];
    want.sort();
    assert_eq!(ids, want);
    // Deleting the health-check sensor removes the dependencies on it.
    tree.delete(NodeRef::Sensor(s.ping), 1).await?;
    assert!(tree.load().await?.dependencies.is_empty());
    Ok(())
}

#[tokio::test]
async fn cascading_delete_previews_and_removes_everything_below() -> R {
    let db = db().await;
    let store = db.store();
    let tree = store.tree();
    let s = small_tree(store).await;
    let inner = tree
        .create_group(&NewGroup::new(ParentRef::Group(s.group), "Inner"))
        .await?;
    let d2 = tree
        .create_device(&NewDevice::new(
            ParentRef::Group(inner.id),
            "db-1",
            "192.0.2.11".parse()?,
        ))
        .await?;
    let s3 = tree
        .create_sensor(&NewSensor::new(d2.id, "ping", "Ping"))
        .await?;
    // Outside the subtree, depending on a sensor inside it.
    let outside = tree
        .create_device(&NewDevice::new(
            ParentRef::Probe(s.probe),
            "edge",
            "192.0.2.1".parse()?,
        ))
        .await?;
    let s4 = tree
        .create_sensor(&NewSensor::new(outside.id, "ping", "Ping"))
        .await?;
    tree.add_dependency(Dependent::Sensor(s4.id), s3.id).await?;
    store
        .incidents()
        .open(&crate::incident(s3.id, crate::t0()))
        .await?;
    let metrics = store.metrics();
    use probeward_store::metrics::MetricsStore;
    metrics
        .insert(
            crate::t0(),
            &[crate::metrics::scan(
                s.ping,
                crate::t0(),
                &[("rtt_ms", 1.0)],
            )],
        )
        .await?;

    let preview = tree.delete_preview(NodeRef::Group(s.group)).await?;
    assert_eq!(
        (preview.groups, preview.devices, preview.sensors),
        (2, 2, 3),
        "{preview:?}"
    );
    assert_eq!(preview.dependencies, 1);
    assert_eq!(preview.incidents, 1);
    assert_eq!(preview.scans, 1);

    let g = tree.group(s.group).await?;
    let done = tree.delete(NodeRef::Group(s.group), g.version).await?;
    assert_eq!(done, preview);
    let after = tree.load().await?;
    assert_eq!(after.groups.len(), 0);
    assert_eq!(after.devices.len(), 1);
    assert_eq!(after.sensors.len(), 1);
    assert!(after.dependencies.is_empty());
    assert!(metrics.latest(s.ping, 10).await?.is_empty());
    assert!(
        store
            .incidents()
            .list_open(probeward_store::Scope::All, None, 10)
            .await?
            .items
            .is_empty()
    );
    Ok(())
}

/// Builds 10,000 sensors (100 groups x 10 devices x 10 sensors) and times `load()`. The
/// threshold is generous so the test is not flaky; the measured time is printed.
#[tokio::test]
async fn full_tree_load_of_ten_thousand_sensors() -> R {
    let db = db().await;
    let store = db.store();
    let probe = store.tree().ensure_local_probe("Local").await?;
    // Bulk-create through SQL; the repository's per-row inserts would dominate the test time.
    sqlx::query(
        "INSERT INTO groups (id, probe_id, name, settings)
         SELECT gen_random_uuid(), $1, 'group ' || g, '{\"interval_secs\": 60}'
         FROM generate_series(1, 100) g",
    )
    .bind(probe.id.0)
    .execute(store.pool())
    .await?;
    sqlx::query(
        "INSERT INTO devices (id, probe_id, group_id, name, address, protocol, settings)
         SELECT gen_random_uuid(), g.probe_id, g.id, g.name || ' dev ' || d,
                ('10.0.0.0'::inet + (row_number() OVER ())::int), 'snmp', '{}'
         FROM groups g, generate_series(1, 10) d",
    )
    .execute(store.pool())
    .await?;
    sqlx::query(
        "INSERT INTO sensors (id, device_id, kind, name, params, discovery_key, channel_limits, settings)
         SELECT gen_random_uuid(), d.id, 'snmp_interface', 'if ' || s,
                jsonb_build_object('if_index', s, 'community_ref', 'x'), 'ifIndex:' || s,
                '{\"in_bps\": {\"warn_max\": 1e9}}', '{\"failure_count\": 3}'
         FROM devices d, generate_series(1, 10) s",
    )
    .execute(store.pool())
    .await?;
    sqlx::query("ANALYZE").execute(store.pool()).await?;

    let tree = store.tree();
    let _warm = tree.load().await?;
    let mut times = Vec::new();
    for _ in 0..5 {
        let start = Instant::now();
        let t = tree.load().await?;
        times.push(start.elapsed());
        assert_eq!(t.sensors.len(), 10_000);
        assert_eq!(t.devices.len(), 1_000);
        assert_eq!(t.groups.len(), 100);
    }
    times.sort();
    println!(
        "tree load, 10k sensors: min {:?}, median {:?}, max {:?}",
        times[0], times[2], times[4]
    );
    assert!(
        times[2].as_secs_f64() < 5.0,
        "tree load took {:?}",
        times[2]
    );
    Ok(())
}

#[tokio::test]
async fn discovery_stores_the_windows_credential_without_replacing_one_already_set() -> R {
    use probeward_model::CredentialId;
    use probeward_store::DiscoveredDevice;
    let db = db().await;
    let tree = db.store().tree();
    let s = small_tree(db.store()).await;
    let found = CredentialId::new();
    let discovered = |cred: CredentialId| {
        let device = NewDevice::new(
            ParentRef::Group(s.group),
            "win-1",
            "192.0.2.40".parse().expect("ip"),
        );
        let mut cpu = NewSensor::new(device.id, "win_cpu", "CPU");
        cpu.discovery_key = Some("win_cpu".into());
        DiscoveredDevice {
            device,
            sensors: vec![cpu],
            master_key: None,
            snmp_credential: None,
            ssh_credential: None,
            windows_credential: Some(cred),
            vsphere_credential: None,
            tls_client_credential: None,
            secret_credential: None,
            notify_destination: None,
            reuse: Default::default(),
        }
    };
    let first = tree.apply_discovered(&discovered(found)).await?;
    assert!(first.device_created && first.credentials_set);
    let dev = tree.device(first.device_id).await?;
    assert_eq!(dev.settings.windows_credential, Some(found));
    assert_eq!(dev.settings.ssh_credential, None);

    // A later run with another credential that works leaves the device's own choice alone.
    let again = tree
        .apply_discovered(&discovered(CredentialId::new()))
        .await?;
    assert_eq!(again.device_id, first.device_id);
    assert!(!again.credentials_set);
    let dev = tree.device(first.device_id).await?;
    assert_eq!(dev.settings.windows_credential, Some(found));
    Ok(())
}

#[tokio::test]
async fn discovery_held_to_one_device_refuses_any_other_and_changes_nothing() -> R {
    use probeward_store::{DiscoveredDevice, Reuse};
    let db = db().await;
    let tree = db.store().tree();
    let s = small_tree(db.store()).await;
    let address = "192.0.2.41".parse()?;
    let discovered = |reuse: Reuse| {
        let device = NewDevice::new(ParentRef::Group(s.group), "found", address);
        let mut ping = NewSensor::new(device.id, "ping", "Ping");
        ping.discovery_key = Some("ping".into());
        DiscoveredDevice {
            device,
            sensors: vec![ping],
            master_key: Some("ping".into()),
            snmp_credential: None,
            ssh_credential: None,
            windows_credential: None,
            vsphere_credential: None,
            tls_client_credential: None,
            secret_credential: None,
            notify_destination: None,
            reuse,
        }
    };
    // Expecting no device while one exists, or another device than the one there, is refused.
    let there = tree
        .create_device(&NewDevice::new(ParentRef::Group(s.group), "there", address))
        .await?;
    assert_eq!(
        tree.discovery_device(s.probe, address).await?.map(|d| d.id),
        Some(there.id)
    );
    for expected in [None, Some(s.device)] {
        let r = tree
            .apply_discovered(&discovered(Reuse::Exactly(expected)))
            .await;
        assert!(matches!(r, Err(Error::Conflict(_))), "{expected:?}: {r:?}");
    }
    assert!(tree.sensors_of_device(there.id).await?.is_empty());
    assert_eq!(tree.device(there.id).await?.master_sensor_id, None);
    // Held to the device that is there, it merges.
    let ok = tree
        .apply_discovered(&discovered(Reuse::Exactly(Some(there.id))))
        .await?;
    assert_eq!(ok.device_id, there.id);
    assert!(!ok.device_created && ok.master_set);
    Ok(())
}

#[tokio::test]
async fn anomaly_settings_round_trip_and_bump_the_revision() -> R {
    let db = db().await;
    let store = db.store();
    let tree = store.tree();
    let s = small_tree(store).await;

    let before = tree.revision().await?;
    let mut upd = SensorUpdate::from(&tree.sensor(s.http).await?);
    let settings = AnomalySettings {
        direction: AnomalyDirection::Both,
        min_deviation: 1_000_000.0,
        ..AnomalySettings::default()
    };
    upd.channel_anomaly
        .insert(ChannelKey::new("in_bps"), settings);
    let sensor = tree.update_sensor(s.http, 1, &upd).await?;
    assert_eq!(sensor, tree.sensor(s.http).await?);
    assert_eq!(
        sensor.channel_anomaly.get(&ChannelKey::new("in_bps")),
        Some(&settings)
    );
    assert_eq!(sensor.anomaly_rebaseline_at, None);
    assert!(tree.revision().await? > before);

    // An update from the stored sensor keeps the overrides; the re-baseline moment is set apart.
    let at = crate::t0();
    let before = tree.revision().await?;
    let rebased = tree.set_anomaly_rebaseline(s.http, at).await?;
    assert_eq!(rebased.anomaly_rebaseline_at, Some(at));
    assert_eq!(rebased.channel_anomaly, sensor.channel_anomaly);
    assert!(rebased.version > sensor.version);
    assert!(tree.revision().await? > before);
    let again = tree
        .update_sensor(s.http, rebased.version, &SensorUpdate::from(&rebased))
        .await?;
    assert_eq!(again.anomaly_rebaseline_at, Some(at));

    let missing = tree.set_anomaly_rebaseline(SensorId::new(), at).await;
    assert!(
        matches!(missing, Err(Error::NotFound { .. })),
        "{missing:?}"
    );
    Ok(())
}

#[tokio::test]
async fn stored_baselines_are_read_back_and_a_missing_one_is_none() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let read = store.baselines_read();
    assert_eq!(read.get(s.http, "in_bps").await?, None);

    sqlx::query(
        "INSERT INTO channel_baselines (sensor_id, channel_key, mode, learned_days, computed_at,
                                        lower, usual, upper)
         VALUES ($1, 'in_bps', 'weekly', 30, now(),
                 array_fill(1::real, ARRAY[2016]), array_fill(5::real, ARRAY[2016]),
                 array_fill(9::real, ARRAY[2016]))",
    )
    .bind(s.http.0)
    .execute(db.pool())
    .await?;
    let got = read.get(s.http, "in_bps").await?.expect("stored");
    assert_eq!(got.mode, BaselineMode::Weekly);
    assert_eq!(got.learned_days, 30);
    assert_eq!(got.usual.len(), 2016);
    assert_eq!(got.upper[7], 9.0);
    Ok(())
}
