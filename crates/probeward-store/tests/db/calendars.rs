use crate::{R, db, small_tree, t0};
use probeward_model::{
    DestinationId, LocalTime, MaintenanceAdjustment, MaintenanceWindowId, NodeSettings, NotifyRule,
    ScheduleChoice, ScheduleId, ScheduleSpec, Weekday, WeeklyRange, WindowTiming,
};
use probeward_store::{
    Error, MaintenanceWindowUpdate, NewMaintenanceWindow, NewSchedule, NodeRef, SensorStatus,
    StatusMaintenance, StatusOutsideSchedule,
};

fn office_hours() -> ScheduleSpec {
    ScheduleSpec {
        time_zone: "Europe/Sarajevo".into(),
        ranges: vec![WeeklyRange {
            days: vec![
                Weekday::Mon,
                Weekday::Tue,
                Weekday::Wed,
                Weekday::Thu,
                Weekday::Fri,
            ],
            start: LocalTime::new(8, 0).expect("time"),
            end: LocalTime::new(17, 0).expect("time"),
        }],
        exceptions: vec!["2026-12-25".parse().expect("date")],
    }
}

#[tokio::test]
async fn schedules_crud_names_and_users() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let schedules = store.schedules();
    let r0 = store.tree().revision().await?;
    let sc = schedules
        .create(&NewSchedule {
            id: ScheduleId::new(),
            name: "Office hours".into(),
            spec: office_hours(),
        })
        .await?;
    assert!(
        store.tree().revision().await? > r0,
        "schedules are configuration"
    );
    assert_eq!(schedules.get(sc.id).await?.spec, office_hours());
    let dup = schedules
        .create(&NewSchedule {
            id: ScheduleId::new(),
            name: "office HOURS".into(),
            spec: office_hours(),
        })
        .await;
    assert!(matches!(dup, Err(Error::Conflict(_))), "{dup:?}");

    let mut spec = office_hours();
    spec.exceptions.clear();
    let sc2 = schedules
        .update(sc.id, sc.version, "Business hours", &spec)
        .await?;
    assert_eq!(sc2.version, sc.version + 1);
    assert!(matches!(
        schedules.update(sc.id, sc.version, "Stale", &spec).await,
        Err(Error::VersionConflict { .. })
    ));

    assert!(schedules.users(sc.id).await?.is_empty());
    let device = store.tree().device(s.device).await?;
    let settings = NodeSettings {
        monitoring_schedule: Some(ScheduleChoice::Schedule(sc.id)),
        ..Default::default()
    };
    store
        .tree()
        .set_settings(NodeRef::Device(s.device), device.version, &settings)
        .await?;
    let ping = store.tree().sensor(s.ping).await?;
    let settings = NodeSettings {
        notify: Some(vec![NotifyRule {
            destination: DestinationId::new(),
            on_warning: false,
            schedule: Some(sc.id),
        }]),
        ..Default::default()
    };
    store
        .tree()
        .set_settings(NodeRef::Sensor(s.ping), ping.version, &settings)
        .await?;
    // A sensor that opts out does not use it.
    let http = store.tree().sensor(s.http).await?;
    let settings = NodeSettings {
        monitoring_schedule: Some(ScheduleChoice::Always),
        ..Default::default()
    };
    store
        .tree()
        .set_settings(NodeRef::Sensor(s.http), http.version, &settings)
        .await?;

    let users = schedules.users(sc.id).await?;
    assert_eq!(users.len(), 2, "{users:?}");
    assert_eq!(users[0].node, NodeRef::Device(s.device));
    assert_eq!(users[0].name, "web-1");
    assert!(users[0].monitoring && !users[0].notification);
    assert_eq!(users[1].node, NodeRef::Sensor(s.ping));
    assert!(!users[1].monitoring && users[1].notification);

    assert_eq!(schedules.list().await?.len(), 1);
    schedules.delete(sc.id).await?;
    assert!(matches!(
        schedules.get(sc.id).await,
        Err(Error::NotFound { .. })
    ));
    assert!(matches!(
        schedules.delete(sc.id).await,
        Err(Error::NotFound { .. })
    ));
    Ok(())
}

#[tokio::test]
async fn maintenance_windows_crud_and_cascade() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let windows = store.maintenance_windows();
    let r0 = store.tree().revision().await?;
    let once = WindowTiming::Once {
        start: t0(),
        end: t0() + chrono::Duration::hours(2),
    };
    let w = windows
        .create(&NewMaintenanceWindow {
            id: MaintenanceWindowId::new(),
            name: "Firmware upgrade".into(),
            reason: "Vendor advisory".into(),
            node: NodeRef::Device(s.device),
            timing: once.clone(),
            stop_polling: false,
            created_by: None,
        })
        .await?;
    assert!(store.tree().revision().await? > r0);
    assert_eq!(w.node, NodeRef::Device(s.device));
    assert_eq!(windows.get(w.id).await?.timing, once);

    let weekly = WindowTiming::Weekly {
        time_zone: "UTC".into(),
        days: vec![Weekday::Sun],
        start: LocalTime::new(2, 0).expect("time"),
        duration_minutes: 90,
    };
    let g = windows
        .create(&NewMaintenanceWindow {
            id: MaintenanceWindowId::new(),
            name: "Backups".into(),
            reason: String::new(),
            node: NodeRef::Group(s.group),
            timing: weekly.clone(),
            stop_polling: true,
            created_by: None,
        })
        .await?;
    let adj = MaintenanceAdjustment {
        occurrence_start: t0(),
        end: t0() + chrono::Duration::minutes(30),
    };
    let g2 = windows
        .update(
            g.id,
            g.version,
            &MaintenanceWindowUpdate {
                name: g.name.clone(),
                reason: "Ended early".into(),
                timing: weekly,
                adjustment: Some(adj),
                stop_polling: true,
            },
        )
        .await?;
    assert_eq!(g2.adjustment, Some(adj));
    assert_eq!(g2.version, g.version + 1);
    assert!(matches!(
        windows
            .update(
                g.id,
                g.version,
                &MaintenanceWindowUpdate {
                    name: "x".into(),
                    reason: String::new(),
                    timing: once.clone(),
                    adjustment: None,
                    stop_polling: false,
                },
            )
            .await,
        Err(Error::VersionConflict { .. })
    ));

    // A window on a node that does not exist is refused.
    let bad = windows
        .create(&NewMaintenanceWindow {
            id: MaintenanceWindowId::new(),
            name: "Nowhere".into(),
            reason: String::new(),
            node: NodeRef::Sensor(probeward_model::SensorId::new()),
            timing: once,
            stop_polling: false,
            created_by: None,
        })
        .await;
    assert!(matches!(bad, Err(Error::Invalid(_))), "{bad:?}");

    assert_eq!(windows.list().await?.len(), 2);
    // Deleting the device takes its windows with it.
    let device = store.tree().device(s.device).await?;
    store
        .tree()
        .delete(NodeRef::Device(s.device), device.version)
        .await?;
    let left = windows.list().await?;
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].id, g.id);
    windows.delete(g.id).await?;
    assert!(windows.list().await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn status_rows_carry_maintenance_and_schedule_handling() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let mut row = SensorStatus::unknown(s.ping, "not polled yet", t0());
    row.maintenance = Some(StatusMaintenance {
        window: MaintenanceWindowId::new(),
        name: "Patching".into(),
        until: t0() + chrono::Duration::hours(1),
        stop_polling: true,
    });
    let mut other = SensorStatus::unknown(s.http, "not polled yet", t0());
    other.outside_schedule = Some(StatusOutsideSchedule {
        schedule: ScheduleId::new(),
        name: "Office hours".into(),
        until: None,
    });
    store
        .sensor_statuses()
        .upsert(&[row.clone(), other.clone()])
        .await?;
    assert_eq!(
        store.sensor_statuses().get(s.ping).await?,
        Some(row.clone())
    );
    assert_eq!(store.sensor_statuses().get(s.http).await?, Some(other));
    row.maintenance = None;
    store.sensor_statuses().upsert(&[row.clone()]).await?;
    assert_eq!(store.sensor_statuses().get(s.ping).await?, Some(row));
    Ok(())
}
