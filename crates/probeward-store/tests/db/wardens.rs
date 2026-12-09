use crate::{R, db, incident, secs, small_tree, t0};
use probeward_model::{
    Credential, MAX_EVENTS_PER_SESSION, NodeSettings, Playbook, PlaybookId, SessionEventKind,
    SessionHost, SessionId, SessionState, WardenId, WardenMode, WardenPolicy,
};
use probeward_store::{
    Error, NewMaintenanceSession, NewSessionEvent, NewWarden, NodeRef, Release, ReleaseRecord,
    SessionChange, SessionQuery, SessionStepKind, Store, Visible,
};

fn warden(probe: probeward_model::ProbeId, hash: u8) -> NewWarden {
    NewWarden {
        id: WardenId::new(),
        probe_id: probe,
        name: "warden".into(),
        token_hash: [hash; 32],
        token_prefix: "abcd".into(),
        created_at: t0(),
    }
}

fn playbook(name: &str) -> Playbook {
    serde_json::from_value(serde_json::json!({"name": name, "body": "A web server."}))
        .expect("playbook")
}

struct Fixture {
    store: Store,
    _db: probeward_store::testkit::TestDatabase,
    s: crate::Small,
    warden: WardenId,
    incident: probeward_model::IncidentId,
}

async fn fixture() -> Fixture {
    let db = db().await;
    let store = db.store().clone();
    let s = small_tree(&store).await;
    let w = store
        .wardens()
        .create(&warden(s.probe, 1))
        .await
        .expect("w");
    let i = store
        .incidents()
        .open(&incident(s.ping, t0()))
        .await
        .expect("incident");
    Fixture {
        store,
        _db: db,
        s,
        warden: w.id,
        incident: i.id,
    }
}

fn session(
    f: &Fixture,
    hosts: Vec<SessionHost>,
    at: probeward_model::Timestamp,
) -> NewMaintenanceSession {
    NewMaintenanceSession {
        id: SessionId::new(),
        incident_id: f.incident,
        sensor_id: f.s.ping,
        device_id: f.s.device,
        probe_id: f.s.probe,
        warden_id: f.warden,
        mode: WardenMode::Report,
        harness: None,
        playbook_id: None,
        playbook: None,
        hosts,
        created_at: at,
        deadline_at: at + secs(600),
    }
}

fn host(credential: Option<probeward_model::CredentialId>) -> SessionHost {
    SessionHost {
        role: "incident".into(),
        device: probeward_model::DeviceId::new(),
        name: "web-1".into(),
        address: "192.0.2.10".into(),
        ssh_port: 22,
        credential,
        host_key: None,
    }
}

#[tokio::test]
async fn one_warden_per_probe_found_by_its_hash() -> R {
    let f = fixture().await;
    let again = f.store.wardens().create(&warden(f.s.probe, 2)).await;
    assert!(matches!(again, Err(Error::Conflict(_))), "{again:?}");
    let (w, stored) = f
        .store
        .wardens()
        .find_by_hash(&[1; 32])
        .await?
        .ok_or("not found")?;
    assert_eq!((w.id, stored), (f.warden, [1; 32]));
    f.store
        .wardens()
        .rotate_token(f.warden, &[3; 32], "efgh", t0())
        .await?;
    assert!(f.store.wardens().find_by_hash(&[1; 32]).await?.is_none());
    assert!(f.store.wardens().find_by_hash(&[3; 32]).await?.is_some());
    Ok(())
}

#[tokio::test]
async fn a_claim_takes_the_oldest_once_and_skips_those_past_their_deadline() -> R {
    let f = fixture().await;
    let ms = f.store.maintenance_sessions();
    let late = ms.create(&session(&f, vec![], t0() - secs(700))).await?;
    let first = ms.create(&session(&f, vec![], t0())).await?;
    let second = ms.create(&session(&f, vec![], t0() + secs(1))).await?;
    let now = t0() + secs(2);
    let (a, b) = tokio::join!(
        ms.claim(f.warden, now, now + secs(900), now + secs(300)),
        ms.claim(f.warden, now, now + secs(900), now + secs(300)),
    );
    let mut got = vec![a?.ok_or("a")?.id, b?.ok_or("b")?.id];
    got.sort_by_key(|i| i.0);
    let mut want = vec![first.id, second.id];
    want.sort_by_key(|i| i.0);
    assert_eq!(got, want);
    assert!(
        ms.claim(f.warden, now, now + secs(900), now + secs(300))
            .await?
            .is_none()
    );
    let s = ms.get(first.id).await?;
    assert_eq!(s.state, SessionState::Running);
    assert_eq!(s.step, Some(SessionStepKind::Investigate));
    assert_eq!(s.deadline_at, now + secs(900));
    assert_eq!(ms.get(late.id).await?.state, SessionState::Queued);
    assert_eq!(ms.due(now).await?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn credentials_are_released_once_per_step_and_only_when_flagged() -> R {
    let f = fixture().await;
    let dir = tempfile::tempdir()?;
    let vault = f
        .store
        .open_vault(&dir.path().join("vault.key"), t0())
        .await?;
    let ssh = Credential::SshPassword {
        username: "root".into(),
        password: "x".repeat(20),
    };
    let flagged = vault.create("flagged", &ssh, t0()).await?;
    let plain = vault.create("plain", &ssh, t0()).await?;
    vault.set_warden_release(flagged.id, true, t0()).await?;
    assert!(vault.meta(flagged.id).await?.warden_release);
    let ms = f.store.maintenance_sessions();
    let s = ms
        .create(&session(
            &f,
            vec![host(Some(flagged.id)), host(Some(plain.id))],
            t0(),
        ))
        .await?;
    // Not claimed yet: nothing to release.
    assert!(matches!(
        ms.begin_release(s.id, f.warden, t0()).await?,
        Release::NotHeld(_)
    ));
    ms.claim(f.warden, t0(), t0() + secs(900), t0() + secs(300))
        .await?;
    // Another Warden learns nothing.
    assert!(matches!(
        ms.begin_release(s.id, WardenId::new(), t0()).await?,
        Release::NotFound
    ));
    match ms.begin_release(s.id, f.warden, t0() + secs(1)).await? {
        Release::Granted {
            credentials, step, ..
        } => {
            assert_eq!(credentials, vec![flagged.id]);
            assert_eq!(step, SessionStepKind::Investigate);
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        ms.begin_release(s.id, f.warden, t0() + secs(2)).await?,
        Release::AlreadyReleased(_)
    ));
    assert_eq!(ms.get(s.id).await?.released_ids(), vec![flagged.id]);
    // A release whose values could not be read is taken back, and may be asked for again.
    let record = ReleaseRecord {
        step: SessionStepKind::Investigate,
        at: t0() + secs(1),
        credentials: vec![flagged.id],
    };
    let other = ReleaseRecord {
        at: t0() + secs(3),
        ..record.clone()
    };
    assert!(
        !ms.withdraw_release(s.id, &other).await?,
        "not the record appended"
    );
    assert!(ms.withdraw_release(s.id, &record).await?);
    assert!(ms.get(s.id).await?.releases.is_empty());
    assert!(!ms.withdraw_release(s.id, &record).await?, "only once");
    assert!(matches!(
        ms.begin_release(s.id, f.warden, t0() + secs(4)).await?,
        Release::Granted { .. }
    ));
    // Past the deadline it is over.
    assert!(matches!(
        ms.begin_release(s.id, f.warden, t0() + secs(901)).await?,
        Release::Over(_)
    ));
    Ok(())
}

#[tokio::test]
async fn transitions_happen_only_from_the_expected_state() -> R {
    let f = fixture().await;
    let ms = f.store.maintenance_sessions();
    let s = ms.create(&session(&f, vec![], t0())).await?;
    let cancel = SessionChange {
        state: Some(SessionState::Cancelled),
        finished_at: Some(t0()),
        reason: Some("recovered by itself".into()),
        ..Default::default()
    };
    assert!(
        ms.transition(s.id, &[SessionState::Running], &cancel)
            .await?
            .is_none()
    );
    let done = ms
        .transition(s.id, &[SessionState::Queued], &cancel)
        .await?
        .ok_or("moved")?;
    assert_eq!(done.state, SessionState::Cancelled);
    assert_eq!(done.reason.as_deref(), Some("recovered by itself"));
    assert!(!ms.open_for_device(f.s.device).await?);
    assert_eq!(ms.created_for_device_since(f.s.device, t0()).await?, 1);
    Ok(())
}

#[tokio::test]
async fn events_are_numbered_and_capped() -> R {
    let f = fixture().await;
    let ms = f.store.maintenance_sessions();
    let s = ms.create(&session(&f, vec![], t0())).await?;
    let ev = |n: usize| NewSessionEvent {
        at: t0(),
        kind: SessionEventKind::Diagnostic,
        summary: format!("step {n}"),
        role: None,
        detail: String::new(),
    };
    let batch: Vec<_> = (0..MAX_EVENTS_PER_SESSION - 1).map(ev).collect();
    assert_eq!(ms.append_events(s.id, &batch).await?, batch.len());
    assert_eq!(ms.append_events(s.id, &[ev(1), ev(2)]).await?, 1);
    let all = ms.events(s.id).await?;
    assert_eq!(all.len(), MAX_EVENTS_PER_SESSION);
    assert_eq!(
        all.last().map(|e| e.seq),
        Some(MAX_EVENTS_PER_SESSION as i32)
    );
    Ok(())
}

#[tokio::test]
async fn finished_sessions_are_pruned_and_open_ones_kept() -> R {
    let f = fixture().await;
    let ms = f.store.maintenance_sessions();
    let old = ms.create(&session(&f, vec![], t0())).await?;
    let open = ms.create(&session(&f, vec![], t0())).await?;
    ms.transition(
        old.id,
        &[SessionState::Queued],
        &SessionChange {
            state: Some(SessionState::Expired),
            finished_at: Some(t0()),
            ..Default::default()
        },
    )
    .await?;
    assert_eq!(ms.prune_finished_before(t0() + secs(1)).await?, 1);
    assert!(ms.find(old.id).await?.is_none());
    assert!(ms.find(open.id).await?.is_some());
    let page = ms
        .list(&SessionQuery {
            incident: Some(f.incident),
            sensor: None,
            states: None,
            after: None,
            limit: 10,
            visible: Visible::everything(),
        })
        .await?;
    assert_eq!(page.items.len(), 1);
    Ok(())
}

#[tokio::test]
async fn a_playbook_named_by_a_setting_cannot_be_deleted() -> R {
    let f = fixture().await;
    let pb = f.store.playbooks();
    let a = pb.create(PlaybookId::new(), &playbook("Web"), t0()).await?;
    let dup = pb.create(PlaybookId::new(), &playbook(" web "), t0()).await;
    assert!(matches!(dup, Err(Error::Conflict(_))), "{dup:?}");
    let group = f.store.tree().group(f.s.group).await?;
    let settings = NodeSettings {
        warden: Some(WardenPolicy {
            mode: WardenMode::Propose,
            playbook: Some(a.id),
            harness: None,
            start_delay_secs: 0,
        }),
        ..Default::default()
    };
    f.store
        .tree()
        .update_group(
            f.s.group,
            group.version,
            &probeward_store::GroupUpdate {
                name: group.name.clone(),
                settings,
                position: group.position,
            },
        )
        .await?;
    let used = pb.usage(a.id).await?;
    assert_eq!(used.len(), 1);
    assert_eq!(used[0].node_kind, "group");
    assert!(matches!(
        pb.delete(a.id, a.version).await,
        Err(Error::Conflict(_))
    ));
    let path = f
        .store
        .tree()
        .path_to_root(NodeRef::Group(f.s.group))
        .await?;
    assert_eq!(
        path[0].settings.warden.as_ref().and_then(|w| w.playbook),
        Some(a.id)
    );
    Ok(())
}
