use crate::{R, db, small_tree, t0};
use probeward_model::{DestinationId, NodeSettings, NotifyRule};
use probeward_store::{
    DestinationKind, DestinationUpdate, Error, HeartbeatSettings, NewDestination, NodeRef,
    SmtpSettings, SmtpTls,
};

#[tokio::test]
async fn global_settings_have_defaults_and_typed_accessors() -> R {
    let db = db().await;
    let settings = db.store().settings();
    assert_eq!(settings.raw_retention_days().await?, 30);
    assert_eq!(settings.timeline_retention_days().await?, 365);
    assert_eq!(settings.audit_retention_days().await?, 730);
    settings.set_raw_retention_days(90, t0()).await?;
    assert_eq!(settings.raw_retention_days().await?, 90);
    assert!(matches!(
        settings.set_raw_retention_days(0, t0()).await,
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        settings.set_audit_retention_days(5000, t0()).await,
        Err(Error::Invalid(_))
    ));

    assert_eq!(settings.heartbeat().await?, None);
    let hb = HeartbeatSettings {
        url: "https://hc.example/ping/abc".into(),
        interval_secs: 60,
    };
    settings.set_heartbeat(Some(&hb), t0()).await?;
    assert_eq!(settings.heartbeat().await?, Some(hb));
    settings.set_heartbeat(None, t0()).await?;
    assert_eq!(settings.heartbeat().await?, None);

    let smtp = SmtpSettings {
        host: "mail.example".into(),
        port: 587,
        from: "probeward@example".into(),
        tls: SmtpTls::StartTls,
        credential_id: None,
    };
    settings.set_smtp(Some(&smtp), t0()).await?;
    assert_eq!(settings.smtp().await?, Some(smtp));
    settings
        .set_public_url(Some("https://mon.example"), t0())
        .await?;
    assert_eq!(
        settings.public_url().await?.as_deref(),
        Some("https://mon.example")
    );
    // A malformed stored value is reported, not silently defaulted.
    settings
        .set_json("raw_retention_days", &serde_json::json!("ninety"), t0())
        .await?;
    assert!(settings.raw_retention_days().await.is_err());
    assert!(settings.all().await?.len() >= 3);
    Ok(())
}

#[tokio::test]
async fn destinations_crud_and_rule_references() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let dests = store.destinations();
    let r0 = store.tree().revision().await?;
    let d = dests
        .create(&NewDestination {
            id: DestinationId::new(),
            name: "On-call email".into(),
            kind: DestinationKind::Email,
            config: serde_json::json!({"to": ["oncall@example"]}),
            credential_id: None,
            enabled: true,
        })
        .await?;
    assert!(
        store.tree().revision().await? > r0,
        "destinations are configuration"
    );
    assert_eq!(dests.get(d.id).await?.kind, DestinationKind::Email);
    let upd = DestinationUpdate {
        name: "On-call".into(),
        config: d.config.clone(),
        credential_id: None,
        enabled: false,
    };
    let d2 = dests.update(d.id, d.version, &upd).await?;
    assert!(!d2.enabled);
    assert!(matches!(
        dests.update(d.id, d.version, &upd).await,
        Err(Error::VersionConflict { .. })
    ));

    let g = store.tree().group(s.group).await?;
    let settings = NodeSettings {
        notify: Some(vec![NotifyRule {
            destination: d.id,
            on_warning: true,
            schedule: None,
        }]),
        ..NodeSettings::default()
    };
    store
        .tree()
        .set_settings(NodeRef::Group(s.group), g.version, &settings)
        .await?;
    store
        .tree()
        .set_settings(NodeRef::Sensor(s.ping), 1, &settings)
        .await?;
    assert_eq!(dests.rule_references(d.id).await?, 2);
    assert_eq!(dests.list().await?.len(), 1);
    dests.delete(d.id).await?;
    assert!(matches!(dests.get(d.id).await, Err(Error::NotFound { .. })));
    Ok(())
}
