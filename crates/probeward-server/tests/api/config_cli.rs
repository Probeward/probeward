//! The `probeward admin export` and `import` commands, through the functions behind them: a
//! configuration kept in a directory, edited there, planned and applied.

use crate::common::{App, R};
use crate::config_import::small;
use probeward_server::configfiles::cli::{ImportArgs, export, import, read_dir};
use probeward_server::configfiles::doc::Layout;
use probeward_server::configfiles::import::Options;

#[tokio::test]
async fn edit_a_limit_in_a_file_plan_and_apply() -> R {
    let app = App::new().await;
    let s = small(&app).await;
    let mut c = app.admin().await;
    let _ = &mut c;
    let dir = tempfile::tempdir()?;
    let msg = export(&app.state, dir.path(), "tree", None, Layout::Directory).await?;
    assert!(msg.contains("written"), "{msg}");
    let device = dir.path().join("sites/local/edge/fw.device.yaml");
    let text = std::fs::read_to_string(&device)?;
    assert!(text.contains("name: Ping"));

    // Exporting again changes nothing on disk.
    let again = export(&app.state, dir.path(), "tree", None, Layout::Directory).await?;
    assert!(again.contains("0 written"), "{again}");

    // Edit a limit by hand: add an override to the Ping sensor.
    let edited = text.replacen(
        "kind: ping\n",
        "kind: ping\n    limits:\n      rtt_ms:\n        warn_max: 250\n",
        1,
    );
    assert_ne!(edited, text);
    std::fs::write(&device, &edited)?;
    let args = |apply: bool, plan_id: Option<String>, yes: bool| ImportArgs {
        dir: dir.path().to_path_buf(),
        options: Options::default(),
        apply,
        plan_id,
        yes,
        as_user: Some("admin".into()),
    };
    let planned = import(&app.state, args(false, None, false)).await?;
    assert!(planned.contains("limits.rtt_ms.warn_max"), "{planned}");
    assert!(planned.contains("Nothing was changed"), "{planned}");
    let id = planned
        .lines()
        .find_map(|l| l.strip_prefix("Plan "))
        .and_then(|l| l.split_whitespace().next())
        .expect("a plan id")
        .to_owned();
    assert!(
        app.state
            .store
            .tree()
            .sensor(s.ping)
            .await?
            .channel_limits
            .is_empty()
    );

    // Without a plan id or --yes, and not on a terminal, it refuses to apply.
    let refused = import(&app.state, args(true, None, false)).await;
    assert!(refused.is_err());
    // Someone who is not an administrator cannot be named.
    let mut bad = args(true, Some(id.clone()), false);
    bad.as_user = Some("nobody".into());
    assert!(import(&app.state, bad).await.is_err());
    // The plan that was shown applies, attributed to the administrator.
    let done = import(&app.state, args(true, Some(id), false)).await?;
    assert!(done.contains("Applied"), "{done}");
    assert_eq!(
        app.state
            .store
            .tree()
            .sensor(s.ping)
            .await?
            .channel_limits
            .len(),
        1
    );
    let actors: Vec<Option<String>> =
        sqlx::query_scalar("SELECT actor_name FROM audit_log WHERE action = 'sensor.update'")
            .fetch_all(app.db.pool())
            .await?;
    assert_eq!(actors, vec![Some("admin".to_owned())]);
    let via: Vec<String> =
        sqlx::query_scalar("SELECT after->>'via' FROM audit_log WHERE action = 'config.import'")
            .fetch_all(app.db.pool())
            .await?;
    assert_eq!(via, vec!["command line".to_owned()]);

    // A plan id that no longer matches is refused.
    std::fs::write(&device, edited.replace("250", "260"))?;
    let stale = import(
        &app.state,
        ImportArgs {
            plan_id: Some("0".repeat(64)),
            ..args(true, None, false)
        },
    )
    .await;
    assert!(
        stale
            .unwrap_err()
            .contains("not what applying now would do")
    );

    // A device that is gone from the files is gone from the directory on the next export.
    let tree = app.state.store.tree();
    let dev = tree.device(s.device).await?;
    tree.delete(probeward_store::NodeRef::Device(s.device), dev.version)
        .await?;
    export(&app.state, dir.path(), "tree", None, Layout::Directory).await?;
    assert!(!device.exists());
    assert!(read_dir(dir.path())?.contains_key("probeward.yaml"));
    Ok(())
}

#[tokio::test]
async fn export_leaves_other_files_alone_and_rejects_nonsense() -> R {
    let app = App::new().await;
    small(&app).await;
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("README.md"), "keep me")?;
    std::fs::create_dir(dir.path().join(".git"))?;
    std::fs::write(dir.path().join(".git/config"), "x")?;
    export(&app.state, dir.path(), "tree", None, Layout::Directory).await?;
    assert_eq!(
        std::fs::read_to_string(dir.path().join("README.md"))?,
        "keep me"
    );
    assert!(dir.path().join(".git/config").exists());
    assert!(
        export(&app.state, dir.path(), "group", None, Layout::Directory)
            .await
            .is_err()
    );
    assert!(
        export(&app.state, dir.path(), "banana", None, Layout::Directory)
            .await
            .is_err()
    );
    // A symbolic link in the directory is refused, not followed.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/etc/passwd", dir.path().join("sites/link.yaml"))?;
        assert!(read_dir(dir.path()).unwrap_err().contains("symbolic link"));
    }
    Ok(())
}
