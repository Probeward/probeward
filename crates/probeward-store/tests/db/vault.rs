use crate::{R, db, small_tree, t0};
use probeward_model::{Credential, CredentialId, NodeSettings, UserId};
use probeward_store::vault::{MasterKey, Vault, VaultError};
use probeward_store::{DestinationKind, Error, NewDestination, NewUser, NodeRef, Role};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const SECRET: &str = "s3cr3t-community-Zq81";
const SSH_PASSWORD: &str = "hunter2-but-longer-77";

fn community() -> Credential {
    Credential::SnmpV2c {
        community: SECRET.into(),
    }
}

fn ssh() -> Credential {
    Credential::SshPassword {
        username: "monitor".into(),
        password: SSH_PASSWORD.into(),
    }
}

fn assert_no_secret(text: &str) {
    assert!(!text.contains(SECRET), "secret leaked: {text}");
    assert!(!text.contains(SSH_PASSWORD), "secret leaked: {text}");
}

fn vault_err(r: Result<impl std::fmt::Debug, Error>) -> VaultError {
    match r {
        Err(Error::Vault(v)) => v,
        other => panic!("expected a vault error, got {other:?}"),
    }
}

#[tokio::test]
async fn first_start_creates_a_private_key_file_and_round_trips() -> R {
    let db = db().await;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("vault.key");
    let vault = db.store().open_vault(&path, t0()).await?;
    let meta = std::fs::metadata(&path)?;
    assert_eq!(meta.len(), 32);
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);

    let a = vault.create("core switches", &community(), t0()).await?;
    let b = vault.create("linux hosts", &ssh(), t0()).await?;
    assert_eq!(vault.reveal(a.id).await?, community());
    assert_eq!(vault.reveal(b.id).await?, ssh());
    assert_eq!(a.kind, "snmp_v2c");
    let dup = vault.create("Core Switches", &ssh(), t0()).await;
    assert!(matches!(dup, Err(Error::Conflict(_))), "{dup:?}");

    // The ciphertext does not contain the plaintext.
    let blob: Vec<u8> = sqlx::query_scalar("SELECT ciphertext FROM credentials WHERE id = $1")
        .bind(a.id.0)
        .fetch_one(db.pool())
        .await?;
    assert!(!blob.windows(SECRET.len()).any(|w| w == SECRET.as_bytes()));

    // Update the value and the name.
    let new = Credential::SnmpV2c {
        community: "other-community".into(),
    };
    let m = vault.update(a.id, Some("core"), Some(&new), t0()).await?;
    assert_eq!(m.name, "core");
    assert_eq!(vault.reveal(a.id).await?, new);
    let renamed = vault.update(b.id, Some("ssh"), None, t0()).await?;
    assert_eq!(renamed.name, "ssh");
    assert_eq!(vault.reveal(b.id).await?, ssh());

    // Reopening with the same file works.
    drop(vault);
    let again = db.store().open_vault(&path, t0()).await?;
    assert_eq!(again.reveal(b.id).await?, ssh());
    Ok(())
}

#[tokio::test]
async fn flipped_bits_and_swapped_rows_are_detected() -> R {
    let db = db().await;
    let dir = tempfile::tempdir()?;
    let vault = db.store().open_vault(&dir.path().join("k"), t0()).await?;
    let a = vault.create("a", &community(), t0()).await?;
    let b = vault.create("b", &ssh(), t0()).await?;

    // Flip one bit in the ciphertext body.
    sqlx::query(
        "UPDATE credentials SET ciphertext = set_byte(ciphertext, 30, get_byte(ciphertext, 30) # 1)
         WHERE id = $1",
    )
    .bind(a.id.0)
    .execute(db.pool())
    .await?;
    let e = vault_err(vault.reveal(a.id).await);
    assert!(
        matches!(e, VaultError::Tampered { id } if id == a.id),
        "{e:?}"
    );
    assert_no_secret(&e.to_string());

    // Flip one bit in the wrapped data key of b.
    sqlx::query(
        "UPDATE credentials SET wrapped_key = set_byte(wrapped_key, 40, get_byte(wrapped_key, 40) # 128)
         WHERE id = $1",
    )
    .bind(b.id.0)
    .execute(db.pool())
    .await?;
    assert!(matches!(
        vault_err(vault.reveal(b.id).await),
        VaultError::Tampered { .. }
    ));

    // Two intact credentials with their encrypted columns swapped: each row's associated data
    // names its own id, so neither decrypts.
    let c = vault.create("c", &community(), t0()).await?;
    let d = vault.create("d", &ssh(), t0()).await?;
    sqlx::query(
        "UPDATE credentials t SET wrapped_key = s.wrapped_key, ciphertext = s.ciphertext
         FROM credentials s
         WHERE (t.id, s.id) IN (($1, $2), ($2, $1))",
    )
    .bind(c.id.0)
    .bind(d.id.0)
    .execute(db.pool())
    .await?;
    for id in [c.id, d.id] {
        let e = vault_err(vault.reveal(id).await);
        assert!(
            matches!(e, VaultError::Tampered { id: got } if got == id),
            "{e:?}"
        );
    }
    // Truncated blob.
    let e2 = vault.create("e", &community(), t0()).await?;
    sqlx::query(
        "UPDATE credentials SET ciphertext = substring(ciphertext from 1 for 10) WHERE id = $1",
    )
    .bind(e2.id.0)
    .execute(db.pool())
    .await?;
    assert!(matches!(
        vault_err(vault.reveal(e2.id).await),
        VaultError::Tampered { .. }
    ));
    Ok(())
}

#[tokio::test]
async fn a_wrong_or_missing_key_fails_loudly_at_start() -> R {
    let db = db().await;
    let dir = tempfile::tempdir()?;
    let right = dir.path().join("right.key");
    let vault = db.store().open_vault(&right, t0()).await?;
    let id = vault.create("a", &community(), t0()).await?.id;
    drop(vault);

    let wrong = dir.path().join("wrong.key");
    MasterKey::generate().write_new(&wrong)?;
    let e = vault_err(db.store().open_vault(&wrong, t0()).await);
    assert!(matches!(e, VaultError::WrongKey { .. }), "{e:?}");
    let msg = e.to_string();
    assert!(msg.contains("does not match"), "{msg}");

    let missing = dir.path().join("missing.key");
    let e = vault_err(db.store().open_vault(&missing, t0()).await);
    assert!(matches!(e, VaultError::KeyFileMissing { .. }), "{e:?}");
    assert!(
        !missing.exists(),
        "a missing key must not be replaced by a new one"
    );

    // A key check value that does not verify (the table was altered).
    sqlx::query("UPDATE vault_keys SET check_value = set_byte(check_value, 30, get_byte(check_value, 30) # 1)")
        .execute(db.pool())
        .await?;
    let e = vault_err(db.store().open_vault(&right, t0()).await);
    assert!(matches!(e, VaultError::KeyCheckFailed { .. }), "{e:?}");
    let _ = id;
    Ok(())
}

#[tokio::test]
async fn a_key_in_a_directory_that_does_not_exist_yet_creates_it_private() -> R {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("data").join("vault").join("vault.key");
    let key = MasterKey::generate();
    key.write_new(&path)?;
    assert_eq!(MasterKey::load(&path)?.id(), key.id());
    for d in [
        dir.path().join("data"),
        dir.path().join("data").join("vault"),
    ] {
        let mode = std::fs::metadata(&d)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "{}", d.display());
    }
    Ok(())
}

#[tokio::test]
async fn key_files_must_be_private_and_well_formed() -> R {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("k");
    let key = MasterKey::generate();
    key.write_new(&path)?;
    // Never overwrites an existing key.
    assert!(matches!(
        key.write_new(&path),
        Err(VaultError::KeyFileIo { .. })
    ));
    assert_eq!(MasterKey::load(&path)?.id(), key.id());

    for mode in [0o640, 0o604, 0o644] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
        let e = MasterKey::load(&path);
        assert!(
            matches!(e, Err(VaultError::KeyFilePermissions { .. })),
            "mode {mode:o}: {e:?}"
        );
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400))?;
    assert!(MasterKey::load(&path).is_ok());

    let short = dir.path().join("short");
    write_private(&short, &[7u8; 31])?;
    assert!(matches!(
        MasterKey::load(&short),
        Err(VaultError::KeyFileInvalid { .. })
    ));
    let long = dir.path().join("long");
    write_private(&long, &[7u8; 33])?;
    assert!(matches!(
        MasterKey::load(&long),
        Err(VaultError::KeyFileInvalid { .. })
    ));
    // Debug shows the id only.
    let dbg = format!("{key:?}");
    assert!(dbg.contains(key.id()) && dbg.contains("redacted"), "{dbg}");
    Ok(())
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

#[tokio::test]
async fn secrets_never_appear_in_debug_or_errors() -> R {
    let db = db().await;
    let dir = tempfile::tempdir()?;
    let vault = db.store().open_vault(&dir.path().join("k"), t0()).await?;
    let a = vault.create("a", &community(), t0()).await?;
    let b = vault.create("b", &ssh(), t0()).await?;
    let mut texts = vec![
        format!("{vault:?}"),
        format!("{a:?}"),
        format!("{:?}", vault.list().await?),
        format!("{:?}", vault.reveal(a.id).await?),
        format!("{:?}", vault.reveal(b.id).await?),
    ];
    sqlx::query("UPDATE credentials SET ciphertext = set_byte(ciphertext, 30, 0) WHERE id = $1")
        .bind(b.id.0)
        .execute(db.pool())
        .await?;
    let err = vault.reveal(b.id).await;
    texts.push(format!("{err:?}"));
    if let Err(e) = &err {
        texts.push(e.to_string());
    }
    let dup = vault.create("a", &ssh(), t0()).await;
    texts.push(format!("{dup:?}"));
    for t in &texts {
        assert_no_secret(t);
    }
    Ok(())
}

#[tokio::test]
async fn in_use_counts_and_delete_protection() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let dir = tempfile::tempdir()?;
    let vault = store.open_vault(&dir.path().join("k"), t0()).await?;
    let snmp = vault.create("snmp", &community(), t0()).await?;
    let hook = vault
        .create(
            "hook",
            &Credential::Secret {
                value: "https://hooks.example/abc".into(),
            },
            t0(),
        )
        .await?;
    let unused = vault.create("unused", &ssh(), t0()).await?;

    let tree = store.tree();
    let g = tree.group(s.group).await?;
    let settings = NodeSettings {
        snmp_credential: Some(snmp.id),
        ..NodeSettings::default()
    };
    tree.set_settings(NodeRef::Group(s.group), g.version, &settings)
        .await?;
    tree.set_settings(NodeRef::Device(s.device), 1, &settings)
        .await?;
    store
        .destinations()
        .create(&NewDestination {
            id: probeward_model::DestinationId::new(),
            name: "ops hook".into(),
            kind: DestinationKind::Webhook,
            config: serde_json::json!({}),
            credential_id: Some(hook.id),
            enabled: true,
        })
        .await?;

    let list = vault.list().await?;
    let uses = |id: CredentialId| list.iter().find(|m| m.id == id).map(|m| m.in_use);
    assert_eq!(uses(snmp.id), Some(2));
    assert_eq!(uses(hook.id), Some(1));
    assert_eq!(uses(unused.id), Some(0));

    let e = vault.delete(snmp.id).await;
    assert!(matches!(e, Err(Error::InUse { count: 2, .. })), "{e:?}");
    assert!(vault.delete(hook.id).await.is_err());
    vault.delete(unused.id).await?;
    assert!(matches!(
        vault.reveal(unused.id).await,
        Err(Error::NotFound { .. })
    ));
    Ok(())
}

#[tokio::test]
async fn the_smtp_login_in_global_settings_counts_as_a_use() -> R {
    let db = db().await;
    let store = db.store();
    let dir = tempfile::tempdir()?;
    let vault = store.open_vault(&dir.path().join("k"), t0()).await?;
    let login = vault
        .create(
            "smtp login",
            &Credential::Smtp {
                username: "mailer".into(),
                password: SSH_PASSWORD.into(),
            },
            t0(),
        )
        .await?;
    store
        .settings()
        .set_smtp(
            Some(&probeward_store::SmtpSettings {
                host: "smtp.example.org".into(),
                port: 587,
                from: "probeward@example.org".into(),
                tls: probeward_store::SmtpTls::StartTls,
                credential_id: Some(login.id),
            }),
            t0(),
        )
        .await?;

    assert_eq!(vault.meta(login.id).await?.in_use, 1);
    let e = vault.delete(login.id).await;
    assert!(matches!(e, Err(Error::InUse { count: 1, .. })), "{e:?}");

    store.settings().set_smtp(None, t0()).await?;
    vault.delete(login.id).await?;
    Ok(())
}

#[tokio::test]
async fn totp_secrets_are_vaulted_and_hidden_from_the_list() -> R {
    let db = db().await;
    let store = db.store();
    let dir = tempfile::tempdir()?;
    let vault = store.open_vault(&dir.path().join("k"), t0()).await?;
    let user = store
        .users()
        .create(&NewUser {
            id: UserId::new(),
            username: "admin".into(),
            display_name: None,
            password_hash: "$argon2id$v=19$placeholder".into(),
            role: Some(Role::Admin),
        })
        .await?;
    assert!(vault.reveal_totp_secret(user.id).await?.is_none());
    vault
        .set_totp_secret(user.id, "JBSWY3DPEHPK3PXP", t0())
        .await?;
    store.users().set_totp_enabled(user.id, true).await?;
    assert_eq!(
        vault
            .reveal_totp_secret(user.id)
            .await?
            .as_deref()
            .map(String::as_str),
        Some("JBSWY3DPEHPK3PXP")
    );
    assert!(vault.list().await?.is_empty());
    // Replacing keeps one secret per user.
    vault
        .set_totp_secret(user.id, "KRSXG5CTMVRXEZLU", t0())
        .await?;
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM credentials WHERE purpose = 'totp'")
        .fetch_one(db.pool())
        .await?;
    assert_eq!(n, 1);
    store.users().set_totp_enabled(user.id, false).await?;
    vault.clear_totp_secret(user.id).await?;
    assert!(vault.reveal_totp_secret(user.id).await?.is_none());
    Ok(())
}

#[tokio::test]
async fn master_key_rotation_rewraps_everything_in_one_step() -> R {
    let db = db().await;
    let dir = tempfile::tempdir()?;
    let old_path = dir.path().join("old.key");
    let mut vault = db.store().open_vault(&old_path, t0()).await?;
    let mut ids = Vec::new();
    for i in 0..20 {
        ids.push(vault.create(&format!("c{i}"), &community(), t0()).await?.id);
    }
    let old_id = vault.key_id().to_owned();
    let before: Vec<Vec<u8>> = sqlx::query_scalar("SELECT ciphertext FROM credentials ORDER BY id")
        .fetch_all(db.pool())
        .await?;

    let new_path = dir.path().join("new.key");
    let new_key = MasterKey::generate();
    new_key.write_new(&new_path)?;
    let new_id = new_key.id().to_owned();
    let report = vault.rotate_master_key(new_key, t0()).await?;
    assert_eq!(report.credentials_rewrapped, 20);
    assert_eq!(vault.key_id(), new_id);
    for id in &ids {
        assert_eq!(vault.reveal(*id).await?, community());
    }
    // Only data keys were re-wrapped; the bulk ciphertext is unchanged.
    let after: Vec<Vec<u8>> = sqlx::query_scalar("SELECT ciphertext FROM credentials ORDER BY id")
        .fetch_all(db.pool())
        .await?;
    assert_eq!(before, after);
    let active: Vec<String> = sqlx::query_scalar("SELECT key_id FROM vault_keys WHERE active")
        .fetch_all(db.pool())
        .await?;
    assert_eq!(active, std::slice::from_ref(&new_id));

    // The old file no longer opens this database; the new one does.
    let e = vault_err(db.store().open_vault(&old_path, t0()).await);
    assert!(matches!(e, VaultError::WrongKey { .. }), "{e:?}");
    let reopened = db.store().open_vault(&new_path, t0()).await?;
    assert_eq!(reopened.reveal(ids[0]).await?, community());
    assert_ne!(old_id, new_id);
    Ok(())
}

#[tokio::test]
async fn rotation_is_all_or_nothing() -> R {
    let db = db().await;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("k");
    let mut vault = db.store().open_vault(&path, t0()).await?;
    let good = vault.create("good", &community(), t0()).await?;
    let bad = vault.create("bad", &ssh(), t0()).await?;
    sqlx::query("UPDATE credentials SET wrapped_key = set_byte(wrapped_key, 40, 0) WHERE id = $1")
        .bind(bad.id.0)
        .execute(db.pool())
        .await?;
    let r = vault.rotate_master_key(MasterKey::generate(), t0()).await;
    assert!(r.is_err(), "rotation over a damaged row must fail");
    // Nothing changed: the old key still opens and decrypts.
    drop(vault);
    let v: Vault = db.store().open_vault(&path, t0()).await?;
    assert_eq!(v.reveal(good.id).await?, community());
    Ok(())
}

fn reference() -> probeward_model::CredentialReference {
    serde_json::from_value(serde_json::json!({
        "kind": "ssh_password",
        "store": "openbao",
        "mount": "secret",
        "path": "probeward/linux",
        "fields": {"username": "user", "password": "password"}
    }))
    .expect("reference")
}

#[tokio::test]
async fn a_reference_is_kept_in_the_clear_and_switches_to_a_held_value_and_back() -> R {
    use probeward_store::vault::{NewValue, Stored};
    let db = db().await;
    let dir = tempfile::tempdir()?;
    let mut vault = db
        .store()
        .open_vault(&dir.path().join("vault.key"), t0())
        .await?;
    let held = vault.create("held", &community(), t0()).await?;
    let r = vault
        .create_reference("from the store", &reference(), t0())
        .await?;
    assert_eq!(r.kind, "ssh_password");
    assert_eq!(r.source, "openbao");
    assert_eq!(r.reference.as_ref(), Some(&reference()));
    assert_eq!(r.resolved_at, None);
    assert_eq!(held.source, "vault");
    assert!(held.reference.is_none());
    assert!(matches!(vault.load(r.id).await?, Stored::Reference(x) if x == reference()));
    assert!(matches!(vault.reveal(r.id).await, Err(Error::Invalid(_))));
    let sealed: (Option<Vec<u8>>, Option<String>) =
        sqlx::query_as("SELECT ciphertext, key_id FROM credentials WHERE id = $1")
            .bind(r.id.0)
            .fetch_one(db.pool())
            .await?;
    assert_eq!(sealed, (None, None), "a reference has no sealed value");

    // Only the time of a read is kept, never earlier than one already noted.
    let later = t0() + chrono::TimeDelta::seconds(60);
    vault.mark_resolved(r.id, later).await?;
    vault.mark_resolved(r.id, t0()).await?;
    vault.mark_resolved(held.id, later).await?;
    assert_eq!(vault.meta(r.id).await?.resolved_at, Some(later));
    assert_eq!(vault.meta(held.id).await?.resolved_at, None);

    // Key rotation leaves references alone.
    let new_key = MasterKey::generate();
    new_key.write_new(&dir.path().join("new.key"))?;
    let report = vault.rotate_master_key(new_key, t0()).await?;
    assert_eq!(report.credentials_rewrapped, 1);

    // Held, then a reference again; the kind follows the value.
    let m = vault
        .update_value(r.id, None, Some(NewValue::Held(&ssh())), t0())
        .await?;
    assert_eq!((m.source.as_str(), m.reference.is_none()), ("vault", true));
    assert_eq!(vault.reveal(r.id).await?, ssh());
    let m = vault
        .update_value(
            held.id,
            Some("now a reference"),
            Some(NewValue::Reference(&reference())),
            t0(),
        )
        .await?;
    assert_eq!(m.kind, "ssh_password");
    assert_eq!(m.source, "openbao");
    let left: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT ciphertext FROM credentials WHERE id = $1")
            .bind(held.id.0)
            .fetch_one(db.pool())
            .await?;
    assert_eq!(left, None, "the old sealed value is removed");
    let dump: Vec<String> = sqlx::query_scalar("SELECT row_to_json(c)::text FROM credentials c")
        .fetch_all(db.pool())
        .await?;
    for row in dump {
        assert_no_secret(&row);
    }

    // The database refuses a row that is half one and half the other.
    let bad = sqlx::query(
        "UPDATE credentials SET reference = '{}'::jsonb, source = 'vault' WHERE id = $1",
    )
    .bind(r.id.0)
    .execute(db.pool())
    .await;
    assert!(bad.is_err());
    Ok(())
}
