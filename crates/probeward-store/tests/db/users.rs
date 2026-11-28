use crate::{R, db, secs, t0};
use probeward_model::UserId;
use probeward_store::{Error, NewSession, NewUser, Role, UserUpdate};

fn new_user(name: &str) -> NewUser {
    NewUser {
        id: UserId::new(),
        username: name.into(),
        display_name: Some(format!("{name} display")),
        password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA".into(),
        role: Some(Role::Operator),
    }
}

#[tokio::test]
async fn users_are_unique_case_insensitively_and_versioned() -> R {
    let db = db().await;
    let users = db.store().users();
    let u = users.create(&new_user("Alice")).await?;
    let dup = users.create(&new_user("alice")).await;
    assert!(matches!(dup, Err(Error::Conflict(_))), "{dup:?}");
    assert_eq!(users.by_username("ALICE").await?.map(|x| x.id), Some(u.id));
    assert_eq!(users.count().await?, 1);
    let upd = UserUpdate {
        display_name: None,
        role: Some(Role::Admin),
        disabled: false,
        break_glass: false,
    };
    let u2 = users.update(u.id, u.version, &upd).await?;
    assert_eq!(u2.role, Some(Role::Admin));
    let stale = users.update(u.id, u.version, &upd).await;
    assert!(
        matches!(stale, Err(Error::VersionConflict { .. })),
        "{stale:?}"
    );
    // The password hash is not shown by Debug.
    assert!(!format!("{u2:?}").contains("argon2"), "{u2:?}");
    // TOTP cannot be enabled without a stored secret.
    let e = users.set_totp_enabled(u.id, true).await;
    assert!(matches!(e, Err(Error::Invalid(_))), "{e:?}");
    Ok(())
}

#[tokio::test]
async fn sessions_store_only_a_hash_and_expire() -> R {
    let db = db().await;
    let store = db.store();
    let u = store.users().create(&new_user("bob")).await?;
    let token = "tok_0123456789abcdef0123456789abcdef"; // gitleaks:allow (test value)
    store
        .sessions()
        .create(&NewSession {
            token,
            user_id: u.id,
            created_at: t0(),
            expires_at: t0() + secs(3600),
            second_factor_passed: false,
            source_ip: Some("198.51.100.4".parse()?),
            user_agent: Some("test".into()),
            auth_method: "password",
        })
        .await?;
    let raw: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM sessions")
        .fetch_one(db.pool())
        .await?;
    assert_eq!(raw.len(), 32);
    assert!(
        !raw.windows(8)
            .any(|w| token.as_bytes().windows(8).any(|t| t == w))
    );

    let sessions = store.sessions();
    let (s, user) = sessions
        .find_valid(token, t0() + secs(10))
        .await?
        .ok_or("session")?;
    assert_eq!(user.id, u.id);
    assert!(!s.second_factor_passed);
    assert!(sessions.find_valid("other", t0()).await?.is_none());
    assert!(sessions.mark_second_factor_passed(token).await?);
    assert!(
        sessions
            .touch(token, t0() + secs(100), t0() + secs(7200))
            .await?
    );
    assert!(
        sessions
            .find_valid(token, t0() + secs(5000))
            .await?
            .is_some()
    );
    assert!(
        sessions
            .find_valid(token, t0() + secs(7201))
            .await?
            .is_none()
    );

    // A disabled user's sessions stop working.
    let u = store.users().get(u.id).await?;
    store
        .users()
        .update(
            u.id,
            u.version,
            &UserUpdate {
                display_name: None,
                role: u.role,
                disabled: true,
                break_glass: false,
            },
        )
        .await?;
    assert!(sessions.find_valid(token, t0() + secs(10)).await?.is_none());
    assert_eq!(sessions.purge_expired(t0() + secs(8000)).await?, 1);
    Ok(())
}

#[tokio::test]
async fn recovery_codes_are_single_use() -> R {
    let db = db().await;
    let users = db.store().users();
    let u = users.create(&new_user("carol")).await?;
    users
        .replace_recovery_codes(u.id, &["h1".into(), "h2".into()])
        .await?;
    assert!(users.consume_recovery_code(u.id, "h1", t0()).await?);
    assert!(!users.consume_recovery_code(u.id, "h1", t0()).await?);
    assert!(!users.consume_recovery_code(u.id, "nope", t0()).await?);
    assert_eq!(users.unused_recovery_codes(u.id).await?, ["h2"]);
    users.replace_recovery_codes(u.id, &["h3".into()]).await?;
    assert_eq!(users.unused_recovery_codes(u.id).await?, ["h3"]);
    users.delete(u.id).await?;
    assert!(matches!(users.get(u.id).await, Err(Error::NotFound { .. })));
    Ok(())
}

#[tokio::test]
async fn login_throttle_counts_failures_concurrently() -> R {
    let db = db().await;
    let store = db.store();
    let mut tasks = Vec::new();
    for i in 0..10 {
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            store
                .login_throttle()
                .record_failure("ip:203.0.113.9", t0() + secs(i))
                .await
        }));
    }
    for t in tasks {
        t.await??;
    }
    let st = store
        .login_throttle()
        .get("ip:203.0.113.9")
        .await?
        .ok_or("state")?;
    assert_eq!(st.consecutive_failures, 10);
    store.login_throttle().clear("ip:203.0.113.9").await?;
    assert!(
        store
            .login_throttle()
            .get("ip:203.0.113.9")
            .await?
            .is_none()
    );
    store
        .login_throttle()
        .record_failure("user:x", t0())
        .await?;
    assert_eq!(
        store
            .login_throttle()
            .purge_older_than(t0() + secs(1))
            .await?,
        1
    );
    Ok(())
}
