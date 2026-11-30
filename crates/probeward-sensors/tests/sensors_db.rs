//! The database query sensors against a scripted database client.

mod common;

use common::*;
use probeward_model::{Credential, FailureKind, Health};
use probeward_sensors::ProtoError;
use probeward_sensors::proto::db::{DbRequest, Engine, Login, TlsMode};
use probeward_sensors::testing::{FakeDb, Fakes, db_result};
use serde_json::{Value, json};
use std::sync::Arc;

fn login(v: &str) -> Credential {
    Credential::Secret { value: v.into() }
}

fn db(answers: Vec<Result<probeward_sensors::proto::db::DbResult, ProtoError>>) -> Fakes {
    let mut f = Fakes::new();
    f.db = Arc::new(FakeDb::new(answers));
    f
}

async fn run(
    kind: &str,
    params: Value,
    f: &Fakes,
    cred: Option<Credential>,
) -> probeward_sensors::PollOutput {
    build(kind, params).poll(&f.ctx(cred, at(0)), None).await
}

fn sent(f: &Fakes) -> DbRequest {
    f.db.requests().pop().expect("a request was sent")
}

#[tokio::test]
async fn it_reports_time_rows_and_the_first_value() {
    let f = db(vec![Ok(db_result(&["failed"], &[Some("3")], 5))]);
    let out = run(
        "postgres_query",
        json!({"query": "SELECT count(*) AS failed FROM jobs", "value_name": "Failed jobs"}),
        &f,
        Some(login("monitor:s3cret")),
    )
    .await;
    let c = channels(&out);
    assert_eq!(c["rows"], Some(5.0));
    assert_eq!(c["value"], Some(3.0));
    assert_eq!(c["response_ms"], Some(42.0));
    assert_eq!(c["query_ms"], Some(12.0));
    assert_eq!(verdict(&out), None);
    assert_eq!(message(&out), "5 rows, failed = 3");
    assert_channels_declared("postgres_query", &out);
    // The request carries what the parameters and the credential say, and the defaults.
    let req = sent(&f);
    assert_eq!(req.engine, Engine::Postgres);
    assert_eq!(req.addr.port(), 5432);
    assert_eq!(req.user, "monitor");
    assert_eq!(req.password.0, "s3cret");
    assert_eq!(req.tls, TlsMode::Required);
    assert!(req.verify_tls);
    assert_eq!(req.max_rows, 1000);
    assert_eq!(req.login, Login::Password);
    assert!(req.query.starts_with("SELECT count"));
    // The password is not in what the request prints.
    assert!(!format!("{req:?}").contains("s3cret"));
}

#[tokio::test]
async fn each_engine_has_its_own_port_and_login() {
    for (kind, port, engine) in [
        ("mysql_query", 3306, Engine::MySql),
        ("mssql_query", 1433, Engine::MsSql),
    ] {
        let f = db(vec![Ok(db_result(&["n"], &[Some("1")], 1))]);
        run(
            kind,
            json!({"query": "SELECT 1", "tls": "off"}),
            &f,
            Some(login("u:p")),
        )
        .await;
        let req = sent(&f);
        assert_eq!(
            (req.addr.port(), req.engine, req.tls),
            (port, engine, TlsMode::Off)
        );
    }
    // Windows authentication reads the domain from the user, and keeps a colon in the password.
    let f = db(vec![Ok(db_result(&["n"], &[Some("1")], 1))]);
    run(
        "mssql_query",
        json!({"query": "SELECT 1", "auth": "windows", "port": 14330}),
        &f,
        Some(login("GREEN\\svc-monitor:pa:ss")),
    )
    .await;
    let req = sent(&f);
    assert_eq!(req.addr.port(), 14330);
    assert_eq!(req.user, "svc-monitor");
    assert_eq!(req.password.0, "pa:ss");
    assert_eq!(
        req.login,
        Login::Ntlm {
            domain: "GREEN".into()
        }
    );
}

#[tokio::test]
async fn a_named_column_is_read_and_a_missing_one_is_a_configuration_failure() {
    let f = db(vec![Ok(db_result(
        &["id", "Pending"],
        &[Some("7"), Some("12.5")],
        1,
    ))]);
    let out = run(
        "mysql_query",
        json!({"query": "SELECT id, pending FROM q", "column": "pending"}),
        &f,
        Some(login("u:p")),
    )
    .await;
    assert_eq!(value(&out, "value"), 12.5);
    let out = run(
        "mysql_query",
        json!({"query": "SELECT id, pending FROM q", "column": "nope"}),
        &f,
        Some(login("u:p")),
    )
    .await;
    let (kind, m) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(m.contains("nope") && m.contains("id, Pending"), "{m}");
}

#[tokio::test]
async fn an_expected_value_is_compared_as_a_number_or_as_text() {
    let numeric = || db(vec![Ok(db_result(&["n"], &[Some("0")], 1))]);
    let ok = run(
        "postgres_query",
        json!({"query": "SELECT 0", "expected": 0}),
        &numeric(),
        Some(login("u:p")),
    )
    .await;
    assert_eq!(verdict(&ok), None);
    let bad = run(
        "postgres_query",
        json!({"query": "SELECT 0", "expected": 1}),
        &numeric(),
        Some(login("u:p")),
    )
    .await;
    assert_eq!(verdict(&bad), Some(Health::Down));
    assert_eq!(message(&bad), "n is 0 but 1 was expected");

    let text = || db(vec![Ok(db_result(&["state"], &[Some("streaming")], 1))]);
    let ok = run(
        "postgres_query",
        json!({"query": "SELECT 1", "expected": "streaming"}),
        &text(),
        Some(login("u:p")),
    )
    .await;
    assert_eq!(verdict(&ok), None);
    // The text is not a number, but with an expected value that is not a problem; the channel
    // is just unknown.
    assert!(is_unknown(&ok, "value"));
    let bad = run(
        "postgres_query",
        json!({"query": "SELECT 1", "expected": "on"}),
        &text(),
        Some(login("u:p")),
    )
    .await;
    assert_eq!(verdict(&bad), Some(Health::Down));
    // The booleans PostgreSQL prints are numbers for the channel and booleans for `expected`.
    let t = db(vec![Ok(db_result(&["ok"], &[Some("t")], 1))]);
    let out = run(
        "postgres_query",
        json!({"query": "SELECT true", "expected": true}),
        &t,
        Some(login("u:p")),
    )
    .await;
    assert_eq!(value(&out, "value"), 1.0);
    assert_eq!(verdict(&out), None);
}

#[tokio::test]
async fn no_rows_and_null_are_unknown_values_and_down_when_one_is_expected() {
    let none = || db(vec![Ok(db_result(&["n"], &[], 0))]);
    let out = run(
        "postgres_query",
        json!({"query": "SELECT 1 WHERE false"}),
        &none(),
        Some(login("u:p")),
    )
    .await;
    assert_eq!(channels(&out)["rows"], Some(0.0));
    assert!(is_unknown(&out, "value"));
    assert_eq!(verdict(&out), None);
    let out = run(
        "postgres_query",
        json!({"query": "SELECT 1 WHERE false", "expected": 1}),
        &none(),
        Some(login("u:p")),
    )
    .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(message(&out).contains("no rows"), "{}", message(&out));

    let null = db(vec![Ok(db_result(&["n"], &[None], 1))]);
    let out = run(
        "postgres_query",
        json!({"query": "SELECT NULL", "expected": 1}),
        &null,
        Some(login("u:p")),
    )
    .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(message(&out).contains("NULL"), "{}", message(&out));
}

#[tokio::test]
async fn a_value_that_is_not_a_number_is_said_so_in_the_message() {
    let f = db(vec![Ok(db_result(&["state"], &[Some("starting")], 1))]);
    let out = run(
        "postgres_query",
        json!({"query": "SELECT state FROM s"}),
        &f,
        Some(login("u:p")),
    )
    .await;
    assert!(is_unknown(&out, "value"));
    assert!(message(&out).contains("not a number"), "{}", message(&out));
}

#[tokio::test]
async fn failures_keep_the_kind_the_client_gave() {
    for kind in [
        FailureKind::AuthFailed,
        FailureKind::Timeout,
        FailureKind::Unreachable,
        FailureKind::Config,
    ] {
        let f = db(vec![Err(ProtoError::new(kind, "no"))]);
        let out = run(
            "mssql_query",
            json!({"query": "SELECT 1"}),
            &f,
            Some(login("u:p")),
        )
        .await;
        assert_eq!(failure(&out), (kind, "no".to_owned()));
    }
}

#[tokio::test]
async fn a_credential_that_is_not_a_login_is_a_configuration_failure() {
    let f = db(vec![Ok(db_result(&["n"], &[Some("1")], 1))]);
    for cred in [
        None,
        Some(login("no-colon")),
        Some(login(":nouser")),
        Some(Credential::SshPassword {
            username: "u".into(),
            password: "p".into(),
        }),
    ] {
        let out = run("postgres_query", json!({"query": "SELECT 1"}), &f, cred).await;
        let (kind, m) = failure(&out);
        assert_eq!(kind, FailureKind::Config);
        assert!(m.contains("user:password"), "{m}");
    }
    // Nothing was sent to the server.
    assert!(f.db.requests().is_empty());
}

#[tokio::test]
async fn the_device_host_name_is_the_name_the_certificate_is_checked_against() {
    let f = db(vec![Ok(db_result(&["n"], &[Some("1")], 1))]);
    let mut ctx = f.ctx(Some(login("u:p")), at(0));
    ctx.target.hostname = Some("db.example.org".into());
    build("postgres_query", json!({"query": "SELECT 1"}))
        .poll(&ctx, None)
        .await;
    assert_eq!(sent(&f).server_name.as_deref(), Some("db.example.org"));
    build(
        "postgres_query",
        json!({"query": "SELECT 1", "server_name": "pg.internal", "tls_fingerprint": "AB".repeat(32)}),
    )
    .poll(&ctx, None)
    .await;
    let req = sent(&f);
    assert_eq!(req.server_name.as_deref(), Some("pg.internal"));
    assert_eq!(
        req.tls_fingerprint.as_deref(),
        Some("ab".repeat(32).as_str())
    );
}

#[tokio::test]
async fn the_value_channel_takes_its_name_and_unit_from_the_parameters() {
    use probeward_sensors::Registry;
    let r = Registry::new();
    let d = r.declared_channels(
        "postgres_query",
        &json!({"query": "SELECT 1", "value_name": "Queue length", "value_unit": "jobs"}),
    );
    assert_eq!(d.len(), 1);
    assert_eq!(
        (d[0].key.as_str(), d[0].name.as_str(), d[0].unit.as_str()),
        ("value", "Queue length", "jobs")
    );
    assert!(r.requires_admin("mysql_query"));
}
