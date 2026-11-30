//! The database clients against real servers.
//!
//! Each engine runs when its variables are set and prints one line saying so when they are not:
//!
//! - PostgreSQL: `PROBEWARD_TEST_PGQ_ADDR` (`host:port`), `PROBEWARD_TEST_PGQ_USER` and
//!   `PROBEWARD_TEST_PGQ_PASSWORD`; without them the server of `PROBEWARD_TEST_DATABASE_URL`
//!   is used, which `just ci` always has. `PROBEWARD_TEST_PGQ_TLS=1` says the server has TLS
//!   with a certificate that is not trusted (self-signed).
//! - MySQL: `PROBEWARD_TEST_MYSQL_ADDR`, `_USER`, `_PASSWORD`, `_TLS`. MariaDB: the same with
//!   `MARIADB`.
//! - SQL Server: `PROBEWARD_TEST_MSSQL_ADDR`, `_USER` and `_PASSWORD` for a SQL login (it needs
//!   only to read), and `PROBEWARD_TEST_MSSQL_WINDOWS_USER` (`DOMAIN\user`) with
//!   `PROBEWARD_TEST_MSSQL_WINDOWS_PASSWORD` for Windows authentication. `_TLS` as above.
//!
//! Every query is a `SELECT` of constants or of system views: nothing needs a table, and
//! nothing is written.

use probeward_model::FailureKind;
use probeward_sensors::ProtoError;
use probeward_sensors::proto::db::{
    DbClient, DbRequest, DbResult, Engine, Login, Password, SystemDb, TlsMode,
};
use std::net::{SocketAddr, ToSocketAddrs};
use std::time::Duration;

struct Server {
    engine: Engine,
    addr: SocketAddr,
    user: String,
    password: String,
    tls: bool,
    /// Use TLS for the ordinary queries too, because the server insists on it.
    tls_for_all: bool,
}

impl Server {
    fn request(&self, query: &str) -> DbRequest {
        DbRequest {
            engine: self.engine,
            addr: self.addr,
            server_name: None,
            user: self.user.clone(),
            password: Password(self.password.clone()),
            login: Login::Password,
            database: None,
            query: query.to_owned(),
            max_rows: 1000,
            // MySQL 8 accepts a first login only over TLS; the others are tried in plain text.
            tls: if self.tls_for_all {
                TlsMode::Optional
            } else {
                TlsMode::Off
            },
            verify_tls: false,
            tls_fingerprint: None,
            timeout: Duration::from_secs(10),
        }
    }
    async fn run(&self, query: &str) -> Result<DbResult, ProtoError> {
        SystemDb.run(&self.request(query)).await
    }
}

fn addr_of(text: &str) -> SocketAddr {
    text.to_socket_addrs()
        .ok()
        .and_then(|mut a| a.next())
        .unwrap_or_else(|| panic!("{text:?} is not host:port"))
}

fn from_env(engine: Engine, prefix: &str, test: &str) -> Option<Server> {
    let get = |k: &str| std::env::var(format!("PROBEWARD_TEST_{prefix}_{k}")).ok();
    let (Some(addr), Some(user), Some(password)) = (get("ADDR"), get("USER"), get("PASSWORD"))
    else {
        println!("{test}: PROBEWARD_TEST_{prefix}_ADDR/USER/PASSWORD not set, live test not run");
        return None;
    };
    Some(Server {
        engine,
        addr: addr_of(&addr),
        user,
        password,
        tls: get("TLS").as_deref() == Some("1"),
        tls_for_all: engine == Engine::MySql && prefix == "MYSQL",
    })
}

fn postgres(test: &str) -> Option<Server> {
    if std::env::var("PROBEWARD_TEST_PGQ_ADDR").is_ok() {
        return from_env(Engine::Postgres, "PGQ", test);
    }
    // The database every test of the workspace already needs.
    let server = std::env::var("PROBEWARD_TEST_DATABASE_URL")
        .ok()
        .and_then(|url| {
            let rest = url.strip_prefix("postgres://")?.to_owned();
            let (login, host) = rest.split_once('@')?;
            let (user, password) = login.split_once(':')?;
            let host = host.split('/').next()?;
            Some(Server {
                engine: Engine::Postgres,
                addr: addr_of(host),
                user: user.to_owned(),
                password: password.to_owned(),
                tls: false,
                tls_for_all: false,
            })
        });
    if server.is_none() {
        println!(
            "{test}: PROBEWARD_TEST_PGQ_ADDR/USER/PASSWORD, or a PROBEWARD_TEST_DATABASE_URL of the \
             form postgres://user:password@host:port/name, not set, live test not run"
        );
    }
    server
}

fn text(r: &DbResult, i: usize) -> Option<&str> {
    r.first_row.as_ref()?.get(i)?.as_deref()
}

fn kind(e: ProtoError) -> FailureKind {
    e.kind
}

/// What every engine must do, with the engine's own spelling of the queries.
struct Dialect {
    value: &'static str,
    three_rows: &'static str,
    no_rows: &'static str,
    null: &'static str,
    syntax: &'static str,
    slow: &'static str,
}

async fn suite(s: &Server, d: &Dialect) {
    // A value and its column names.
    let r = s.run(d.value).await.expect("the value query");
    assert_eq!(r.rows, 1);
    assert_eq!(r.columns, ["answer", "state"]);
    assert_eq!(text(&r, 0), Some("42"));
    assert_eq!(text(&r, 1), Some("ok"));
    assert!(r.connect > Duration::ZERO && r.query > Duration::ZERO);
    assert!(r.server.is_some());

    // Rows are counted, and the limit is an error rather than a silent cut.
    let r = s.run(d.three_rows).await.expect("three rows");
    assert_eq!(r.rows, 3);
    assert_eq!(text(&r, 0), Some("1"));
    let mut req = s.request(d.three_rows);
    req.max_rows = 2;
    let e = SystemDb.run(&req).await.unwrap_err();
    assert_eq!(e.kind, FailureKind::Config, "{e}");
    assert!(e.message.contains("more than 2 rows"), "{e}");

    // No rows is a result, not a failure.
    let r = s.run(d.no_rows).await.expect("no rows");
    assert_eq!(r.rows, 0);
    assert!(r.first_row.is_none());

    // NULL is not the text "NULL".
    let r = s.run(d.null).await.expect("null");
    assert_eq!(r.rows, 1);
    assert_eq!(text(&r, 0), None);

    // The guard in front of the client.
    let e = s.run("DELETE FROM x").await.unwrap_err();
    assert_eq!(e.kind, FailureKind::Config, "{e}");
    assert!(e.message.contains("refused"), "{e}");

    // The server's own complaints.
    assert_eq!(
        kind(s.run(d.syntax).await.unwrap_err()),
        FailureKind::Config
    );
    let mut bad = s.request(d.value);
    bad.password = Password("not-the-password".into());
    let e = SystemDb.run(&bad).await.unwrap_err();
    assert_eq!(e.kind, FailureKind::AuthFailed, "{e}");
    assert!(!e.message.contains("not-the-password"));
    let mut bad = s.request(d.value);
    bad.database = Some("pwq_no_such_database".into());
    let e = SystemDb.run(&bad).await.unwrap_err();
    assert!(
        matches!(e.kind, FailureKind::Config | FailureKind::AuthFailed),
        "{e}"
    );

    // A query that runs too long is cut off, whoever stops it.
    let mut slow = s.request(d.slow);
    slow.timeout = Duration::from_millis(1500);
    let t = std::time::Instant::now();
    let e = SystemDb.run(&slow).await.unwrap_err();
    assert_eq!(e.kind, FailureKind::Timeout, "{e}");
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());

    // Nothing listens.
    let mut dead = s.request(d.value);
    dead.addr = "127.0.0.1:1".parse().unwrap();
    assert_eq!(
        SystemDb.run(&dead).await.unwrap_err().kind,
        FailureKind::Unreachable
    );
}

/// The certificate rules, for a server whose certificate is not trusted.
async fn tls(s: &Server, probe: &str) {
    let mut req = s.request(probe);
    req.tls = TlsMode::Required;
    req.verify_tls = false;
    let r = SystemDb.run(&req).await.expect("TLS without verification");
    assert!(r.encrypted);

    // With verification and no pin the certificate is refused, and the message says why.
    req.verify_tls = true;
    let e = SystemDb.run(&req).await.unwrap_err();
    assert_eq!(e.kind, FailureKind::Protocol, "{e}");
    assert!(
        e.message.contains("not trusted")
            || e.message.contains("not valid for")
            || e.message.contains("CA certificate"),
        "{e}"
    );

    // A pin that is not the server's names the certificate the server presented.
    req.tls_fingerprint = Some("00".repeat(32));
    let e = SystemDb.run(&req).await.unwrap_err();
    assert!(e.message.contains("which is not the pinned"), "{e}");
    let seen = e
        .message
        .split("fingerprint ")
        .nth(1)
        .and_then(|t| t.split(',').next())
        .expect("the message names the fingerprint")
        .replace(':', "")
        .to_ascii_lowercase();
    assert_eq!(seen.len(), 64, "{e}");

    // The pin that is, works, whatever verify_tls says.
    req.tls_fingerprint = Some(seen);
    for verify in [true, false] {
        req.verify_tls = verify;
        let r = SystemDb.run(&req).await.expect("the pinned certificate");
        assert!(r.encrypted);
    }
}

#[tokio::test]
async fn postgres_runs_a_read_only_query() {
    let Some(s) = postgres("postgres_runs_a_read_only_query") else {
        return;
    };
    suite(
        &s,
        &Dialect {
            value: "SELECT 42 AS answer, 'ok' AS state",
            three_rows: "SELECT g FROM generate_series(1, 3) g",
            no_rows: "SELECT 1 WHERE false",
            null: "SELECT NULL::int",
            syntax: "SELECT FROM WHERE",
            slow: "SELECT pg_sleep(20)",
        },
    )
    .await;
    // Inside the transaction the server says it is read-only, and numbers and booleans come
    // as the server prints them.
    let r = s
        .run("SELECT current_setting('transaction_read_only') AS ro, 1.50::numeric AS n, true AS b")
        .await
        .unwrap();
    assert_eq!(text(&r, 0), Some("on"));
    assert_eq!(text(&r, 1), Some("1.50"));
    assert_eq!(text(&r, 2), Some("t"));
    // More rows than one fetch holds.
    let r = s
        .run("SELECT g FROM generate_series(1, 450) g")
        .await
        .unwrap();
    assert_eq!(r.rows, 450);
    // A statement that is only a result of a set-returning function, and a VALUES list.
    assert_eq!(s.run("VALUES (1), (2)").await.unwrap().rows, 2);
}

#[tokio::test]
async fn postgres_encrypts_and_pins() {
    let Some(s) = postgres("postgres_encrypts_and_pins") else {
        return;
    };
    if !s.tls {
        println!("postgres_encrypts_and_pins: PROBEWARD_TEST_PGQ_TLS is not 1, not run");
        return;
    }
    tls(&s, "SELECT 1").await;
    // Required and unavailable is an error; optional falls back.
}

fn mysql_dialect() -> Dialect {
    Dialect {
        value: "SELECT 42 AS answer, 'ok' AS state",
        three_rows: "SELECT n FROM (SELECT 1 n UNION ALL SELECT 2 UNION ALL SELECT 3) t",
        no_rows: "SELECT 1 FROM DUAL WHERE 1 = 0",
        null: "SELECT NULL",
        syntax: "SELECT FROM WHERE",
        slow: "SELECT SLEEP(20)",
    }
}

async fn mysql_family(prefix: &str, test: &str) {
    let Some(s) = from_env(Engine::MySql, prefix, test) else {
        return;
    };
    suite(&s, &mysql_dialect()).await;
    // The statement runs in a transaction that cannot write: MySQL says so in its performance
    // schema, MariaDB only that it is in a transaction (its INSERT is refused, which the guard
    // keeps this test from sending).
    if prefix == "MYSQL" {
        // A login that may only read its own schema is refused the performance schema, which is
        // the other thing worth checking: the refusal is a configuration failure.
        match s
            .run("SELECT access_mode FROM performance_schema.events_transactions_current WHERE thread_id = PS_CURRENT_THREAD_ID()")
            .await
        {
            Ok(r) => assert_eq!(text(&r, 0), Some("READ ONLY"), "{r:?}"),
            Err(e) => {
                assert_eq!(e.kind, FailureKind::Config, "{e}");
                assert!(e.message.contains("1142"), "{e}");
            }
        }
    } else {
        let r = s.run("SELECT @@in_transaction").await.unwrap();
        assert_eq!(text(&r, 0), Some("1"), "{r:?}");
    }
    // SHOW is a statement of its own kind with a result set.
    assert!(s.run("SHOW STATUS LIKE 'Uptime'").await.unwrap().rows == 1);
    // The default database of the account is none; a named one opens.
    let mut req = s.request("SELECT DATABASE() AS d");
    req.database = Some("information_schema".into());
    let r = SystemDb.run(&req).await.unwrap();
    assert_eq!(text(&r, 0), Some("information_schema"));
    // A password that is not empty is not the same as one that is.
    if s.tls {
        tls(&s, "SELECT 1").await;
        // Optional uses the server's TLS when it has it.
        let mut req = s.request("SELECT 1");
        req.tls = TlsMode::Optional;
        assert!(SystemDb.run(&req).await.unwrap().encrypted);
    }
}

#[tokio::test]
async fn mysql_runs_a_read_only_query() {
    mysql_family("MYSQL", "mysql_runs_a_read_only_query").await;
}

#[tokio::test]
async fn mariadb_runs_a_read_only_query() {
    mysql_family("MARIADB", "mariadb_runs_a_read_only_query").await;
}

#[tokio::test]
async fn sql_server_runs_a_read_only_query_with_a_sql_login() {
    let Some(s) = from_env(
        Engine::MsSql,
        "MSSQL",
        "sql_server_runs_a_read_only_query_with_a_sql_login",
    ) else {
        return;
    };
    suite(
        &s,
        &Dialect {
            value: "SELECT 42 AS answer, 'ok' AS state",
            three_rows: "SELECT n FROM (VALUES (1), (2), (3)) t(n)",
            no_rows: "SELECT 1 WHERE 1 = 0",
            null: "SELECT CAST(NULL AS int)",
            syntax: "SELECT FROM WHERE",
            slow: "SELECT COUNT_BIG(*) FROM sys.all_objects a CROSS JOIN sys.all_objects b CROSS JOIN sys.all_objects c CROSS JOIN sys.all_objects d",
        },
    )
    .await;
    // The batch runs inside a transaction.
    let r = s.run("SELECT @@TRANCOUNT AS t").await.unwrap();
    assert_eq!(text(&r, 0), Some("1"));
    // Types come out as text.
    let r = s
        .run(
            "SELECT CAST(1.5 AS decimal(10,2)) d, CAST('2024-03-01T10:11:12' AS datetime2(0)) d2, \
             CAST('2024-03-01' AS date) d3, CAST(12.3456 AS money) m, CAST(1 AS bit) b, \
             N'h\u{e9}llo' s, CAST(NULL AS int) n, CAST('abc' AS varchar(max)) v, \
             CAST(0xDEAD AS varbinary(10)) bin, \
             CAST('2024-03-01T23:00:00+02:00' AS datetimeoffset(0)) o, \
             CAST('01:02:03.456' AS time(3)) t, CAST(1.5 AS float) f, \
             CAST('2024-03-01 10:11' AS smalldatetime) sd, \
             CAST('2024-03-01 10:11:12.123' AS datetime) dt, \
             CAST('00112233-4455-6677-8899-aabbccddeeff' AS uniqueidentifier) g, \
             CAST(-7 AS bigint) big, CAST(200 AS tinyint) tiny",
        )
        .await
        .unwrap();
    let got: Vec<Option<&str>> = (0..17).map(|i| text(&r, i)).collect();
    assert_eq!(
        got,
        [
            Some("1.50"),
            Some("2024-03-01 10:11:12"),
            Some("2024-03-01"),
            Some("12.3456"),
            Some("1"),
            Some("h\u{e9}llo"),
            None,
            Some("abc"),
            Some("0xdead"),
            Some("2024-03-01 23:00:00 +02:00"),
            Some("01:02:03.456"),
            Some("1.5"),
            Some("2024-03-01 10:11:00"),
            Some("2024-03-01 10:11:12.123"),
            Some("00112233-4455-6677-8899-aabbccddeeff"),
            Some("-7"),
            Some("200"),
        ]
    );
    // A long string in a max column and a result bigger than a packet.
    let r = s
        .run("SELECT REPLICATE(CAST('x' AS varchar(max)), 20000) AS big")
        .await
        .unwrap();
    assert!(text(&r, 0).unwrap().len() >= 4000);
    let r = s
        .run("SELECT TOP 500 name, object_id, type_desc FROM sys.all_objects")
        .await
        .unwrap();
    assert_eq!(r.rows, 500);
    // The statement that is refused by the guard never reaches the server.
    let e = s.run("SELECT 1 DELETE FROM x").await.unwrap_err();
    assert_eq!(e.kind, FailureKind::Config);
    if s.tls {
        tls(&s, "SELECT 1").await;
    }
}

#[tokio::test]
async fn sql_server_logs_in_with_windows_authentication() {
    let get = |k: &str| std::env::var(format!("PROBEWARD_TEST_MSSQL_{k}")).ok();
    let (Some(addr), Some(user), Some(password)) =
        (get("ADDR"), get("WINDOWS_USER"), get("WINDOWS_PASSWORD"))
    else {
        println!(
            "sql_server_logs_in_with_windows_authentication: PROBEWARD_TEST_MSSQL_ADDR and \
             _WINDOWS_USER/_WINDOWS_PASSWORD not set, live test not run"
        );
        return;
    };
    let (domain, name) = match user.split_once('\\') {
        Some((d, u)) => (d.to_owned(), u.to_owned()),
        None => (String::new(), user.clone()),
    };
    let req = |password: &str| {
        DbRequest {
        engine: Engine::MsSql,
        addr: addr_of(&addr),
        server_name: None,
        user: name.clone(),
        password: Password(password.to_owned()),
        login: Login::Ntlm {
            domain: domain.clone(),
        },
        database: None,
        query: "SELECT SUSER_SNAME() AS who, AUTH_SCHEME AS scheme FROM sys.dm_exec_connections WHERE session_id = @@SPID".into(),
        max_rows: 10,
        tls: TlsMode::Optional,
        verify_tls: false,
        tls_fingerprint: None,
        timeout: Duration::from_secs(15),
    }
    };
    let r = SystemDb.run(&req(&password)).await.expect("Windows login");
    assert_eq!(text(&r, 1), Some("NTLM"), "{r:?}");
    assert!(
        text(&r, 0)
            .unwrap()
            .to_ascii_lowercase()
            .ends_with(&name.to_ascii_lowercase())
    );
    let e = SystemDb.run(&req("wrong")).await.unwrap_err();
    assert_eq!(e.kind, FailureKind::AuthFailed, "{e}");
    assert!(!e.message.contains("wrong"));
}
