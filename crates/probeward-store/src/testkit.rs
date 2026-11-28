//! Test support: a uniquely named, throw-away database per test.
//!
//! Enabled by the `testkit` feature. Other crates' database tests use it too:
//!
//! ```no_run
//! # async fn demo() -> probeward_store::Result<()> {
//! let db = probeward_store::testkit::TestDatabase::migrated().await?;
//! db.store().tree().ensure_local_probe("Local probe").await?;
//! db.drop_database().await?; // or let it drop at the end of the test
//! # Ok(())
//! # }
//! ```
//!
//! The server is taken from `PROBEWARD_TEST_DATABASE_URL`, defaulting to the development
//! PostgreSQL from `compose.dev.yml`. The user must be allowed to create databases. Every test
//! gets its own database, so tests can run in parallel against one server, alongside other
//! people's tests.

use crate::Store;
use crate::error::Result;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{ConnectOptions, Connection, PgConnection, PgPool};
use std::str::FromStr;
use uuid::Uuid;

pub const DEFAULT_TEST_DATABASE_URL: &str =
    "postgres://probeward:probeward@127.0.0.1:54329/probeward";

/// Prefix of every database this module creates, so leftovers are easy to find.
pub const TEST_DATABASE_PREFIX: &str = "pwtest_";

/// The server URL tests connect to.
pub fn server_url() -> String {
    std::env::var("PROBEWARD_TEST_DATABASE_URL")
        .unwrap_or_else(|_| DEFAULT_TEST_DATABASE_URL.to_owned())
}

/// A database created for one test, dropped when this value is dropped.
pub struct TestDatabase {
    name: String,
    admin: PgConnectOptions,
    options: PgConnectOptions,
    store: Store,
    dropped: bool,
}

impl std::fmt::Debug for TestDatabase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestDatabase")
            .field("name", &self.name)
            .finish()
    }
}

impl TestDatabase {
    /// An empty database with no schema, for migration tests.
    pub async fn empty() -> Result<TestDatabase> {
        let admin = PgConnectOptions::from_str(&server_url())?.disable_statement_logging();
        let name = format!("{TEST_DATABASE_PREFIX}{}", Uuid::now_v7().simple());
        let mut conn = PgConnection::connect_with(&admin).await?;
        sqlx::query(&format!("CREATE DATABASE {name}"))
            .execute(&mut conn)
            .await?;
        conn.close().await?;
        let options = admin.clone().database(&name);
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect_with(options.clone())
            .await?;
        Ok(TestDatabase {
            name,
            admin,
            options,
            store: Store::from_pool(pool),
            dropped: false,
        })
    }

    /// A database with the full schema applied.
    pub async fn migrated() -> Result<TestDatabase> {
        let db = TestDatabase::empty().await?;
        db.store.migrate().await?;
        Ok(db)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Connection URL of this database (credentials included; it is a test server).
    pub fn url(&self) -> String {
        let base = server_url();
        match base.rfind('/') {
            Some(i) if base[..i].contains("://") && !base[..i].ends_with('/') => {
                let (head, tail) = base.split_at(i);
                let query = tail.find('?').map(|q| &tail[q..]).unwrap_or("");
                format!("{head}/{}{query}", self.name)
            }
            _ => format!("{}/{}", base.trim_end_matches('/'), self.name),
        }
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    pub fn pool(&self) -> &PgPool {
        self.store.pool()
    }

    /// A separate pool on the same database, e.g. to simulate a second process.
    pub async fn new_pool(&self, max_connections: u32) -> Result<PgPool> {
        Ok(PgPoolOptions::new()
            .max_connections(max_connections)
            .connect_with(self.options.clone())
            .await?)
    }

    /// Drop the database now and report errors, rather than in `Drop`.
    pub async fn drop_database(mut self) -> Result<()> {
        self.store.pool().close().await;
        drop_named(&self.admin, &self.name).await?;
        self.dropped = true;
        Ok(())
    }
}

async fn drop_named(admin: &PgConnectOptions, name: &str) -> Result<()> {
    let mut conn = PgConnection::connect_with(admin).await?;
    sqlx::query(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
        .execute(&mut conn)
        .await?;
    conn.close().await?;
    Ok(())
}

impl Drop for TestDatabase {
    fn drop(&mut self) {
        if self.dropped {
            return;
        }
        // Drop runs inside the test's runtime, which cannot be blocked on, so the database is
        // dropped from a short-lived thread with its own runtime. FORCE disconnects the pool.
        let admin = self.admin.clone();
        let name = self.name.clone();
        let handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            match rt {
                Ok(rt) => {
                    if let Err(e) = rt.block_on(drop_named(&admin, &name)) {
                        eprintln!("could not drop test database {name}: {e}");
                    }
                }
                Err(e) => eprintln!("could not drop test database {name}: {e}"),
            }
        });
        let _ = handle.join();
    }
}

/// Drop every database this module ever created on the test server that is still there
/// (e.g. after a test process was killed). Not used by tests themselves, since other test
/// processes may be running.
pub async fn drop_leftover_databases() -> Result<Vec<String>> {
    let admin = PgConnectOptions::from_str(&server_url())?.disable_statement_logging();
    let mut conn = PgConnection::connect_with(&admin).await?;
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT datname::text FROM pg_database WHERE datname LIKE $1 ORDER BY datname",
    )
    .bind(format!("{TEST_DATABASE_PREFIX}%"))
    .fetch_all(&mut conn)
    .await?;
    for n in &names {
        sqlx::query(&format!("DROP DATABASE IF EXISTS {n} WITH (FORCE)"))
            .execute(&mut conn)
            .await?;
    }
    Ok(names)
}
