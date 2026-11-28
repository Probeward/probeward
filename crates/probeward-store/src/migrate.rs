//! Embedded, forward-only migrations.
//!
//! Every released version's schema must stay reachable: a test for "upgrade from release N"
//! applies migrations up to the last one that release shipped ([`migrate_to`]), writes data the
//! way that release would have, then runs [`MIGRATOR`] to the end and checks the data survived.

use crate::error::Result;
use sqlx::PgPool;
use sqlx::migrate::Migrator;
use std::borrow::Cow;

pub static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// The last migration each released version of Probeward shipped. Append to this list when a
/// release is cut; the upgrade tests iterate over it. "M1" is the single-site pilot build, which
/// reports itself as 0.1.0 and shipped migrations 0001 and 0002.
pub const RELEASED_SCHEMA_VERSIONS: &[(&str, i64)] = &[("M1", 2)];

/// Versions of all embedded migrations, in order.
pub fn versions() -> Vec<i64> {
    MIGRATOR.iter().map(|m| m.version).collect()
}

/// The newest embedded migration.
pub fn latest_version() -> Option<i64> {
    MIGRATOR.iter().map(|m| m.version).max()
}

/// Apply embedded migrations up to and including `version`, as an older release would have.
pub async fn migrate_to(pool: &PgPool, version: i64) -> Result<()> {
    let migrations: Vec<_> = MIGRATOR
        .iter()
        .filter(|m| m.version <= version)
        .cloned()
        .collect();
    let partial = Migrator {
        migrations: Cow::Owned(migrations),
        ..Migrator::DEFAULT
    };
    partial.run(pool).await?;
    Ok(())
}

/// The highest migration version recorded as applied in the database, if any.
pub async fn applied_version(pool: &PgPool) -> Result<Option<i64>> {
    let exists: bool = sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
        .fetch_one(pool)
        .await?;
    if !exists {
        return Ok(None);
    }
    Ok(
        sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations WHERE success")
            .fetch_one(pool)
            .await?,
    )
}
