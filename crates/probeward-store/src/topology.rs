//! Topology scans: one row per run, with the proposals as a JSON result once it has finished.
//! The latest few scans of each scope are kept; older finished ones are removed when a scan ends.

use crate::error::{Error, Result, on_foreign_key};
use probeward_model::{DeviceId, GroupId, ProbeId, Timestamp, UserId};
use serde_json::Value;
use sqlx::types::Json;
use sqlx::{FromRow, PgPool};
use std::fmt;
use uuid::Uuid;

/// Scans kept per scope.
pub const KEEP_PER_SCOPE: i64 = 5;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TopologyScanId(pub Uuid);

impl TopologyScanId {
    pub fn new() -> Self {
        TopologyScanId(Uuid::now_v7())
    }
}
impl Default for TopologyScanId {
    fn default() -> Self {
        Self::new()
    }
}
impl fmt::Display for TopologyScanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
impl fmt::Debug for TopologyScanId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TopologyScanId({})", self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TopologyStatus {
    Queued,
    Running,
    Finished,
    Failed,
}

impl TopologyStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            TopologyStatus::Queued => "queued",
            TopologyStatus::Running => "running",
            TopologyStatus::Finished => "finished",
            TopologyStatus::Failed => "failed",
        }
    }

    fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "queued" => TopologyStatus::Queued,
            "running" => TopologyStatus::Running,
            "finished" => TopologyStatus::Finished,
            "failed" => TopologyStatus::Failed,
            other => return Err(Error::decode("topology status", other)),
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct NewTopologyScan {
    pub id: TopologyScanId,
    pub probe_id: ProbeId,
    pub group_id: Option<GroupId>,
    pub root_device_id: Option<DeviceId>,
    pub created_by: Option<UserId>,
    pub created_at: Timestamp,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TopologyScan {
    pub id: TopologyScanId,
    pub probe_id: ProbeId,
    pub group_id: Option<GroupId>,
    pub root_device_id: Option<DeviceId>,
    pub status: TopologyStatus,
    pub created_by: Option<UserId>,
    pub created_at: Timestamp,
    pub started_at: Option<Timestamp>,
    pub finished_at: Option<Timestamp>,
    pub devices_total: i32,
    pub devices_read: i32,
    pub error: Option<String>,
    /// The proposals and what was not read; present once the scan has finished.
    pub result: Option<Value>,
}

#[derive(FromRow)]
struct Row {
    id: Uuid,
    probe_id: Uuid,
    group_id: Option<Uuid>,
    root_device_id: Option<Uuid>,
    status: String,
    created_by: Option<Uuid>,
    created_at: Timestamp,
    started_at: Option<Timestamp>,
    finished_at: Option<Timestamp>,
    devices_total: i32,
    devices_read: i32,
    error: Option<String>,
    result: Option<Json<Value>>,
}

impl TryFrom<Row> for TopologyScan {
    type Error = Error;
    fn try_from(r: Row) -> Result<Self> {
        Ok(TopologyScan {
            id: TopologyScanId(r.id),
            probe_id: ProbeId(r.probe_id),
            group_id: r.group_id.map(GroupId),
            root_device_id: r.root_device_id.map(DeviceId),
            status: TopologyStatus::parse(&r.status)?,
            created_by: r.created_by.map(UserId),
            created_at: r.created_at,
            started_at: r.started_at,
            finished_at: r.finished_at,
            devices_total: r.devices_total,
            devices_read: r.devices_read,
            error: r.error,
            result: r.result.map(|j| j.0),
        })
    }
}

const COLS: &str = "id, probe_id, group_id, root_device_id, status, created_by, created_at, \
     started_at, finished_at, devices_total, devices_read, error, result";

pub struct Topology<'a> {
    pool: &'a PgPool,
}

impl<'a> Topology<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        Topology { pool }
    }

    pub async fn create(&self, s: &NewTopologyScan) -> Result<TopologyScan> {
        sqlx::query_as::<_, Row>(&format!(
            "INSERT INTO topology_scans (id, probe_id, group_id, root_device_id, status,
                                         created_by, created_at)
             VALUES ($1, $2, $3, $4, 'queued', $5, $6) RETURNING {COLS}"
        ))
        .bind(s.id.0)
        .bind(s.probe_id.0)
        .bind(s.group_id.map(|g| g.0))
        .bind(s.root_device_id.map(|d| d.0))
        .bind(s.created_by.map(|u| u.0))
        .bind(s.created_at)
        .fetch_one(self.pool)
        .await
        .map_err(Error::from)
        .map_err(|e| on_foreign_key(e, || "probe, group, device or user does not exist".into()))?
        .try_into()
    }

    pub async fn get(&self, id: TopologyScanId) -> Result<TopologyScan> {
        sqlx::query_as::<_, Row>(&format!("SELECT {COLS} FROM topology_scans WHERE id = $1"))
            .bind(id.0)
            .fetch_optional(self.pool)
            .await?
            .ok_or_else(|| Error::not_found("topology scan", id))?
            .try_into()
    }

    /// The scans of one scope, newest first. `group` of `None` is the whole probe.
    pub async fn for_scope(
        &self,
        probe: ProbeId,
        group: Option<GroupId>,
        limit: i64,
    ) -> Result<Vec<TopologyScan>> {
        sqlx::query_as::<_, Row>(&format!(
            "SELECT {COLS} FROM topology_scans
             WHERE probe_id = $1 AND group_id IS NOT DISTINCT FROM $2
             ORDER BY created_at DESC, id DESC LIMIT $3"
        ))
        .bind(probe.0)
        .bind(group.map(|g| g.0))
        .bind(limit)
        .fetch_all(self.pool)
        .await?
        .into_iter()
        .map(TryInto::try_into)
        .collect()
    }

    /// The newest scans over all scopes, for a list the caller filters by access.
    pub async fn recent(&self, limit: i64) -> Result<Vec<TopologyScan>> {
        sqlx::query_as::<_, Row>(&format!(
            "SELECT {COLS} FROM topology_scans ORDER BY created_at DESC, id DESC LIMIT $1"
        ))
        .bind(limit)
        .fetch_all(self.pool)
        .await?
        .into_iter()
        .map(TryInto::try_into)
        .collect()
    }

    pub async fn with_status(&self, status: TopologyStatus) -> Result<Vec<TopologyScan>> {
        sqlx::query_as::<_, Row>(&format!(
            "SELECT {COLS} FROM topology_scans WHERE status = $1 ORDER BY created_at, id"
        ))
        .bind(status.as_str())
        .fetch_all(self.pool)
        .await?
        .into_iter()
        .map(TryInto::try_into)
        .collect()
    }

    /// Scans that have not ended, so a burst of requests cannot start an unbounded number.
    pub async fn active_count(&self) -> Result<i64> {
        Ok(sqlx::query_scalar(
            "SELECT count(*) FROM topology_scans WHERE status IN ('queued', 'running')",
        )
        .fetch_one(self.pool)
        .await?)
    }

    pub async fn start(&self, id: TopologyScanId, at: Timestamp, devices_total: i32) -> Result<()> {
        let n = sqlx::query(
            "UPDATE topology_scans SET status = 'running', started_at = $2, devices_total = $3
             WHERE id = $1 AND status = 'queued'",
        )
        .bind(id.0)
        .bind(at)
        .bind(devices_total)
        .execute(self.pool)
        .await?
        .rows_affected();
        if n == 0 {
            let s = self.get(id).await?;
            return Err(Error::Conflict(format!(
                "topology scan {id} is {}, not queued",
                s.status.as_str()
            )));
        }
        Ok(())
    }

    pub async fn progress(&self, id: TopologyScanId, devices_read: i32) -> Result<()> {
        sqlx::query("UPDATE topology_scans SET devices_read = $2 WHERE id = $1")
            .bind(id.0)
            .bind(devices_read)
            .execute(self.pool)
            .await?;
        Ok(())
    }

    /// End a scan, with its result when it finished, then drop the scope's older scans.
    pub async fn finish(
        &self,
        id: TopologyScanId,
        at: Timestamp,
        status: TopologyStatus,
        error: Option<&str>,
        result: Option<&Value>,
    ) -> Result<()> {
        if !matches!(status, TopologyStatus::Finished | TopologyStatus::Failed) {
            return Err(Error::Invalid(format!(
                "{} is not a final status",
                status.as_str()
            )));
        }
        let n = sqlx::query(
            "UPDATE topology_scans SET status = $2, finished_at = $3, error = $4, result = $5
             WHERE id = $1 AND status IN ('queued', 'running')",
        )
        .bind(id.0)
        .bind(status.as_str())
        .bind(at)
        .bind(error)
        .bind(result.map(Json))
        .execute(self.pool)
        .await?
        .rows_affected();
        if n == 0 {
            self.get(id).await?;
            return Err(Error::Conflict(format!(
                "topology scan {id} has already ended"
            )));
        }
        sqlx::query(
            "DELETE FROM topology_scans t
             USING topology_scans me
             WHERE me.id = $1
               AND t.probe_id = me.probe_id
               AND t.group_id IS NOT DISTINCT FROM me.group_id
               AND t.status IN ('finished', 'failed')
               AND t.id NOT IN (
                   SELECT o.id FROM topology_scans o
                   WHERE o.probe_id = me.probe_id AND o.group_id IS NOT DISTINCT FROM me.group_id
                   ORDER BY o.created_at DESC, o.id DESC LIMIT $2)",
        )
        .bind(id.0)
        .bind(KEEP_PER_SCOPE)
        .execute(self.pool)
        .await?;
        Ok(())
    }
}
