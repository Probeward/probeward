//! Discovery jobs and their per-address results, so the UI can show which addresses responded,
//! which checks succeeded and which templates attached, and preview before applying.

use crate::convert::{inet, ip};
use crate::error::{Error, Result, on_foreign_key};
use ipnetwork::IpNetwork;
use probeward_model::{CredentialId, DestinationId, DeviceId, GroupId, ProbeId, Timestamp, UserId};
use serde_json::Value;
use sqlx::types::Json;
use sqlx::{FromRow, PgPool};
use std::fmt;
use std::net::IpAddr;
use uuid::Uuid;

/// Identifies one discovery run.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DiscoveryJobId(pub Uuid);

impl DiscoveryJobId {
    pub fn new() -> Self {
        DiscoveryJobId(Uuid::now_v7())
    }
}
impl Default for DiscoveryJobId {
    fn default() -> Self {
        Self::new()
    }
}
impl fmt::Display for DiscoveryJobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
impl fmt::Debug for DiscoveryJobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DiscoveryJobId({})", self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DiscoveryStatus {
    Queued,
    Running,
    Finished,
    Failed,
    Cancelled,
}

impl DiscoveryStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            DiscoveryStatus::Queued => "queued",
            DiscoveryStatus::Running => "running",
            DiscoveryStatus::Finished => "finished",
            DiscoveryStatus::Failed => "failed",
            DiscoveryStatus::Cancelled => "cancelled",
        }
    }

    fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "queued" => DiscoveryStatus::Queued,
            "running" => DiscoveryStatus::Running,
            "finished" => DiscoveryStatus::Finished,
            "failed" => DiscoveryStatus::Failed,
            "cancelled" => DiscoveryStatus::Cancelled,
            other => return Err(Error::decode("discovery status", other)),
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct NewDiscoveryJob {
    pub id: DiscoveryJobId,
    pub probe_id: ProbeId,
    /// Where new devices go.
    pub target_group_id: Option<GroupId>,
    /// Address ranges as entered (CIDR or `a-b`).
    pub ranges: Vec<String>,
    pub credential_ids: Vec<CredentialId>,
    pub created_by: Option<UserId>,
    pub created_at: Timestamp,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DiscoveryJob {
    pub id: DiscoveryJobId,
    pub probe_id: ProbeId,
    pub target_group_id: Option<GroupId>,
    pub ranges: Vec<String>,
    pub credential_ids: Vec<CredentialId>,
    pub status: DiscoveryStatus,
    pub created_by: Option<UserId>,
    pub created_at: Timestamp,
    pub started_at: Option<Timestamp>,
    pub finished_at: Option<Timestamp>,
    pub addresses_total: i32,
    pub addresses_scanned: i32,
    pub addresses_responded: i32,
    pub devices_created: i32,
    pub sensors_created: i32,
    pub error: Option<String>,
    /// Added as a notify rule on the target node when results are applied, if it has none.
    pub notify_destination_id: Option<DestinationId>,
    /// Scan options (extra TCP ports, SNMP and SSH ports), as a JSON object.
    pub options: Value,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DiscoveryResult {
    pub job_id: DiscoveryJobId,
    pub address: IpAddr,
    pub responded: bool,
    /// What answered and how (ICMP, ports and banners, SNMP sysObjectID, per-check outcomes).
    pub fingerprint: Value,
    /// What would be created or changed (device, templates, sensors, protocol badge).
    pub proposal: Value,
    /// What was applied, once it was.
    pub applied: Option<Value>,
    pub applied_at: Option<Timestamp>,
    pub device_id: Option<DeviceId>,
    pub updated_at: Timestamp,
}

#[derive(FromRow)]
struct JobRow {
    id: Uuid,
    probe_id: Uuid,
    target_group_id: Option<Uuid>,
    ranges: Vec<String>,
    credential_ids: Vec<Uuid>,
    status: String,
    created_by: Option<Uuid>,
    created_at: Timestamp,
    started_at: Option<Timestamp>,
    finished_at: Option<Timestamp>,
    addresses_total: i32,
    addresses_scanned: i32,
    addresses_responded: i32,
    devices_created: i32,
    sensors_created: i32,
    error: Option<String>,
    notify_destination_id: Option<Uuid>,
    options: Json<Value>,
}

impl TryFrom<JobRow> for DiscoveryJob {
    type Error = Error;
    fn try_from(r: JobRow) -> Result<Self> {
        Ok(DiscoveryJob {
            id: DiscoveryJobId(r.id),
            probe_id: ProbeId(r.probe_id),
            target_group_id: r.target_group_id.map(GroupId),
            ranges: r.ranges,
            credential_ids: r.credential_ids.into_iter().map(CredentialId).collect(),
            status: DiscoveryStatus::parse(&r.status)?,
            created_by: r.created_by.map(UserId),
            created_at: r.created_at,
            started_at: r.started_at,
            finished_at: r.finished_at,
            addresses_total: r.addresses_total,
            addresses_scanned: r.addresses_scanned,
            addresses_responded: r.addresses_responded,
            devices_created: r.devices_created,
            sensors_created: r.sensors_created,
            error: r.error,
            notify_destination_id: r.notify_destination_id.map(DestinationId),
            options: r.options.0,
        })
    }
}

#[derive(FromRow)]
struct ResultRow {
    job_id: Uuid,
    address: IpNetwork,
    responded: bool,
    fingerprint: Json<Value>,
    proposal: Json<Value>,
    applied: Option<Json<Value>>,
    applied_at: Option<Timestamp>,
    device_id: Option<Uuid>,
    updated_at: Timestamp,
}

impl From<ResultRow> for DiscoveryResult {
    fn from(r: ResultRow) -> Self {
        DiscoveryResult {
            job_id: DiscoveryJobId(r.job_id),
            address: ip(r.address),
            responded: r.responded,
            fingerprint: r.fingerprint.0,
            proposal: r.proposal.0,
            applied: r.applied.map(|j| j.0),
            applied_at: r.applied_at,
            device_id: r.device_id.map(DeviceId),
            updated_at: r.updated_at,
        }
    }
}

const JOB_COLS: &str = "id, probe_id, target_group_id, ranges, credential_ids, status, created_by, \
     created_at, started_at, finished_at, addresses_total, addresses_scanned, addresses_responded, \
     devices_created, sensors_created, error, notify_destination_id, options";
const RESULT_COLS: &str =
    "job_id, address, responded, fingerprint, proposal, applied, applied_at, device_id, updated_at";

pub struct Discovery<'a> {
    pool: &'a PgPool,
}

impl<'a> Discovery<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        Discovery { pool }
    }

    pub async fn create_job(&self, j: &NewDiscoveryJob) -> Result<DiscoveryJob> {
        self.create_job_with(j, None, &Value::Object(Default::default()))
            .await
    }

    /// Create a job with a notification destination for applied devices and scan options.
    pub async fn create_job_with(
        &self,
        j: &NewDiscoveryJob,
        notify_destination: Option<DestinationId>,
        options: &Value,
    ) -> Result<DiscoveryJob> {
        let creds: Vec<Uuid> = j.credential_ids.iter().map(|c| c.0).collect();
        sqlx::query_as::<_, JobRow>(&format!(
            "INSERT INTO discovery_jobs (id, probe_id, target_group_id, ranges, credential_ids,
                                         status, created_by, created_at, notify_destination_id,
                                         options)
             VALUES ($1, $2, $3, $4, $5, 'queued', $6, $7, $8, $9) RETURNING {JOB_COLS}"
        ))
        .bind(j.id.0)
        .bind(j.probe_id.0)
        .bind(j.target_group_id.map(|g| g.0))
        .bind(&j.ranges)
        .bind(&creds)
        .bind(j.created_by.map(|u| u.0))
        .bind(j.created_at)
        .bind(notify_destination.map(|d| d.0))
        .bind(options)
        .fetch_one(self.pool)
        .await
        .map_err(Error::from)
        .map_err(|e| {
            on_foreign_key(e, || {
                "probe, group, user or notification destination does not exist".into()
            })
        })?
        .try_into()
    }

    /// Jobs in one status, oldest first (the runtime picks up queued jobs when it starts).
    pub async fn jobs_with_status(&self, status: DiscoveryStatus) -> Result<Vec<DiscoveryJob>> {
        sqlx::query_as::<_, JobRow>(&format!(
            "SELECT {JOB_COLS} FROM discovery_jobs WHERE status = $1 ORDER BY created_at, id"
        ))
        .bind(status.as_str())
        .fetch_all(self.pool)
        .await?
        .into_iter()
        .map(DiscoveryJob::try_from)
        .collect()
    }

    /// Delete jobs (and their results) that ended before `cutoff`.
    pub async fn prune_ended_before(&self, cutoff: Timestamp) -> Result<u64> {
        Ok(sqlx::query(
            "DELETE FROM discovery_jobs
             WHERE status IN ('finished', 'failed', 'cancelled') AND finished_at < $1",
        )
        .bind(cutoff)
        .execute(self.pool)
        .await?
        .rows_affected())
    }

    pub async fn job(&self, id: DiscoveryJobId) -> Result<DiscoveryJob> {
        sqlx::query_as::<_, JobRow>(&format!(
            "SELECT {JOB_COLS} FROM discovery_jobs WHERE id = $1"
        ))
        .bind(id.0)
        .fetch_optional(self.pool)
        .await?
        .ok_or_else(|| Error::not_found("discovery job", id))?
        .try_into()
    }

    /// Most recent jobs first.
    pub async fn recent_jobs(&self, limit: usize) -> Result<Vec<DiscoveryJob>> {
        sqlx::query_as::<_, JobRow>(&format!(
            "SELECT {JOB_COLS} FROM discovery_jobs ORDER BY created_at DESC, id DESC LIMIT $1"
        ))
        .bind(limit as i64)
        .fetch_all(self.pool)
        .await?
        .into_iter()
        .map(DiscoveryJob::try_from)
        .collect()
    }

    pub async fn start(
        &self,
        id: DiscoveryJobId,
        at: Timestamp,
        addresses_total: i32,
    ) -> Result<()> {
        let n = sqlx::query(
            "UPDATE discovery_jobs SET status = 'running', started_at = $2, addresses_total = $3
             WHERE id = $1 AND status = 'queued'",
        )
        .bind(id.0)
        .bind(at)
        .bind(addresses_total)
        .execute(self.pool)
        .await?
        .rows_affected();
        if n == 0 {
            let job = self.job(id).await?;
            return Err(Error::Conflict(format!(
                "discovery job {id} is {}, not queued",
                job.status.as_str()
            )));
        }
        Ok(())
    }

    /// Update the running counters.
    pub async fn progress(&self, id: DiscoveryJobId, scanned: i32, responded: i32) -> Result<()> {
        let n = sqlx::query(
            "UPDATE discovery_jobs SET addresses_scanned = $2, addresses_responded = $3 WHERE id = $1",
        )
        .bind(id.0)
        .bind(scanned)
        .bind(responded)
        .execute(self.pool)
        .await?
        .rows_affected();
        if n == 0 {
            return Err(Error::not_found("discovery job", id));
        }
        Ok(())
    }

    /// End a job as finished, failed (with `error`) or cancelled.
    pub async fn finish(
        &self,
        id: DiscoveryJobId,
        at: Timestamp,
        status: DiscoveryStatus,
        error: Option<&str>,
    ) -> Result<()> {
        if !matches!(
            status,
            DiscoveryStatus::Finished | DiscoveryStatus::Failed | DiscoveryStatus::Cancelled
        ) {
            return Err(Error::Invalid(format!(
                "{} is not a final status",
                status.as_str()
            )));
        }
        let n = sqlx::query(
            "UPDATE discovery_jobs SET status = $2, finished_at = $3, error = $4
             WHERE id = $1 AND status IN ('queued', 'running')",
        )
        .bind(id.0)
        .bind(status.as_str())
        .bind(at)
        .bind(error)
        .execute(self.pool)
        .await?
        .rows_affected();
        if n == 0 {
            self.job(id).await?;
            return Err(Error::Conflict(format!(
                "discovery job {id} has already ended"
            )));
        }
        Ok(())
    }

    /// Record (or replace) what was found at one address.
    pub async fn record_result(
        &self,
        job: DiscoveryJobId,
        address: IpAddr,
        responded: bool,
        fingerprint: &Value,
        proposal: &Value,
        at: Timestamp,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO discovery_results (job_id, address, responded, fingerprint, proposal, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (job_id, address) DO UPDATE
               SET responded = $3, fingerprint = $4, proposal = $5, updated_at = $6",
        )
        .bind(job.0)
        .bind(inet(address))
        .bind(responded)
        .bind(fingerprint)
        .bind(proposal)
        .bind(at)
        .execute(self.pool)
        .await
        .map_err(Error::from)
        .map_err(|e| on_foreign_key(e, || format!("discovery job {job} does not exist")))?;
        Ok(())
    }

    /// Mark a result applied, and add what it created to the job's counters, together.
    #[allow(clippy::too_many_arguments)]
    pub async fn mark_applied(
        &self,
        job: DiscoveryJobId,
        address: IpAddr,
        applied: &Value,
        device: Option<DeviceId>,
        devices_created: i32,
        sensors_created: i32,
        at: Timestamp,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let n = sqlx::query(
            "UPDATE discovery_results SET applied = $3, applied_at = $4, device_id = $5, updated_at = $4
             WHERE job_id = $1 AND address = $2",
        )
        .bind(job.0)
        .bind(inet(address))
        .bind(applied)
        .bind(at)
        .bind(device.map(|d| d.0))
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n == 0 {
            return Err(Error::not_found(
                "discovery result",
                format!("{job}/{address}"),
            ));
        }
        sqlx::query(
            "UPDATE discovery_jobs SET devices_created = devices_created + $2,
                                       sensors_created = sensors_created + $3
             WHERE id = $1",
        )
        .bind(job.0)
        .bind(devices_created)
        .bind(sensors_created)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Results of a job by address. `responded_only` hides silent addresses.
    pub async fn results(
        &self,
        job: DiscoveryJobId,
        responded_only: bool,
    ) -> Result<Vec<DiscoveryResult>> {
        let rows = sqlx::query_as::<_, ResultRow>(&format!(
            "SELECT {RESULT_COLS} FROM discovery_results
             WHERE job_id = $1 AND (responded OR NOT $2) ORDER BY address"
        ))
        .bind(job.0)
        .bind(responded_only)
        .fetch_all(self.pool)
        .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }
}
