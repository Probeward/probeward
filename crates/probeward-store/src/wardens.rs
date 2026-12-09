//! Wardens, their playbooks and their maintenance sessions.
//!
//! The rules (when a session is queued, which step follows which, how long each may take) are
//! the server's; this module stores what it is told and makes the few changes that must be
//! atomic: claiming a session, and recording that a step's credentials were released. Functions
//! that depend on the time take it as an argument.

use crate::convert::{inet, ip};
use crate::error::{Error, Result, on_unique};
use crate::paging::{Page, Visible, visible_predicate};
use ipnetwork::IpNetwork;
use probeward_model::{
    CredentialId, DeviceId, HarnessKind, IncidentId, MAX_EVENTS_PER_SESSION, Playbook, PlaybookId,
    ProbeId, Proposal, SensorId, SessionEventKind, SessionHost, SessionId, SessionOutcome,
    SessionState, Timestamp, UserId, WardenId, WardenMode,
};
use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use sqlx::{FromRow, PgPool, Postgres, QueryBuilder};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use uuid::Uuid;

// Wardens -----------------------------------------------------------------------------------------

/// A registered Warden as stored (never its token).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Warden {
    pub id: WardenId,
    pub probe_id: ProbeId,
    pub name: String,
    pub token_prefix: String,
    pub enabled: bool,
    pub created_at: Timestamp,
    pub token_rotated_at: Option<Timestamp>,
    pub last_seen_at: Option<Timestamp>,
    pub last_seen_ip: Option<IpAddr>,
    pub version: Option<String>,
    pub hostname: Option<String>,
    /// As the Warden reported them, in its order of preference.
    pub harnesses: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewWarden {
    pub id: WardenId,
    pub probe_id: ProbeId,
    pub name: String,
    pub token_hash: [u8; 32],
    pub token_prefix: String,
    pub created_at: Timestamp,
}

/// What a Warden says about itself when it starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WardenHelloRecord {
    pub at: Timestamp,
    pub ip: Option<IpAddr>,
    pub version: String,
    pub hostname: String,
    pub harnesses: Vec<String>,
}

#[derive(FromRow)]
struct WardenRow {
    id: Uuid,
    probe_id: Uuid,
    name: String,
    token_prefix: String,
    enabled: bool,
    created_at: Timestamp,
    token_rotated_at: Option<Timestamp>,
    last_seen_at: Option<Timestamp>,
    last_seen_ip: Option<IpNetwork>,
    version: Option<String>,
    hostname: Option<String>,
    harnesses: Vec<String>,
}

impl From<WardenRow> for Warden {
    fn from(r: WardenRow) -> Self {
        Warden {
            id: WardenId(r.id),
            probe_id: ProbeId(r.probe_id),
            name: r.name,
            token_prefix: r.token_prefix,
            enabled: r.enabled,
            created_at: r.created_at,
            token_rotated_at: r.token_rotated_at,
            last_seen_at: r.last_seen_at,
            last_seen_ip: r.last_seen_ip.map(ip),
            version: r.version,
            hostname: r.hostname,
            harnesses: r.harnesses,
        }
    }
}

const WARDEN_COLS: &str = "id, probe_id, name, token_prefix, enabled, created_at, \
     token_rotated_at, last_seen_at, last_seen_ip, version, hostname, harnesses";

pub struct Wardens<'a> {
    pool: &'a PgPool,
}

impl<'a> Wardens<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        Wardens { pool }
    }

    /// Register a Warden. A probe has at most one: a second is a `Conflict`.
    pub async fn create(&self, w: &NewWarden) -> Result<Warden> {
        let row = sqlx::query_as::<_, WardenRow>(&format!(
            "INSERT INTO wardens (id, probe_id, name, token_hash, token_prefix, created_at)
             VALUES ($1, $2, $3, $4, $5, $6) RETURNING {WARDEN_COLS}"
        ))
        .bind(w.id.0)
        .bind(w.probe_id.0)
        .bind(&w.name)
        .bind(w.token_hash.as_slice())
        .bind(&w.token_prefix)
        .bind(w.created_at)
        .fetch_one(self.pool)
        .await
        .map_err(|e| on_unique(e, || "this probe already has a Warden".to_owned()))?;
        Ok(row.into())
    }

    pub async fn list(&self) -> Result<Vec<Warden>> {
        Ok(sqlx::query_as::<_, WardenRow>(&format!(
            "SELECT {WARDEN_COLS} FROM wardens ORDER BY lower(name), id"
        ))
        .fetch_all(self.pool)
        .await?
        .into_iter()
        .map(Warden::from)
        .collect())
    }

    pub async fn get(&self, id: WardenId) -> Result<Warden> {
        sqlx::query_as::<_, WardenRow>(&format!("SELECT {WARDEN_COLS} FROM wardens WHERE id = $1"))
            .bind(id.0)
            .fetch_optional(self.pool)
            .await?
            .map(Warden::from)
            .ok_or_else(|| Error::not_found("warden", id))
    }

    /// The Warden that serves `probe`, if one is registered.
    pub async fn for_probe(&self, probe: ProbeId) -> Result<Option<Warden>> {
        Ok(sqlx::query_as::<_, WardenRow>(&format!(
            "SELECT {WARDEN_COLS} FROM wardens WHERE probe_id = $1"
        ))
        .bind(probe.0)
        .fetch_optional(self.pool)
        .await?
        .map(Warden::from))
    }

    /// The Warden whose token hashes to `hash`, with the hash as stored so the caller can
    /// compare it in constant time.
    pub async fn find_by_hash(&self, hash: &[u8; 32]) -> Result<Option<(Warden, [u8; 32])>> {
        #[derive(FromRow)]
        struct WithHash {
            #[sqlx(flatten)]
            row: WardenRow,
            token_hash: Vec<u8>,
        }
        let r = sqlx::query_as::<_, WithHash>(&format!(
            "SELECT {WARDEN_COLS}, token_hash FROM wardens WHERE token_hash = $1"
        ))
        .bind(hash.as_slice())
        .fetch_optional(self.pool)
        .await?;
        match r {
            None => Ok(None),
            Some(r) => {
                let stored: [u8; 32] = r
                    .token_hash
                    .try_into()
                    .map_err(|_| Error::decode("warden token hash", "wrong length"))?;
                Ok(Some((r.row.into(), stored)))
            }
        }
    }

    /// Replace the token: the old one stops working at once.
    pub async fn rotate_token(
        &self,
        id: WardenId,
        hash: &[u8; 32],
        prefix: &str,
        now: Timestamp,
    ) -> Result<Warden> {
        sqlx::query_as::<_, WardenRow>(&format!(
            "UPDATE wardens SET token_hash = $2, token_prefix = $3, token_rotated_at = $4
             WHERE id = $1 RETURNING {WARDEN_COLS}"
        ))
        .bind(id.0)
        .bind(hash.as_slice())
        .bind(prefix)
        .bind(now)
        .fetch_optional(self.pool)
        .await?
        .map(Warden::from)
        .ok_or_else(|| Error::not_found("warden", id))
    }

    pub async fn update(
        &self,
        id: WardenId,
        name: Option<&str>,
        enabled: Option<bool>,
    ) -> Result<Warden> {
        sqlx::query_as::<_, WardenRow>(&format!(
            "UPDATE wardens SET name = coalesce($2, name), enabled = coalesce($3, enabled)
             WHERE id = $1 RETURNING {WARDEN_COLS}"
        ))
        .bind(id.0)
        .bind(name)
        .bind(enabled)
        .fetch_optional(self.pool)
        .await?
        .map(Warden::from)
        .ok_or_else(|| Error::not_found("warden", id))
    }

    /// Remove a Warden. Its sessions stay, without a Warden; the caller ends the open ones.
    pub async fn delete(&self, id: WardenId) -> Result<Warden> {
        sqlx::query_as::<_, WardenRow>(&format!(
            "DELETE FROM wardens WHERE id = $1 RETURNING {WARDEN_COLS}"
        ))
        .bind(id.0)
        .fetch_optional(self.pool)
        .await?
        .map(Warden::from)
        .ok_or_else(|| Error::not_found("warden", id))
    }

    pub async fn record_hello(&self, id: WardenId, h: &WardenHelloRecord) -> Result<Warden> {
        sqlx::query_as::<_, WardenRow>(&format!(
            "UPDATE wardens SET last_seen_at = $2, last_seen_ip = $3, version = $4, hostname = $5,
                    harnesses = $6
             WHERE id = $1 RETURNING {WARDEN_COLS}"
        ))
        .bind(id.0)
        .bind(h.at)
        .bind(h.ip.map(inet))
        .bind(&h.version)
        .bind(&h.hostname)
        .bind(&h.harnesses)
        .fetch_optional(self.pool)
        .await?
        .map(Warden::from)
        .ok_or_else(|| Error::not_found("warden", id))
    }

    /// Record that a Warden called, at most once a minute.
    pub async fn touch(&self, id: WardenId, now: Timestamp, from: Option<IpAddr>) -> Result<()> {
        sqlx::query(
            "UPDATE wardens SET last_seen_at = $2, last_seen_ip = $3
             WHERE id = $1 AND (last_seen_at IS NULL OR last_seen_at <= $2 - interval '1 minute'
                                OR last_seen_ip IS DISTINCT FROM $3)",
        )
        .bind(id.0)
        .bind(now)
        .bind(from.map(inet))
        .execute(self.pool)
        .await?;
        Ok(())
    }
}

// Playbooks ---------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPlaybook {
    pub id: PlaybookId,
    pub playbook: Playbook,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub version: i64,
}

/// A node whose settings name a playbook.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaybookUse {
    /// `probe`, `group`, `device` or `sensor`.
    pub node_kind: String,
    pub node_id: Uuid,
    pub name: String,
}

#[derive(FromRow)]
struct PlaybookRow {
    id: Uuid,
    playbook: Json<Playbook>,
    created_at: Timestamp,
    updated_at: Timestamp,
    version: i64,
}

impl From<PlaybookRow> for StoredPlaybook {
    fn from(r: PlaybookRow) -> Self {
        StoredPlaybook {
            id: PlaybookId(r.id),
            playbook: r.playbook.0,
            created_at: r.created_at,
            updated_at: r.updated_at,
            version: r.version,
        }
    }
}

const PLAYBOOK_COLS: &str = "id, playbook, created_at, updated_at, version";

fn playbook_taken(name: &str) -> String {
    format!("a playbook named {name:?} already exists")
}

pub struct Playbooks<'a> {
    pool: &'a PgPool,
}

impl<'a> Playbooks<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        Playbooks { pool }
    }

    pub async fn list(&self) -> Result<Vec<StoredPlaybook>> {
        Ok(sqlx::query_as::<_, PlaybookRow>(&format!(
            "SELECT {PLAYBOOK_COLS} FROM warden_playbooks ORDER BY lower(name), id"
        ))
        .fetch_all(self.pool)
        .await?
        .into_iter()
        .map(StoredPlaybook::from)
        .collect())
    }

    pub async fn get(&self, id: PlaybookId) -> Result<StoredPlaybook> {
        self.find(id)
            .await?
            .ok_or_else(|| Error::not_found("playbook", id))
    }

    pub async fn find(&self, id: PlaybookId) -> Result<Option<StoredPlaybook>> {
        Ok(sqlx::query_as::<_, PlaybookRow>(&format!(
            "SELECT {PLAYBOOK_COLS} FROM warden_playbooks WHERE id = $1"
        ))
        .bind(id.0)
        .fetch_optional(self.pool)
        .await?
        .map(StoredPlaybook::from))
    }

    /// Ids and names of every playbook.
    pub async fn names(&self) -> Result<Vec<(PlaybookId, String)>> {
        let rows: Vec<(Uuid, String)> =
            sqlx::query_as("SELECT id, name FROM warden_playbooks ORDER BY lower(name), id")
                .fetch_all(self.pool)
                .await?;
        Ok(rows
            .into_iter()
            .map(|(id, n)| (PlaybookId(id), n))
            .collect())
    }

    /// Store a playbook the caller has validated. Names are unique ignoring case.
    pub async fn create(
        &self,
        id: PlaybookId,
        p: &Playbook,
        now: Timestamp,
    ) -> Result<StoredPlaybook> {
        let mut p = p.clone();
        p.name = p.name.trim().to_owned();
        let row = sqlx::query_as::<_, PlaybookRow>(&format!(
            "INSERT INTO warden_playbooks (id, name, playbook, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $4) RETURNING {PLAYBOOK_COLS}"
        ))
        .bind(id.0)
        .bind(&p.name)
        .bind(Json(&p))
        .bind(now)
        .fetch_one(self.pool)
        .await
        .map_err(|e| on_unique(e, || playbook_taken(&p.name)))?;
        Ok(row.into())
    }

    /// Replace a playbook. Sessions already created keep the copy they were made with.
    pub async fn update(
        &self,
        id: PlaybookId,
        expected_version: i64,
        p: &Playbook,
        now: Timestamp,
    ) -> Result<StoredPlaybook> {
        let mut p = p.clone();
        p.name = p.name.trim().to_owned();
        let row = sqlx::query_as::<_, PlaybookRow>(&format!(
            "UPDATE warden_playbooks SET name = $3, playbook = $4, updated_at = $5,
                    version = version + 1
             WHERE id = $1 AND version = $2 RETURNING {PLAYBOOK_COLS}"
        ))
        .bind(id.0)
        .bind(expected_version)
        .bind(&p.name)
        .bind(Json(&p))
        .bind(now)
        .fetch_optional(self.pool)
        .await
        .map_err(|e| on_unique(e, || playbook_taken(&p.name)))?;
        match row {
            Some(r) => Ok(r.into()),
            None => Err(self.missing_or_conflict(id, expected_version).await),
        }
    }

    async fn missing_or_conflict(&self, id: PlaybookId, expected: i64) -> Error {
        match self.find(id).await {
            Ok(Some(_)) => Error::VersionConflict {
                entity: "playbook",
                id: id.to_string(),
                expected,
            },
            Ok(None) => Error::not_found("playbook", id),
            Err(e) => e,
        }
    }

    /// The nodes whose own settings name the playbook.
    pub async fn usage(&self, id: PlaybookId) -> Result<Vec<PlaybookUse>> {
        usage_with(self.pool, id).await
    }

    /// Delete a playbook no node setting names. One that is still named is refused with
    /// `Conflict`, in the same transaction, so a setting added meanwhile is not left dangling.
    pub async fn delete(&self, id: PlaybookId, expected_version: i64) -> Result<StoredPlaybook> {
        let mut tx = self.pool.begin().await?;
        // Node settings change under the configuration lock; taking it here orders this
        // check after any settings write that is under way.
        sqlx::query("SELECT revision FROM config_revision FOR UPDATE")
            .execute(&mut *tx)
            .await?;
        let used = usage_with(&mut *tx, id).await?;
        if !used.is_empty() {
            return Err(Error::Conflict(format!(
                "the playbook is still named by {} node setting(s)",
                used.len()
            )));
        }
        let row = sqlx::query_as::<_, PlaybookRow>(&format!(
            "DELETE FROM warden_playbooks WHERE id = $1 AND version = $2 RETURNING {PLAYBOOK_COLS}"
        ))
        .bind(id.0)
        .bind(expected_version)
        .fetch_optional(&mut *tx)
        .await?;
        match row {
            Some(r) => {
                tx.commit().await?;
                Ok(r.into())
            }
            None => {
                drop(tx);
                Err(self.missing_or_conflict(id, expected_version).await)
            }
        }
    }
}

async fn usage_with<'e>(
    exec: impl sqlx::PgExecutor<'e>,
    id: PlaybookId,
) -> Result<Vec<PlaybookUse>> {
    let rows: Vec<(String, Uuid, String)> = sqlx::query_as(
        "SELECT 'probe', id, name FROM probes WHERE settings->'warden'->>'playbook' = $1::text
         UNION ALL SELECT 'group', id, name FROM groups WHERE settings->'warden'->>'playbook' = $1::text
         UNION ALL SELECT 'device', id, name FROM devices WHERE settings->'warden'->>'playbook' = $1::text
         UNION ALL SELECT 'sensor', id, name FROM sensors WHERE settings->'warden'->>'playbook' = $1::text
         ORDER BY 1, 3, 2",
    )
    .bind(id.0)
    .fetch_all(exec)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(node_kind, node_id, name)| PlaybookUse {
            node_kind,
            node_id,
            name,
        })
        .collect())
}

// Sessions ----------------------------------------------------------------------------------------

/// Which step a claim hands out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStepKind {
    Investigate,
    Execute,
}

impl SessionStepKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SessionStepKind::Investigate => "investigate",
            SessionStepKind::Execute => "execute",
        }
    }

    pub fn parse(s: &str) -> Option<SessionStepKind> {
        match s {
            "investigate" => Some(SessionStepKind::Investigate),
            "execute" => Some(SessionStepKind::Execute),
            _ => None,
        }
    }
}

/// One release of credentials: which ids, in which step, when. Never a value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseRecord {
    pub step: SessionStepKind,
    pub at: Timestamp,
    pub credentials: Vec<CredentialId>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaintenanceSession {
    pub id: SessionId,
    pub incident_id: IncidentId,
    pub sensor_id: SensorId,
    pub device_id: DeviceId,
    pub probe_id: ProbeId,
    pub warden_id: Option<WardenId>,
    pub state: SessionState,
    pub mode: WardenMode,
    pub harness: Option<HarnessKind>,
    pub playbook_id: Option<PlaybookId>,
    pub playbook: Option<Playbook>,
    pub hosts: Vec<SessionHost>,
    pub step: Option<SessionStepKind>,
    pub created_at: Timestamp,
    pub claimed_at: Option<Timestamp>,
    pub deadline_at: Timestamp,
    pub proposed_at: Option<Timestamp>,
    pub finished_at: Option<Timestamp>,
    pub outcome: Option<SessionOutcome>,
    pub report: String,
    pub proposal: Option<Proposal>,
    pub reason: Option<String>,
    pub decided_by: Option<UserId>,
    pub decided_by_name: Option<String>,
    pub decided_at: Option<Timestamp>,
    pub releases: Vec<ReleaseRecord>,
    pub redactions: i32,
}

impl MaintenanceSession {
    /// Every credential id the session's hosts may use.
    pub fn credential_ids(&self) -> Vec<CredentialId> {
        let mut out: Vec<CredentialId> = Vec::new();
        for h in &self.hosts {
            if let Some(c) = h.credential
                && !out.contains(&c)
            {
                out.push(c);
            }
        }
        out
    }

    /// Every credential id released in any step.
    pub fn released_ids(&self) -> Vec<CredentialId> {
        let mut out: Vec<CredentialId> = Vec::new();
        for r in &self.releases {
            for c in &r.credentials {
                if !out.contains(c) {
                    out.push(*c);
                }
            }
        }
        out
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct NewMaintenanceSession {
    pub id: SessionId,
    pub incident_id: IncidentId,
    pub sensor_id: SensorId,
    pub device_id: DeviceId,
    pub probe_id: ProbeId,
    pub warden_id: WardenId,
    pub mode: WardenMode,
    pub harness: Option<HarnessKind>,
    pub playbook_id: Option<PlaybookId>,
    pub playbook: Option<Playbook>,
    pub hosts: Vec<SessionHost>,
    pub created_at: Timestamp,
    pub deadline_at: Timestamp,
}

/// What a transition sets. Fields left `None` keep their value.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SessionChange {
    pub state: Option<SessionState>,
    pub deadline_at: Option<Timestamp>,
    pub proposed_at: Option<Timestamp>,
    pub finished_at: Option<Timestamp>,
    pub outcome: Option<SessionOutcome>,
    pub report: Option<String>,
    pub proposal: Option<Proposal>,
    pub reason: Option<String>,
    /// Who approved or rejected, by name as it was then, and when.
    pub decided: Option<(UserId, String, Timestamp)>,
    pub add_redactions: i32,
}

/// One line of a session's trail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionEvent {
    pub seq: i32,
    pub at: Timestamp,
    pub kind: SessionEventKind,
    pub summary: String,
    pub role: Option<String>,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewSessionEvent {
    pub at: Timestamp,
    pub kind: SessionEventKind,
    pub summary: String,
    pub role: Option<String>,
    pub detail: String,
}

/// The answer to a credential request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Release {
    /// Recorded as released: hand these out.
    Granted {
        session: Box<MaintenanceSession>,
        step: SessionStepKind,
        credentials: Vec<CredentialId>,
    },
    /// No such session, or not this Warden's.
    NotFound,
    /// The session is over, or past its deadline.
    Over(Box<MaintenanceSession>),
    /// The session exists but is not being worked on now.
    NotHeld(Box<MaintenanceSession>),
    /// This step's credentials were already handed out.
    AlreadyReleased(Box<MaintenanceSession>),
}

/// Keyset position in the session list, newest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionCursor {
    pub at: Timestamp,
    pub id: SessionId,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SessionQuery {
    pub incident: Option<IncidentId>,
    pub sensor: Option<SensorId>,
    pub states: Option<Vec<SessionState>>,
    pub after: Option<SessionCursor>,
    pub limit: usize,
    pub visible: Visible,
}

#[derive(FromRow)]
struct SessionRow {
    id: Uuid,
    incident_id: Uuid,
    sensor_id: Uuid,
    device_id: Uuid,
    probe_id: Uuid,
    warden_id: Option<Uuid>,
    state: String,
    mode: String,
    harness: Option<String>,
    playbook_id: Option<Uuid>,
    playbook: Option<Json<Playbook>>,
    hosts: Json<Vec<SessionHost>>,
    step: Option<String>,
    created_at: Timestamp,
    claimed_at: Option<Timestamp>,
    deadline_at: Timestamp,
    proposed_at: Option<Timestamp>,
    finished_at: Option<Timestamp>,
    outcome: Option<String>,
    report: String,
    proposal: Option<Json<Proposal>>,
    reason: Option<String>,
    decided_by: Option<Uuid>,
    decided_by_name: Option<String>,
    decided_at: Option<Timestamp>,
    releases: Json<Vec<ReleaseRecord>>,
    redactions: i32,
}

impl TryFrom<SessionRow> for MaintenanceSession {
    type Error = Error;
    fn try_from(r: SessionRow) -> Result<Self> {
        Ok(MaintenanceSession {
            id: SessionId(r.id),
            incident_id: IncidentId(r.incident_id),
            sensor_id: SensorId(r.sensor_id),
            device_id: DeviceId(r.device_id),
            probe_id: ProbeId(r.probe_id),
            warden_id: r.warden_id.map(WardenId),
            state: SessionState::parse(&r.state)
                .ok_or_else(|| Error::decode("session state", &r.state))?,
            mode: WardenMode::parse(&r.mode)
                .ok_or_else(|| Error::decode("session mode", &r.mode))?,
            harness: match r.harness {
                Some(h) => Some(
                    HarnessKind::parse(&h).ok_or_else(|| Error::decode("session harness", &h))?,
                ),
                None => None,
            },
            playbook_id: r.playbook_id.map(PlaybookId),
            playbook: r.playbook.map(|p| p.0),
            hosts: r.hosts.0,
            step: match r.step {
                Some(s) => {
                    Some(SessionStepKind::parse(&s).ok_or_else(|| Error::decode("step", &s))?)
                }
                None => None,
            },
            created_at: r.created_at,
            claimed_at: r.claimed_at,
            deadline_at: r.deadline_at,
            proposed_at: r.proposed_at,
            finished_at: r.finished_at,
            outcome: match r.outcome {
                Some(o) => {
                    Some(SessionOutcome::parse(&o).ok_or_else(|| Error::decode("outcome", &o))?)
                }
                None => None,
            },
            report: r.report,
            proposal: r.proposal.map(|p| p.0),
            reason: r.reason,
            decided_by: r.decided_by.map(UserId),
            decided_by_name: r.decided_by_name,
            decided_at: r.decided_at,
            releases: r.releases.0,
            redactions: r.redactions,
        })
    }
}

const SESSION_COLS: &str = "id, incident_id, sensor_id, device_id, probe_id, warden_id, state, \
     mode, harness, playbook_id, playbook, hosts, step, created_at, claimed_at, deadline_at, \
     proposed_at, finished_at, outcome, report, proposal, reason, decided_by, decided_by_name, \
     decided_at, releases, redactions";

/// The states in which a session can still move.
pub const OPEN_STATES: &[SessionState] = &[
    SessionState::Queued,
    SessionState::Running,
    SessionState::AwaitingApproval,
    SessionState::Approved,
    SessionState::Executing,
];

fn names(states: &[SessionState]) -> Vec<&'static str> {
    states.iter().map(|s| s.as_str()).collect()
}

fn rows(rs: Vec<SessionRow>) -> Result<Vec<MaintenanceSession>> {
    rs.into_iter().map(MaintenanceSession::try_from).collect()
}

pub struct MaintenanceSessions<'a> {
    pool: &'a PgPool,
}

impl<'a> MaintenanceSessions<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        MaintenanceSessions { pool }
    }

    pub async fn create(&self, n: &NewMaintenanceSession) -> Result<MaintenanceSession> {
        sqlx::query_as::<_, SessionRow>(&format!(
            "INSERT INTO maintenance_sessions (id, incident_id, sensor_id, device_id, probe_id,
                 warden_id, state, mode, harness, playbook_id, playbook, hosts, created_at,
                 deadline_at)
             VALUES ($1, $2, $3, $4, $5, $6, 'queued', $7, $8, $9, $10, $11, $12, $13)
             RETURNING {SESSION_COLS}"
        ))
        .bind(n.id.0)
        .bind(n.incident_id.0)
        .bind(n.sensor_id.0)
        .bind(n.device_id.0)
        .bind(n.probe_id.0)
        .bind(n.warden_id.0)
        .bind(n.mode.as_str())
        .bind(n.harness.map(|h| h.as_str()))
        .bind(n.playbook_id.map(|p| p.0))
        .bind(n.playbook.as_ref().map(Json))
        .bind(Json(&n.hosts))
        .bind(n.created_at)
        .bind(n.deadline_at)
        .fetch_one(self.pool)
        .await?
        .try_into()
    }

    pub async fn get(&self, id: SessionId) -> Result<MaintenanceSession> {
        self.find(id)
            .await?
            .ok_or_else(|| Error::not_found("maintenance session", id))
    }

    pub async fn find(&self, id: SessionId) -> Result<Option<MaintenanceSession>> {
        sqlx::query_as::<_, SessionRow>(&format!(
            "SELECT {SESSION_COLS} FROM maintenance_sessions WHERE id = $1"
        ))
        .bind(id.0)
        .fetch_optional(self.pool)
        .await?
        .map(MaintenanceSession::try_from)
        .transpose()
    }

    /// Whether a session that can still move exists for the device.
    pub async fn open_for_device(&self, device: DeviceId) -> Result<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM maintenance_sessions
                            WHERE device_id = $1 AND state = ANY($2))",
        )
        .bind(device.0)
        .bind(names(OPEN_STATES))
        .fetch_one(self.pool)
        .await?)
    }

    /// Sessions created for the device at or after `since`.
    pub async fn created_for_device_since(
        &self,
        device: DeviceId,
        since: Timestamp,
    ) -> Result<i64> {
        Ok(sqlx::query_scalar(
            "SELECT count(*) FROM maintenance_sessions WHERE device_id = $1 AND created_at >= $2",
        )
        .bind(device.0)
        .bind(since)
        .fetch_one(self.pool)
        .await?)
    }

    /// Sessions that wait for the Warden to claim them: queued, or approved and not yet taken.
    pub async fn waiting_for_warden(&self, warden: WardenId) -> Result<i64> {
        Ok(sqlx::query_scalar(
            "SELECT count(*) FROM maintenance_sessions
             WHERE warden_id = $1 AND state IN ('queued', 'approved')",
        )
        .bind(warden.0)
        .fetch_one(self.pool)
        .await?)
    }

    /// Claim the oldest session waiting for `warden`, atomically: two claims never get the same
    /// one. A queued session becomes `running` (step investigate) with `investigate_until` as its
    /// deadline, an approved one `executing` (step execute) with `execute_until`. Sessions past
    /// their deadline are left for the sweep.
    pub async fn claim(
        &self,
        warden: WardenId,
        now: Timestamp,
        investigate_until: Timestamp,
        execute_until: Timestamp,
    ) -> Result<Option<MaintenanceSession>> {
        sqlx::query_as::<_, SessionRow>(&format!(
            "WITH next AS (
                 SELECT id FROM maintenance_sessions
                 WHERE warden_id = $1 AND state IN ('queued', 'approved') AND deadline_at > $2
                 ORDER BY created_at, id
                 LIMIT 1
                 FOR UPDATE SKIP LOCKED)
             UPDATE maintenance_sessions m SET
                 state = CASE m.state WHEN 'queued' THEN 'running' ELSE 'executing' END,
                 step = CASE m.state WHEN 'queued' THEN 'investigate' ELSE 'execute' END,
                 claimed_at = $2,
                 deadline_at = CASE m.state WHEN 'queued' THEN $3 ELSE $4 END
             FROM next WHERE m.id = next.id
             RETURNING {}",
            SESSION_COLS
                .split(", ")
                .map(|c| format!("m.{c}"))
                .collect::<Vec<_>>()
                .join(", ")
        ))
        .bind(warden.0)
        .bind(now)
        .bind(investigate_until)
        .bind(execute_until)
        .fetch_optional(self.pool)
        .await?
        .map(MaintenanceSession::try_from)
        .transpose()
    }

    /// Change a session if, and only if, it is in one of `from`. `None` when it was not (or does
    /// not exist): someone else moved it first.
    pub async fn transition(
        &self,
        id: SessionId,
        from: &[SessionState],
        ch: &SessionChange,
    ) -> Result<Option<MaintenanceSession>> {
        let mut q: QueryBuilder<Postgres> = QueryBuilder::new("UPDATE maintenance_sessions SET ");
        let mut set = q.separated(", ");
        set.push("redactions = redactions + ")
            .push_bind_unseparated(ch.add_redactions);
        if let Some(s) = ch.state {
            set.push("state = ").push_bind_unseparated(s.as_str());
        }
        if let Some(t) = ch.deadline_at {
            set.push("deadline_at = ").push_bind_unseparated(t);
        }
        if let Some(t) = ch.proposed_at {
            set.push("proposed_at = ").push_bind_unseparated(t);
        }
        if let Some(t) = ch.finished_at {
            set.push("finished_at = ").push_bind_unseparated(t);
        }
        if let Some(o) = ch.outcome {
            set.push("outcome = ").push_bind_unseparated(o.as_str());
        }
        if let Some(r) = &ch.report {
            set.push("report = ").push_bind_unseparated(r.clone());
        }
        if let Some(p) = &ch.proposal {
            set.push("proposal = ")
                .push_bind_unseparated(Json(p.clone()));
        }
        if let Some(r) = &ch.reason {
            set.push("reason = ").push_bind_unseparated(r.clone());
        }
        if let Some((user, name, at)) = &ch.decided {
            set.push("decided_by = ").push_bind_unseparated(user.0);
            set.push("decided_by_name = ")
                .push_bind_unseparated(name.clone());
            set.push("decided_at = ").push_bind_unseparated(*at);
        }
        q.push(" WHERE id = ")
            .push_bind(id.0)
            .push(" AND state = ANY(")
            .push_bind(names(from))
            .push(") RETURNING ")
            .push(SESSION_COLS);
        q.build_query_as::<SessionRow>()
            .fetch_optional(self.pool)
            .await?
            .map(MaintenanceSession::try_from)
            .transpose()
    }

    /// Count replacements the core made in what a Warden sent, whatever the state.
    pub async fn add_redactions(&self, id: SessionId, n: i32) -> Result<()> {
        if n == 0 {
            return Ok(());
        }
        sqlx::query("UPDATE maintenance_sessions SET redactions = redactions + $2 WHERE id = $1")
            .bind(id.0)
            .bind(n)
            .execute(self.pool)
            .await?;
        Ok(())
    }

    /// Record a credential release for the step `warden` holds now, once per step, and say
    /// which credentials to hand out: those in the hosts snapshot that are, at this moment,
    /// still marked for release, of an SSH kind and allowed on the host's address. Everything
    /// is checked under the session's row lock.
    pub async fn begin_release(
        &self,
        id: SessionId,
        warden: WardenId,
        now: Timestamp,
    ) -> Result<Release> {
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query_as::<_, SessionRow>(&format!(
            "SELECT {SESSION_COLS} FROM maintenance_sessions WHERE id = $1 FOR UPDATE"
        ))
        .bind(id.0)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Ok(Release::NotFound);
        };
        let s = MaintenanceSession::try_from(row)?;
        if s.warden_id != Some(warden) {
            return Ok(Release::NotFound);
        }
        if s.state.is_terminal() || s.deadline_at <= now {
            return Ok(Release::Over(Box::new(s)));
        }
        let (true, Some(step)) = (s.state.is_held(), s.step) else {
            return Ok(Release::NotHeld(Box::new(s)));
        };
        if s.releases.iter().any(|r| r.step == step) {
            return Ok(Release::AlreadyReleased(Box::new(s)));
        }
        let wanted = s.credential_ids();
        let ids: Vec<Uuid> = wanted.iter().map(|c| c.0).collect();
        let allowed: Vec<(Uuid, Option<Vec<IpNetwork>>)> = sqlx::query_as(
            "SELECT c.id, t.ranges FROM credentials c
             LEFT JOIN credential_targets t ON t.credential_id = c.id
             WHERE c.id = ANY($1) AND c.purpose = 'general' AND c.warden_release
               AND c.kind IN ('ssh_password', 'ssh_key')",
        )
        .bind(&ids)
        .fetch_all(&mut *tx)
        .await?;
        let allowed: HashMap<Uuid, Option<Vec<IpNetwork>>> = allowed.into_iter().collect();
        let mut out: Vec<CredentialId> = Vec::new();
        for h in &s.hosts {
            let Some(c) = h.credential else { continue };
            let Some(ranges) = allowed.get(&c.0) else {
                continue;
            };
            let on_target = match ranges {
                None => true,
                Some(r) => h
                    .address
                    .parse::<IpAddr>()
                    .is_ok_and(|a| r.iter().any(|n| n.contains(a))),
            };
            if on_target && !out.contains(&c) {
                out.push(c);
            }
        }
        let record = ReleaseRecord {
            step,
            at: now,
            credentials: out.clone(),
        };
        let updated = sqlx::query_as::<_, SessionRow>(&format!(
            "UPDATE maintenance_sessions SET releases = releases || jsonb_build_array($2::jsonb)
             WHERE id = $1 RETURNING {SESSION_COLS}"
        ))
        .bind(id.0)
        .bind(Json(&record))
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Release::Granted {
            session: Box::new(updated.try_into()?),
            step,
            credentials: out,
        })
    }

    /// Take back a release whose values could not be handed out (a credential kept in an
    /// external store could not be read), so the Warden may ask again in the same step. Only
    /// the exact record `begin_release` appended is removed, and only while it is the last.
    pub async fn withdraw_release(&self, id: SessionId, record: &ReleaseRecord) -> Result<bool> {
        let done = sqlx::query(
            "UPDATE maintenance_sessions
                SET releases = releases - (jsonb_array_length(releases) - 1)
              WHERE id = $1 AND jsonb_array_length(releases) > 0 AND releases -> -1 = $2::jsonb",
        )
        .bind(id.0)
        .bind(Json(record))
        .execute(self.pool)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Append events after the last one, at most up to `MAX_EVENTS_PER_SESSION` in all. Returns
    /// how many were stored; the rest are dropped.
    pub async fn append_events(&self, id: SessionId, events: &[NewSessionEvent]) -> Result<usize> {
        if events.is_empty() {
            return Ok(0);
        }
        let mut tx = self.pool.begin().await?;
        // Serialises appends to one session, so sequence numbers do not collide.
        sqlx::query("SELECT 1 FROM maintenance_sessions WHERE id = $1 FOR UPDATE")
            .bind(id.0)
            .execute(&mut *tx)
            .await?;
        let (count, last): (i64, Option<i32>) = sqlx::query_as(
            "SELECT count(*), max(seq) FROM maintenance_session_events WHERE session_id = $1",
        )
        .bind(id.0)
        .fetch_one(&mut *tx)
        .await?;
        let room = (MAX_EVENTS_PER_SESSION as i64 - count).max(0) as usize;
        let take = events.len().min(room);
        let mut seq = last.unwrap_or(0);
        for e in &events[..take] {
            seq += 1;
            sqlx::query(
                "INSERT INTO maintenance_session_events (session_id, seq, at, kind, summary, role,
                     detail)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(id.0)
            .bind(seq)
            .bind(e.at)
            .bind(e.kind.as_str())
            .bind(&e.summary)
            .bind(e.role.as_deref())
            .bind(&e.detail)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(take)
    }

    /// The trail of a session, oldest first.
    pub async fn events(&self, id: SessionId) -> Result<Vec<SessionEvent>> {
        let rows: Vec<(i32, Timestamp, String, String, Option<String>, String)> = sqlx::query_as(
            "SELECT seq, at, kind, summary, role, detail FROM maintenance_session_events
             WHERE session_id = $1 ORDER BY seq",
        )
        .bind(id.0)
        .fetch_all(self.pool)
        .await?;
        rows.into_iter()
            .map(|(seq, at, kind, summary, role, detail)| {
                Ok(SessionEvent {
                    seq,
                    at,
                    kind: SessionEventKind::parse(&kind)
                        .ok_or_else(|| Error::decode("session event kind", &kind))?,
                    summary,
                    role,
                    detail,
                })
            })
            .collect()
    }

    /// Sessions that can still move and whose deadline is at or before `now`.
    pub async fn due(&self, now: Timestamp) -> Result<Vec<MaintenanceSession>> {
        rows(
            sqlx::query_as::<_, SessionRow>(&format!(
                "SELECT {SESSION_COLS} FROM maintenance_sessions
                 WHERE state = ANY($1) AND deadline_at <= $2 ORDER BY deadline_at, id"
            ))
            .bind(names(OPEN_STATES))
            .bind(now)
            .fetch_all(self.pool)
            .await?,
        )
    }

    /// Hold back the session of `incident` until `due_at`, the end of its policy's start delay.
    /// Deferring an incident again moves its due time.
    pub async fn defer(
        &self,
        incident: IncidentId,
        due_at: Timestamp,
        delay_secs: u32,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO warden_deferrals (incident_id, due_at, delay_secs) VALUES ($1, $2, $3)
             ON CONFLICT (incident_id) DO UPDATE SET due_at = $2, delay_secs = $3",
        )
        .bind(incident.0)
        .bind(due_at)
        .bind(i32::try_from(delay_secs).unwrap_or(i32::MAX))
        .execute(self.pool)
        .await?;
        Ok(())
    }

    /// Take every deferred incident due at or before `now`, oldest first. Each is handed out
    /// once: two sweeps never take the same one.
    pub async fn take_due_deferrals(&self, now: Timestamp) -> Result<Vec<IncidentId>> {
        let mut ids: Vec<(Uuid, Timestamp)> = sqlx::query_as(
            "DELETE FROM warden_deferrals WHERE due_at <= $1 RETURNING incident_id, due_at",
        )
        .bind(now)
        .fetch_all(self.pool)
        .await?;
        ids.sort_by_key(|&(id, due)| (due, id));
        Ok(ids.into_iter().map(|(id, _)| IncidentId(id)).collect())
    }

    /// Drop the deferral of `incident`, returning the delay it waited out if there was one.
    pub async fn take_deferral(&self, incident: IncidentId) -> Result<Option<u32>> {
        let delay: Option<i32> = sqlx::query_scalar(
            "DELETE FROM warden_deferrals WHERE incident_id = $1 RETURNING delay_secs",
        )
        .bind(incident.0)
        .fetch_optional(self.pool)
        .await?;
        Ok(delay.map(|d| u32::try_from(d).unwrap_or(0)))
    }

    /// Sessions of the incident in one of `states`.
    pub async fn for_incident(
        &self,
        incident: IncidentId,
        states: &[SessionState],
    ) -> Result<Vec<MaintenanceSession>> {
        rows(
            sqlx::query_as::<_, SessionRow>(&format!(
                "SELECT {SESSION_COLS} FROM maintenance_sessions
                 WHERE incident_id = $1 AND state = ANY($2) ORDER BY created_at, id"
            ))
            .bind(incident.0)
            .bind(names(states))
            .fetch_all(self.pool)
            .await?,
        )
    }

    /// Every session in one of `states`, optionally of one Warden.
    pub async fn in_states(
        &self,
        states: &[SessionState],
        warden: Option<WardenId>,
    ) -> Result<Vec<MaintenanceSession>> {
        rows(
            sqlx::query_as::<_, SessionRow>(&format!(
                "SELECT {SESSION_COLS} FROM maintenance_sessions
                 WHERE state = ANY($1) AND ($2::uuid IS NULL OR warden_id = $2)
                 ORDER BY created_at, id"
            ))
            .bind(names(states))
            .bind(warden.map(|w| w.0))
            .fetch_all(self.pool)
            .await?,
        )
    }

    /// A page of sessions, newest first, of what the caller may see.
    pub async fn list(&self, q: &SessionQuery) -> Result<Page<MaintenanceSession, SessionCursor>> {
        let states: Option<Vec<&str>> = q.states.as_deref().map(names);
        let sql = format!(
            "SELECT {SESSION_COLS} FROM maintenance_sessions m
             WHERE ($1::uuid IS NULL OR m.incident_id = $1)
               AND ($2::uuid IS NULL OR m.sensor_id = $2)
               AND ($3::text[] IS NULL OR m.state = ANY($3))
               AND ($4::timestamptz IS NULL OR (m.created_at, m.id) < ($4, $5))
               AND {vis}
             ORDER BY m.created_at DESC, m.id DESC
             LIMIT $6",
            vis = visible_predicate("m", 7),
        );
        let items = rows(
            sqlx::query_as::<_, SessionRow>(&sql)
                .bind(q.incident.map(|i| i.0))
                .bind(q.sensor.map(|s| s.0))
                .bind(states)
                .bind(q.after.map(|c| c.at))
                .bind(q.after.map(|c| c.id.0))
                .bind(q.limit as i64 + 1)
                .bind(q.visible.all)
                .bind(&q.visible.probes)
                .bind(&q.visible.devices)
                .bind(&q.visible.sensors)
                .fetch_all(self.pool)
                .await?,
        )?;
        Ok(Page::from_overfetch(
            items,
            q.limit,
            |s: &MaintenanceSession| SessionCursor {
                at: s.created_at,
                id: s.id,
            },
        ))
    }

    /// Bounded retention: delete sessions that ended before `cutoff`, with their trail.
    pub async fn prune_finished_before(&self, cutoff: Timestamp) -> Result<u64> {
        Ok(sqlx::query(
            "DELETE FROM maintenance_sessions
             WHERE finished_at < $1 AND state <> ALL($2)",
        )
        .bind(cutoff)
        .bind(names(OPEN_STATES))
        .execute(self.pool)
        .await?
        .rows_affected())
    }

    /// Of `ids`, the credentials a Warden may be handed on `address`: marked for release, of
    /// an SSH kind, and allowed on that address.
    pub async fn releasable_on(
        &self,
        ids: &[CredentialId],
        address: IpAddr,
    ) -> Result<HashSet<CredentialId>> {
        let ids: Vec<Uuid> = ids.iter().map(|c| c.0).collect();
        let rows: Vec<(Uuid, Option<Vec<IpNetwork>>)> = sqlx::query_as(
            "SELECT c.id, t.ranges FROM credentials c
             LEFT JOIN credential_targets t ON t.credential_id = c.id
             WHERE c.id = ANY($1) AND c.purpose = 'general' AND c.warden_release
               AND c.kind IN ('ssh_password', 'ssh_key')",
        )
        .bind(&ids)
        .fetch_all(self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .filter(|(_, r)| {
                r.as_ref()
                    .is_none_or(|r| r.iter().any(|n| n.contains(address)))
            })
            .map(|(id, _)| CredentialId(id))
            .collect())
    }

    /// The SSH host key fingerprint a sensor of the device holds, and the port it was seen on:
    /// one set in a sensor's parameters first, else one a sensor recorded on its first poll.
    pub async fn host_key_of(&self, device: DeviceId) -> Result<Option<(String, Option<u16>)>> {
        let row: Option<(String, Option<String>)> = sqlx::query_as(
            "SELECT k.fp, k.port FROM (
                 SELECT s.params->>'host_key' AS fp, s.params->>'port' AS port, 0 AS pref,
                        s.position, s.id
                 FROM sensors s
                 WHERE s.device_id = $1 AND jsonb_typeof(s.params) = 'object'
                   AND s.params->>'host_key' LIKE 'SHA256:%'
                 UNION ALL
                 SELECT p.state->>'host_key', s.params->>'port', 1, s.position, s.id
                 FROM sensors s JOIN sensor_poll_state p ON p.sensor_id = s.id
                 WHERE s.device_id = $1 AND jsonb_typeof(p.state) = 'object'
                   AND p.state->>'host_key' LIKE 'SHA256:%') k
             ORDER BY k.pref, k.position, k.id
             LIMIT 1",
        )
        .bind(device.0)
        .fetch_optional(self.pool)
        .await?;
        Ok(row.map(|(fp, port)| (fp, port.and_then(|p| p.parse().ok()))))
    }
}
