//! Grants: a role for a user on one probe, group or device (or, from a provider group, on the
//! root). The server decides what a grant allows; this module stores them.

use crate::error::{Error, Result, on_foreign_key, on_unique};
use crate::users::Role;
use probeward_model::{DeviceId, GroupId, ProbeId, Timestamp, UserId};
use sqlx::{FromRow, PgConnection, PgPool};
use uuid::Uuid;

/// A node a grant (or a token scope) can sit on. Sensors take their device's grants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GrantNode {
    Probe(ProbeId),
    Group(GroupId),
    Device(DeviceId),
}

impl GrantNode {
    pub fn kind(self) -> &'static str {
        match self {
            GrantNode::Probe(_) => "probe",
            GrantNode::Group(_) => "group",
            GrantNode::Device(_) => "device",
        }
    }

    pub fn id(self) -> Uuid {
        match self {
            GrantNode::Probe(p) => p.0,
            GrantNode::Group(g) => g.0,
            GrantNode::Device(d) => d.0,
        }
    }

    pub fn parse(kind: &str, id: Uuid) -> Option<GrantNode> {
        match kind {
            "probe" => Some(GrantNode::Probe(ProbeId(id))),
            "group" => Some(GrantNode::Group(GroupId(id))),
            "device" => Some(GrantNode::Device(DeviceId(id))),
            _ => None,
        }
    }

    fn columns(node: Option<GrantNode>) -> (Option<Uuid>, Option<Uuid>, Option<Uuid>) {
        match node {
            None => (None, None, None),
            Some(GrantNode::Probe(p)) => (Some(p.0), None, None),
            Some(GrantNode::Group(g)) => (None, Some(g.0), None),
            Some(GrantNode::Device(d)) => (None, None, Some(d.0)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GrantSource {
    /// Made by an administrator.
    Manual,
    /// From the named group of the sign-in provider; replaced at each login.
    Oidc(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Grant {
    pub id: Uuid,
    pub user_id: UserId,
    /// `None` only for provider-group grants on the root.
    pub node: Option<GrantNode>,
    pub role: Role,
    pub source: GrantSource,
    pub created_at: Timestamp,
    pub created_by: Option<UserId>,
}

/// A grant a provider group gives, for [`Grants::replace_oidc`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OidcGrant {
    pub node: Option<GrantNode>,
    pub role: Role,
    pub group: String,
}

#[derive(FromRow)]
struct Row {
    id: Uuid,
    user_id: Uuid,
    probe_id: Option<Uuid>,
    group_id: Option<Uuid>,
    device_id: Option<Uuid>,
    role: String,
    source: String,
    oidc_group: Option<String>,
    created_at: Timestamp,
    created_by: Option<Uuid>,
}

impl TryFrom<Row> for Grant {
    type Error = Error;
    fn try_from(r: Row) -> Result<Grant> {
        let node = match (r.probe_id, r.group_id, r.device_id) {
            (Some(p), _, _) => Some(GrantNode::Probe(ProbeId(p))),
            (_, Some(g), _) => Some(GrantNode::Group(GroupId(g))),
            (_, _, Some(d)) => Some(GrantNode::Device(DeviceId(d))),
            _ => None,
        };
        let source = match (r.source.as_str(), r.oidc_group) {
            ("manual", _) => GrantSource::Manual,
            ("oidc", Some(g)) => GrantSource::Oidc(g),
            (other, _) => return Err(Error::decode("grant source", other)),
        };
        Ok(Grant {
            id: r.id,
            user_id: UserId(r.user_id),
            node,
            role: Role::parse(&r.role)?,
            source,
            created_at: r.created_at,
            created_by: r.created_by.map(UserId),
        })
    }
}

const COLS: &str = "id, user_id, probe_id, group_id, device_id, role, source, oidc_group, \
     created_at, created_by";

pub struct Grants<'a> {
    pool: &'a PgPool,
}

impl<'a> Grants<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        Grants { pool }
    }

    /// Every grant of one user.
    pub async fn for_user(&self, user: UserId) -> Result<Vec<Grant>> {
        sqlx::query_as::<_, Row>(&format!(
            "SELECT {COLS} FROM access_grants WHERE user_id = $1 ORDER BY created_at, id"
        ))
        .bind(user.0)
        .fetch_all(self.pool)
        .await?
        .into_iter()
        .map(Grant::try_from)
        .collect()
    }

    /// Every grant of every enabled user.
    pub async fn all(&self) -> Result<Vec<Grant>> {
        sqlx::query_as::<_, Row>(&format!(
            "SELECT {COLS} FROM access_grants g
             WHERE EXISTS (SELECT 1 FROM users u WHERE u.id = g.user_id AND NOT u.disabled)
             ORDER BY created_at, id"
        ))
        .fetch_all(self.pool)
        .await?
        .into_iter()
        .map(Grant::try_from)
        .collect()
    }

    pub async fn get(&self, id: Uuid) -> Result<Grant> {
        sqlx::query_as::<_, Row>(&format!("SELECT {COLS} FROM access_grants WHERE id = $1"))
            .bind(id)
            .fetch_optional(self.pool)
            .await?
            .ok_or_else(|| Error::not_found("grant", id))?
            .try_into()
    }

    /// Give `user` `role` on `node`, replacing the manual grant they had there. Returns the new
    /// grant and the one it replaced.
    pub async fn set_manual(
        &self,
        user: UserId,
        node: GrantNode,
        role: Role,
        by: Option<UserId>,
        now: Timestamp,
    ) -> Result<(Grant, Option<Grant>)> {
        let mut tx = self.pool.begin().await?;
        let (p, g, d) = GrantNode::columns(Some(node));
        let before = sqlx::query_as::<_, Row>(&format!(
            "DELETE FROM access_grants
             WHERE user_id = $1 AND source = 'manual'
               AND probe_id IS NOT DISTINCT FROM $2 AND group_id IS NOT DISTINCT FROM $3
               AND device_id IS NOT DISTINCT FROM $4
             RETURNING {COLS}"
        ))
        .bind(user.0)
        .bind(p)
        .bind(g)
        .bind(d)
        .fetch_optional(&mut *tx)
        .await?
        .map(Grant::try_from)
        .transpose()?;
        let grant = insert(&mut tx, user, Some(node), role, None, by, now).await?;
        tx.commit().await?;
        Ok((grant, before))
    }

    /// Remove a manual grant. Provider-group grants are refused: the next login would put them
    /// back, so the mapping is the place to change them.
    pub async fn delete_manual(&self, id: Uuid) -> Result<Grant> {
        let grant = self.get(id).await?;
        if grant.source != GrantSource::Manual {
            return Err(Error::Invalid(
                "this grant comes from a group of the sign-in provider; change the group mapping instead"
                    .into(),
            ));
        }
        sqlx::query("DELETE FROM access_grants WHERE id = $1")
            .bind(id)
            .execute(self.pool)
            .await?;
        Ok(grant)
    }

    /// Make `user`'s provider-group grants exactly `wanted`, at login. Returns the grants
    /// removed and added. A mapping onto a node deleted since is skipped.
    pub async fn replace_oidc(
        &self,
        user: UserId,
        wanted: &[OidcGrant],
        now: Timestamp,
    ) -> Result<(Vec<Grant>, Vec<Grant>)> {
        let mut tx = self.pool.begin().await?;
        let current: Vec<Grant> = sqlx::query_as::<_, Row>(&format!(
            "SELECT {COLS} FROM access_grants WHERE user_id = $1 AND source = 'oidc' FOR UPDATE"
        ))
        .bind(user.0)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .map(Grant::try_from)
        .collect::<Result<_>>()?;
        let key = |g: &Grant| match &g.source {
            GrantSource::Oidc(name) => Some(OidcGrant {
                node: g.node,
                role: g.role,
                group: name.clone(),
            }),
            GrantSource::Manual => None,
        };
        let mut removed = Vec::new();
        for g in &current {
            if !key(g).is_some_and(|k| wanted.contains(&k)) {
                sqlx::query("DELETE FROM access_grants WHERE id = $1")
                    .bind(g.id)
                    .execute(&mut *tx)
                    .await?;
                removed.push(g.clone());
            }
        }
        let mut added = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for w in wanted {
            if !seen.insert(w.clone()) || current.iter().any(|g| key(g).as_ref() == Some(w)) {
                continue;
            }
            match insert(&mut tx, user, w.node, w.role, Some(&w.group), None, now).await {
                Ok(g) => added.push(g),
                Err(Error::Invalid(_)) => {}
                Err(e) => return Err(e),
            }
        }
        tx.commit().await?;
        Ok((removed, added))
    }
}

/// Objects that hang somewhere in the tree without being nodes themselves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placed {
    Incident,
    MaintenanceWindow,
    DiscoveryJob,
    TopologyScan,
    Dependency,
    /// A Warden's maintenance session: it hangs on the sensor of its incident.
    MaintenanceSession,
}

/// Where such an object hangs; the most specific column that is set decides.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Placement {
    pub probe: Option<ProbeId>,
    pub group: Option<GroupId>,
    pub device: Option<DeviceId>,
    pub sensor: Option<probeward_model::SensorId>,
}

impl Grants<'_> {
    /// Where the object `id` hangs, or `None` when there is no such object.
    pub async fn locate(&self, what: Placed, id: Uuid) -> Result<Option<Placement>> {
        let sql = match what {
            Placed::Incident => {
                "SELECT probe_id, NULL::uuid, device_id, sensor_id FROM incidents WHERE id = $1"
            }
            Placed::MaintenanceSession => {
                "SELECT probe_id, NULL::uuid, device_id, sensor_id FROM maintenance_sessions WHERE id = $1"
            }
            Placed::MaintenanceWindow => {
                "SELECT probe_id, group_id, device_id, sensor_id FROM maintenance_windows WHERE id = $1"
            }
            Placed::DiscoveryJob => {
                "SELECT probe_id, target_group_id, NULL::uuid, NULL::uuid FROM discovery_jobs WHERE id = $1"
            }
            Placed::TopologyScan => {
                "SELECT probe_id, group_id, NULL::uuid, NULL::uuid FROM topology_scans WHERE id = $1"
            }
            Placed::Dependency => {
                "SELECT NULL::uuid, NULL::uuid, dependent_device_id, dependent_sensor_id
                 FROM dependencies WHERE id = $1"
            }
        };
        type Row = (Option<Uuid>, Option<Uuid>, Option<Uuid>, Option<Uuid>);
        let row: Option<Row> = sqlx::query_as(sql)
            .bind(id)
            .fetch_optional(self.pool)
            .await?;
        Ok(row.map(|(p, g, d, s)| Placement {
            probe: p.map(ProbeId),
            group: g.map(GroupId),
            device: d.map(DeviceId),
            sensor: s.map(probeward_model::SensorId),
        }))
    }
}

async fn insert(
    tx: &mut PgConnection,
    user: UserId,
    node: Option<GrantNode>,
    role: Role,
    oidc_group: Option<&str>,
    by: Option<UserId>,
    now: Timestamp,
) -> Result<Grant> {
    let (p, g, d) = GrantNode::columns(node);
    // A savepoint, so that a missing node does not abort the caller's transaction.
    sqlx::query("SAVEPOINT grant_insert")
        .execute(&mut *tx)
        .await?;
    let res = sqlx::query_as::<_, Row>(&format!(
        "INSERT INTO access_grants (id, user_id, probe_id, group_id, device_id, role, source,
                                    oidc_group, created_at, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING {COLS}"
    ))
    .bind(Uuid::now_v7())
    .bind(user.0)
    .bind(p)
    .bind(g)
    .bind(d)
    .bind(role.as_str())
    .bind(if oidc_group.is_some() {
        "oidc"
    } else {
        "manual"
    })
    .bind(oidc_group)
    .bind(now)
    .bind(by.map(|u| u.0))
    .fetch_one(&mut *tx)
    .await;
    match res {
        Ok(row) => {
            sqlx::query("RELEASE SAVEPOINT grant_insert")
                .execute(&mut *tx)
                .await?;
            row.try_into()
        }
        Err(e) => {
            sqlx::query("ROLLBACK TO SAVEPOINT grant_insert")
                .execute(&mut *tx)
                .await?;
            let what = node.map_or_else(
                || "the root".to_owned(),
                |n| format!("{} {}", n.kind(), n.id()),
            );
            Err(on_foreign_key(
                on_unique(e, || "that grant exists already".into()),
                || format!("there is no {what}"),
            ))
        }
    }
}
