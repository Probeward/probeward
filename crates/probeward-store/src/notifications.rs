//! Notification events and their per-destination deliveries.
//!
//! An event is created once per `EventId` with the payload the server built. Each destination
//! gets a delivery row that the delivery workers claim, attempt and record. Retries reuse the
//! event id so receivers can deduplicate; an exhausted delivery stays visible.

use crate::destinations::{DestinationKind, group_above};
use crate::error::{Error, Result, on_foreign_key, on_unique};
use crate::paging::{Visible, visible_predicate};
use probeward_model::{DestinationId, EventId, IncidentId, Timestamp};
use serde_json::Value;
use sqlx::types::Json;
use sqlx::{FromRow, PgPool};
use std::time::Duration;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeliveryStatus {
    Pending,
    Delivered,
    Retrying,
    Exhausted,
}

impl DeliveryStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            DeliveryStatus::Pending => "pending",
            DeliveryStatus::Delivered => "delivered",
            DeliveryStatus::Retrying => "retrying",
            DeliveryStatus::Exhausted => "exhausted",
        }
    }

    fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "pending" => DeliveryStatus::Pending,
            "delivered" => DeliveryStatus::Delivered,
            "retrying" => DeliveryStatus::Retrying,
            "exhausted" => DeliveryStatus::Exhausted,
            other => return Err(Error::decode("delivery status", other)),
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct NewEvent {
    pub id: EventId,
    /// `opened`, `repeated`, `recovered`, `test`, `simulated`.
    pub event_type: String,
    pub incident_id: Option<IncidentId>,
    /// The versioned webhook payload. Must not contain credential values.
    pub payload: Value,
    pub created_at: Timestamp,
    pub destinations: Vec<DestinationId>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NotificationEvent {
    pub id: EventId,
    pub event_type: String,
    pub incident_id: Option<IncidentId>,
    pub payload: Value,
    pub created_at: Timestamp,
}

/// The most deliveries one grouped message can stand for. A longer backlog goes out as
/// several groups, so that one send never has to record thousands of rows.
pub const MAX_GROUP_MEMBERS: usize = 500;

/// How many due deliveries one claim looks at when it may group them. Deliveries of a
/// destination are counted together, so this has to be far more than the free slots.
const CANDIDATE_WINDOW: i64 = 5000;

/// Held for the length of a claim, so that two workers never split a group between them.
const CLAIM_LOCK: i64 = 0x5052_4f42_4e54_4659;

/// Whether `due` deliveries found at once for a destination are sent as one message: more than
/// `above` of them, where `above` is the destination's [`group_above`] and `None` means it never
/// groups.
pub fn should_group(due: usize, above: Option<u32>) -> bool {
    above.is_some_and(|a| due > a as usize)
}

/// The group a delivery is sent in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupRef {
    pub id: Uuid,
    /// How many deliveries the one message stands for.
    pub size: u32,
}

/// A delivery that is due and not part of a group yet.
struct Candidate {
    event_id: Uuid,
    destination_id: Uuid,
    due: Timestamp,
    /// Never attempted: the only kind that can join a new group, so that every member of a
    /// group shares one attempt count and one retry budget.
    fresh: bool,
    /// The destination's `group_above`; `None` when it does not group.
    above: Option<u32>,
}

/// What one send will carry.
struct Unit {
    due: Timestamp,
    members: Vec<Candidate>,
    group: bool,
}

/// Decide, for the deliveries due at `now`, what is sent and how. A destination's fresh
/// deliveries are held while the oldest of them has waited less than `wait` (`None`: grouping
/// is off, nothing is held); once released they form one group when [`should_group`] says so,
/// and are sent one by one otherwise. Pure, so the decision is tested without a database.
fn plan_units(
    cands: Vec<Candidate>,
    now: Timestamp,
    wait: Option<chrono::Duration>,
    slots: usize,
) -> Vec<Unit> {
    let mut units: Vec<Unit> = Vec::new();
    let mut by_dest: Vec<(Uuid, Vec<Candidate>)> = Vec::new();
    for c in cands {
        match by_dest.iter_mut().find(|(d, _)| *d == c.destination_id) {
            Some((_, v)) => v.push(c),
            None => by_dest.push((c.destination_id, vec![c])),
        }
    }
    for (_, list) in by_dest {
        let (fresh, rest): (Vec<Candidate>, Vec<Candidate>) =
            list.into_iter().partition(|c| c.fresh);
        for c in rest {
            units.push(Unit {
                due: c.due,
                members: vec![c],
                group: false,
            });
        }
        let above = fresh.first().and_then(|c| c.above);
        let (Some(wait), Some(_)) = (wait, above) else {
            for c in fresh {
                units.push(Unit {
                    due: c.due,
                    members: vec![c],
                    group: false,
                });
            }
            continue;
        };
        if fresh.first().is_none_or(|c| c.due + wait > now) {
            continue;
        }
        let mut rest = fresh;
        // A backlog longer than a group can hold is cut into groups; what is left over when it
        // no longer exceeds `group_above` goes out one by one.
        while should_group(rest.len(), above) {
            let tail = rest.split_off(MAX_GROUP_MEMBERS.min(rest.len()));
            units.push(Unit {
                due: rest[0].due,
                members: std::mem::replace(&mut rest, tail),
                group: true,
            });
        }
        for c in rest {
            units.push(Unit {
                due: c.due,
                members: vec![c],
                group: false,
            });
        }
    }
    units.sort_by_key(|u| u.due);
    units.truncate(slots);
    units
}

/// A delivery a worker now owns until `lease_until`.
#[derive(Clone, Debug, PartialEq)]
pub struct ClaimedDelivery {
    /// Set for each member of a group: all of them are sent, retried and recorded together.
    pub group: Option<GroupRef>,
    pub event_id: EventId,
    pub destination_id: DestinationId,
    /// 1 for the first attempt.
    pub attempt: u32,
    pub lease_until: Timestamp,
    pub event_type: String,
    pub incident_id: Option<IncidentId>,
    pub payload: Value,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Delivery {
    pub event_id: EventId,
    pub destination_id: DestinationId,
    pub destination_name: String,
    pub event_type: String,
    pub incident_id: Option<IncidentId>,
    pub status: DeliveryStatus,
    pub attempts: u32,
    pub next_attempt_at: Option<Timestamp>,
    pub last_attempt_at: Option<Timestamp>,
    pub last_error: Option<String>,
    pub delivered_at: Option<Timestamp>,
    pub created_at: Timestamp,
    /// Set when this event went out in one message together with others.
    pub group: Option<GroupRef>,
}

#[derive(FromRow)]
struct DeliveryRow {
    event_id: Uuid,
    destination_id: Uuid,
    destination_name: String,
    event_type: String,
    incident_id: Option<Uuid>,
    status: String,
    attempts: i32,
    next_attempt_at: Option<Timestamp>,
    last_attempt_at: Option<Timestamp>,
    last_error: Option<String>,
    delivered_at: Option<Timestamp>,
    created_at: Timestamp,
    group_id: Option<Uuid>,
    group_size: Option<i32>,
}

impl TryFrom<DeliveryRow> for Delivery {
    type Error = Error;
    fn try_from(r: DeliveryRow) -> Result<Self> {
        Ok(Delivery {
            event_id: EventId(r.event_id),
            destination_id: DestinationId(r.destination_id),
            destination_name: r.destination_name,
            event_type: r.event_type,
            incident_id: r.incident_id.map(IncidentId),
            status: DeliveryStatus::parse(&r.status)?,
            attempts: r.attempts.max(0) as u32,
            next_attempt_at: r.next_attempt_at,
            last_attempt_at: r.last_attempt_at,
            last_error: r.last_error,
            delivered_at: r.delivered_at,
            created_at: r.created_at,
            group: r.group_id.map(|id| GroupRef {
                id,
                size: r.group_size.unwrap_or(0).max(0) as u32,
            }),
        })
    }
}

const DELIVERY_SELECT: &str = "SELECT d.event_id, d.destination_id, dst.name AS destination_name, \
     e.event_type, e.incident_id, d.status, d.attempts, d.next_attempt_at, d.last_attempt_at, \
     d.last_error, d.delivered_at, d.created_at, d.group_id, d.group_size \
     FROM notification_deliveries d \
     JOIN notification_events e ON e.id = d.event_id \
     JOIN notification_destinations dst ON dst.id = d.destination_id";

fn failure_status(retry_at: Option<Timestamp>) -> DeliveryStatus {
    if retry_at.is_some() {
        DeliveryStatus::Retrying
    } else {
        DeliveryStatus::Exhausted
    }
}

pub struct Notifications<'a> {
    pool: &'a PgPool,
}

impl<'a> Notifications<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        Notifications { pool }
    }

    /// Store an event and one pending delivery per destination, due immediately.
    pub async fn enqueue(&self, e: &NewEvent) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO notification_events (id, event_type, incident_id, payload, created_at)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(e.id.0)
        .bind(&e.event_type)
        .bind(e.incident_id.map(|i| i.0))
        .bind(&e.payload)
        .bind(e.created_at)
        .execute(&mut *tx)
        .await
        .map_err(|err| on_unique(err, || format!("event {} already exists", e.id)))?;
        let dests: Vec<Uuid> = e.destinations.iter().map(|d| d.0).collect();
        sqlx::query(
            "INSERT INTO notification_deliveries (event_id, destination_id, status, next_attempt_at, created_at)
             SELECT $1, d, 'pending', $2, $2 FROM UNNEST($3::uuid[]) AS d",
        )
        .bind(e.id.0)
        .bind(e.created_at)
        .bind(&dests)
        .execute(&mut *tx)
        .await
        .map_err(|err| on_unique(err, || "a destination is listed twice".into()))
        .map_err(|err| on_foreign_key(err, || "a destination does not exist".into()))?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn event(&self, id: EventId) -> Result<NotificationEvent> {
        /// `id, event_type, incident_id, payload, created_at`
        type EventRow = (Uuid, String, Option<Uuid>, Json<Value>, Timestamp);
        let row: Option<EventRow> = sqlx::query_as(
            "SELECT id, event_type, incident_id, payload, created_at FROM notification_events WHERE id = $1",
        )
        .bind(id.0)
        .fetch_optional(self.pool)
        .await?;
        let (id, event_type, incident_id, payload, created_at) =
            row.ok_or_else(|| Error::not_found("event", id))?;
        Ok(NotificationEvent {
            id: EventId(id),
            event_type,
            incident_id: incident_id.map(IncidentId),
            payload: payload.0,
            created_at,
        })
    }

    /// Claim up to `limit` deliveries that are due at `now`, each on its own, except that a
    /// group formed earlier is claimed whole (see [`Notifications::claim_batch`]). Each claimed
    /// row's next attempt is pushed to `now + lease`, so another worker will not take it unless
    /// this one dies and the lease runs out. Concurrent claimers never receive the same row.
    pub async fn claim_due(
        &self,
        now: Timestamp,
        limit: usize,
        lease: Duration,
    ) -> Result<Vec<ClaimedDelivery>> {
        self.claim_batch(now, limit, lease, None).await
    }

    /// Like [`Notifications::claim_due`], and with `group_wait: Some(..)` also the place where a
    /// burst becomes one message. `limit` counts sends: a group is one.
    ///
    /// - A group formed earlier that is due again (a retry, or a lease that ran out) is claimed
    ///   whole, with the members it had: a retry sends the same message.
    /// - A delivery that has never been attempted, for a destination that groups (see
    ///   [`group_above`]), is held until `group_wait` after it fell due, so that a burst the
    ///   journal writes over a few seconds is found complete. Then, if more of them are due than
    ///   the destination's `group_above`, they are claimed as a new group; otherwise one by one.
    /// - Everything else, retries of single deliveries and all webhook deliveries, is claimed
    ///   one by one, as ever.
    ///
    /// Claimers are serialised, so a group is never split between two of them.
    pub async fn claim_batch(
        &self,
        now: Timestamp,
        limit: usize,
        lease: Duration,
        group_wait: Option<Duration>,
    ) -> Result<Vec<ClaimedDelivery>> {
        let lease_until = now
            + chrono::Duration::from_std(lease)
                .map_err(|_| Error::Invalid("lease too long".into()))?;
        let wait = match group_wait {
            Some(w) => Some(
                chrono::Duration::from_std(w)
                    .map_err(|_| Error::Invalid("group wait too long".into()))?,
            ),
            None => None,
        };
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(CLAIM_LOCK)
            .execute(&mut *tx)
            .await?;
        // Everything claimed, to read back below.
        let mut events: Vec<Uuid> = Vec::new();
        let mut dests: Vec<Uuid> = Vec::new();

        // Groups that are due again, whole.
        let groups: Vec<Uuid> = sqlx::query_scalar(
            "SELECT group_id FROM notification_deliveries
             WHERE group_id IS NOT NULL AND status IN ('pending', 'retrying')
               AND next_attempt_at <= $1
             GROUP BY group_id ORDER BY min(next_attempt_at), group_id LIMIT $2",
        )
        .bind(now)
        .bind(limit as i64)
        .fetch_all(&mut *tx)
        .await?;
        if !groups.is_empty() {
            let rows: Vec<(Uuid, Uuid)> = sqlx::query_as(
                "UPDATE notification_deliveries
                 SET attempts = attempts + 1, last_attempt_at = $1, next_attempt_at = $2
                 WHERE group_id = ANY($3) AND status IN ('pending', 'retrying')
                 RETURNING event_id, destination_id",
            )
            .bind(now)
            .bind(lease_until)
            .bind(&groups)
            .fetch_all(&mut *tx)
            .await?;
            for (e, d) in rows {
                events.push(e);
                dests.push(d);
            }
        }

        // Single deliveries, and new groups.
        let slots = limit.saturating_sub(groups.len());
        if slots > 0 {
            let cands = Self::due_candidates(&mut tx, now, slots, group_wait.is_some()).await?;
            let units = plan_units(cands, now, wait, slots);
            let mut e: Vec<Uuid> = Vec::new();
            let mut d: Vec<Uuid> = Vec::new();
            let mut g: Vec<Option<Uuid>> = Vec::new();
            let mut n: Vec<Option<i32>> = Vec::new();
            for unit in &units {
                let group = unit.group.then(Uuid::now_v7);
                for c in &unit.members {
                    e.push(c.event_id);
                    d.push(c.destination_id);
                    g.push(group);
                    n.push(group.map(|_| i32::try_from(unit.members.len()).unwrap_or(i32::MAX)));
                }
            }
            if !e.is_empty() {
                sqlx::query(
                    "UPDATE notification_deliveries d
                     SET attempts = d.attempts + 1, last_attempt_at = $1, next_attempt_at = $2,
                         group_id = k.g, group_size = k.n
                     FROM unnest($3::uuid[], $4::uuid[], $5::uuid[], $6::int[]) AS k(e, dst, g, n)
                     WHERE d.event_id = k.e AND d.destination_id = k.dst",
                )
                .bind(now)
                .bind(lease_until)
                .bind(&e)
                .bind(&d)
                .bind(&g)
                .bind(&n)
                .execute(&mut *tx)
                .await?;
                events.extend(e);
                dests.extend(d);
            }
        }

        /// `event_id, destination_id, attempts, group_id, group_size, event_type, incident_id, payload`
        type ClaimRow = (
            Uuid,
            Uuid,
            i32,
            Option<Uuid>,
            Option<i32>,
            String,
            Option<Uuid>,
            Json<Value>,
        );
        let rows: Vec<ClaimRow> = sqlx::query_as(
            "SELECT d.event_id, d.destination_id, d.attempts, d.group_id, d.group_size,
                    e.event_type, e.incident_id, e.payload
             FROM notification_deliveries d
             JOIN notification_events e ON e.id = d.event_id
             JOIN unnest($1::uuid[], $2::uuid[]) AS k(e, dst)
               ON d.event_id = k.e AND d.destination_id = k.dst
             ORDER BY e.created_at, d.event_id, d.destination_id",
        )
        .bind(&events)
        .bind(&dests)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows
            .into_iter()
            .map(
                |(e, d, attempts, group, size, event_type, incident, payload)| ClaimedDelivery {
                    group: group.map(|id| GroupRef {
                        id,
                        size: size.unwrap_or(0).max(0) as u32,
                    }),
                    event_id: EventId(e),
                    destination_id: DestinationId(d),
                    attempt: attempts.max(0) as u32,
                    lease_until,
                    event_type,
                    incident_id: incident.map(IncidentId),
                    payload: payload.0,
                },
            )
            .collect())
    }

    /// The ungrouped deliveries due at `now`, oldest first. With grouping on, many more than
    /// `slots` are read, because a destination's deliveries are counted together.
    async fn due_candidates(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        now: Timestamp,
        slots: usize,
        grouping: bool,
    ) -> Result<Vec<Candidate>> {
        type Row = (Uuid, Uuid, i32, String, Timestamp, String, Json<Value>);
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT d.event_id, d.destination_id, d.attempts, d.status, d.next_attempt_at,
                    dst.kind, dst.config
             FROM notification_deliveries d
             JOIN notification_destinations dst ON dst.id = d.destination_id
             WHERE d.group_id IS NULL AND d.status IN ('pending', 'retrying')
               AND d.next_attempt_at <= $1
             ORDER BY d.next_attempt_at, d.event_id, d.destination_id
             LIMIT $2",
        )
        .bind(now)
        .bind(if grouping {
            CANDIDATE_WINDOW
        } else {
            slots as i64
        })
        .fetch_all(&mut **tx)
        .await?;
        rows.into_iter()
            .map(
                |(event_id, destination_id, attempts, status, due, kind, config)| {
                    let kind = DestinationKind::parse(&kind)?;
                    Ok(Candidate {
                        event_id,
                        destination_id,
                        due,
                        fresh: status == "pending" && attempts == 0,
                        above: if grouping {
                            group_above(kind, &config.0)
                        } else {
                            None
                        },
                    })
                },
            )
            .collect()
    }

    pub async fn record_delivered(
        &self,
        event: EventId,
        destination: DestinationId,
        at: Timestamp,
    ) -> Result<()> {
        self.record(
            event,
            destination,
            at,
            DeliveryStatus::Delivered,
            None,
            None,
        )
        .await
    }

    /// Record a successful claimed attempt, only while the claim still holds. Returns false
    /// (and changes nothing) when the lease ran out and another worker claimed the delivery
    /// again, or it was finished meanwhile; that worker's outcome is the one that counts.
    pub async fn record_claim_delivered(
        &self,
        claim: &ClaimedDelivery,
        at: Timestamp,
    ) -> Result<bool> {
        Ok(self
            .record_claims(
                std::slice::from_ref(claim),
                at,
                DeliveryStatus::Delivered,
                None,
                None,
            )
            .await?
            == 1)
    }

    /// Record a failed claimed attempt, only while the claim still holds (see
    /// [`Notifications::record_claim_delivered`]). `retry_at: None` exhausts the delivery.
    pub async fn record_claim_failure(
        &self,
        claim: &ClaimedDelivery,
        at: Timestamp,
        error: &str,
        retry_at: Option<Timestamp>,
    ) -> Result<bool> {
        Ok(self
            .record_claims(
                std::slice::from_ref(claim),
                at,
                failure_status(retry_at),
                Some(error),
                retry_at,
            )
            .await?
            == 1)
    }

    /// Record that the one message a group was sent in arrived, on every member whose claim
    /// still holds. Returns how many were recorded; fewer than `claims` means a lease ran out
    /// for the rest and the worker that took them over decides their outcome.
    pub async fn record_group_delivered(
        &self,
        claims: &[ClaimedDelivery],
        at: Timestamp,
    ) -> Result<u64> {
        self.record_claims(claims, at, DeliveryStatus::Delivered, None, None)
            .await
    }

    /// Record that a group's message failed, on every member (see
    /// [`Notifications::record_group_delivered`]). `retry_at: None` exhausts them all.
    pub async fn record_group_failure(
        &self,
        claims: &[ClaimedDelivery],
        at: Timestamp,
        error: &str,
        retry_at: Option<Timestamp>,
    ) -> Result<u64> {
        self.record_claims(claims, at, failure_status(retry_at), Some(error), retry_at)
            .await
    }

    async fn record_claims(
        &self,
        claims: &[ClaimedDelivery],
        at: Timestamp,
        status: DeliveryStatus,
        error: Option<&str>,
        retry_at: Option<Timestamp>,
    ) -> Result<u64> {
        let events: Vec<Uuid> = claims.iter().map(|c| c.event_id.0).collect();
        let dests: Vec<Uuid> = claims.iter().map(|c| c.destination_id.0).collect();
        let attempts: Vec<i32> = claims
            .iter()
            .map(|c| i32::try_from(c.attempt).unwrap_or(i32::MAX))
            .collect();
        Ok(sqlx::query(
            "UPDATE notification_deliveries d
             SET status = $1, last_attempt_at = $2,
                 last_error = CASE WHEN $1 = 'delivered' THEN d.last_error ELSE $3 END,
                 next_attempt_at = $4,
                 delivered_at = CASE WHEN $1 = 'delivered' THEN $2 ELSE d.delivered_at END
             FROM unnest($5::uuid[], $6::uuid[], $7::int[]) AS k(e, dst, a)
             WHERE d.event_id = k.e AND d.destination_id = k.dst AND d.attempts = k.a
               AND d.status IN ('pending', 'retrying')",
        )
        .bind(status.as_str())
        .bind(at)
        .bind(error)
        .bind(retry_at)
        .bind(&events)
        .bind(&dests)
        .bind(&attempts)
        .execute(self.pool)
        .await?
        .rows_affected())
    }

    /// Store an event whose single attempt per destination already happened (a test
    /// notification sent directly), with each delivery in its final state: `errors` holds the
    /// failure per destination, absent meaning delivered.
    pub async fn record_sent(
        &self,
        e: &NewEvent,
        at: Timestamp,
        errors: &[(DestinationId, String)],
    ) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO notification_events (id, event_type, incident_id, payload, created_at)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(e.id.0)
        .bind(&e.event_type)
        .bind(e.incident_id.map(|i| i.0))
        .bind(&e.payload)
        .bind(e.created_at)
        .execute(&mut *tx)
        .await
        .map_err(|err| on_unique(err, || format!("event {} already exists", e.id)))?;
        for d in &e.destinations {
            let error = errors
                .iter()
                .find(|(id, _)| id == d)
                .map(|(_, m)| m.as_str());
            sqlx::query(
                "INSERT INTO notification_deliveries (event_id, destination_id, status, attempts,
                     next_attempt_at, last_attempt_at, last_error, delivered_at, created_at)
                 VALUES ($1, $2, $3, 1, NULL, $4, $5, $6, $7)",
            )
            .bind(e.id.0)
            .bind(d.0)
            .bind(if error.is_some() {
                "exhausted"
            } else {
                "delivered"
            })
            .bind(at)
            .bind(error)
            .bind(if error.is_some() { None } else { Some(at) })
            .bind(e.created_at)
            .execute(&mut *tx)
            .await
            .map_err(Error::from)
            .map_err(|err| on_foreign_key(err, || "a destination does not exist".into()))?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// When the next waiting delivery falls due, if any is waiting.
    pub async fn next_due(&self) -> Result<Option<Timestamp>> {
        self.next_due_with(None).await
    }

    /// Like [`Notifications::next_due`], for a worker that holds the never-attempted deliveries
    /// of a destination that groups for `group_wait` (see [`Notifications::claim_batch`]).
    pub async fn next_due_with(&self, group_wait: Option<Duration>) -> Result<Option<Timestamp>> {
        let Some(wait) = group_wait else {
            return Ok(sqlx::query_scalar(
                "SELECT min(next_attempt_at) FROM notification_deliveries
                 WHERE status IN ('pending', 'retrying')",
            )
            .fetch_one(self.pool)
            .await?);
        };
        let wait = chrono::Duration::from_std(wait)
            .map_err(|_| Error::Invalid("group wait too long".into()))?;
        /// `kind, config, never attempted and not grouped, earliest due`
        type Row = (String, Json<Value>, bool, Timestamp);
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT dst.kind, dst.config,
                    (d.group_id IS NULL AND d.status = 'pending' AND d.attempts = 0) AS fresh,
                    min(d.next_attempt_at)
             FROM notification_deliveries d
             JOIN notification_destinations dst ON dst.id = d.destination_id
             WHERE d.status IN ('pending', 'retrying') AND d.next_attempt_at IS NOT NULL
             GROUP BY dst.id, dst.kind, dst.config, fresh",
        )
        .fetch_all(self.pool)
        .await?;
        let mut next: Option<Timestamp> = None;
        for (kind, config, fresh, due) in rows {
            let held = fresh && group_above(DestinationKind::parse(&kind)?, &config.0).is_some();
            let at = if held { due + wait } else { due };
            next = Some(next.map_or(at, |n| n.min(at)));
        }
        Ok(next)
    }

    /// Deliveries that have been due for longer than `grace` without being claimed or
    /// finished: a worker that died with a lease, or no worker at all.
    pub async fn overdue(&self, now: Timestamp, grace: Duration) -> Result<i64> {
        let cutoff = now
            - chrono::Duration::from_std(grace)
                .map_err(|_| Error::Invalid("grace too long".into()))?;
        Ok(sqlx::query_scalar(
            "SELECT count(*) FROM notification_deliveries
             WHERE status IN ('pending', 'retrying') AND next_attempt_at < $1",
        )
        .bind(cutoff)
        .fetch_one(self.pool)
        .await?)
    }

    /// One delivery, as the attention list shows it.
    pub async fn delivery(&self, event: EventId, destination: DestinationId) -> Result<Delivery> {
        sqlx::query_as::<_, DeliveryRow>(&format!(
            "{DELIVERY_SELECT} WHERE d.event_id = $1 AND d.destination_id = $2"
        ))
        .bind(event.0)
        .bind(destination.0)
        .fetch_optional(self.pool)
        .await?
        .ok_or_else(|| Error::not_found("delivery", format!("{event}/{destination}")))?
        .try_into()
    }

    /// Record a failed attempt. `retry_at: None` means the retry budget is spent: the delivery
    /// becomes `exhausted` and stays visible. `error` must not contain credential values.
    pub async fn record_failure(
        &self,
        event: EventId,
        destination: DestinationId,
        at: Timestamp,
        error: &str,
        retry_at: Option<Timestamp>,
    ) -> Result<()> {
        let status = if retry_at.is_some() {
            DeliveryStatus::Retrying
        } else {
            DeliveryStatus::Exhausted
        };
        self.record(event, destination, at, status, Some(error), retry_at)
            .await
    }

    async fn record(
        &self,
        event: EventId,
        destination: DestinationId,
        at: Timestamp,
        status: DeliveryStatus,
        error: Option<&str>,
        retry_at: Option<Timestamp>,
    ) -> Result<()> {
        let n = sqlx::query(
            "UPDATE notification_deliveries
             SET status = $3, last_attempt_at = $4,
                 last_error = CASE WHEN $3 = 'delivered' THEN last_error ELSE $5 END,
                 next_attempt_at = $6,
                 delivered_at = CASE WHEN $3 = 'delivered' THEN $4 ELSE delivered_at END
             WHERE event_id = $1 AND destination_id = $2",
        )
        .bind(event.0)
        .bind(destination.0)
        .bind(status.as_str())
        .bind(at)
        .bind(error)
        .bind(retry_at)
        .execute(self.pool)
        .await?
        .rows_affected();
        if n == 0 {
            return Err(Error::not_found(
                "delivery",
                format!("{event}/{destination}"),
            ));
        }
        Ok(())
    }

    /// Deliveries that are retrying or exhausted, most recent attempt first.
    pub async fn needing_attention(&self, limit: usize) -> Result<Vec<Delivery>> {
        self.needing_attention_visible(limit, &Visible::everything())
            .await
    }

    /// Like [`Self::needing_attention`], only for incidents in `visible`.
    pub async fn needing_attention_visible(
        &self,
        limit: usize,
        visible: &Visible,
    ) -> Result<Vec<Delivery>> {
        sqlx::query_as::<_, DeliveryRow>(&format!(
            "{DELIVERY_SELECT} WHERE d.status IN ('retrying', 'exhausted')
               AND ($2::bool OR EXISTS (
                   SELECT 1 FROM incidents vi WHERE vi.id = e.incident_id AND {vis}))
             ORDER BY d.last_attempt_at DESC NULLS LAST, d.event_id, d.destination_id LIMIT $1",
            vis = visible_predicate("vi", 2),
        ))
        .bind(limit as i64)
        .bind(visible.all)
        .bind(&visible.probes)
        .bind(&visible.devices)
        .bind(&visible.sensors)
        .fetch_all(self.pool)
        .await?
        .into_iter()
        .map(Delivery::try_from)
        .collect()
    }

    /// Every delivery of every event of an incident, oldest event first.
    pub async fn for_incident(&self, incident: IncidentId) -> Result<Vec<Delivery>> {
        sqlx::query_as::<_, DeliveryRow>(&format!(
            "{DELIVERY_SELECT} WHERE e.incident_id = $1
             ORDER BY e.created_at, d.event_id, dst.name, d.destination_id"
        ))
        .bind(incident.0)
        .fetch_all(self.pool)
        .await?
        .into_iter()
        .map(Delivery::try_from)
        .collect()
    }

    pub async fn for_event(&self, event: EventId) -> Result<Vec<Delivery>> {
        sqlx::query_as::<_, DeliveryRow>(&format!(
            "{DELIVERY_SELECT} WHERE d.event_id = $1 ORDER BY dst.name, d.destination_id"
        ))
        .bind(event.0)
        .fetch_all(self.pool)
        .await?
        .into_iter()
        .map(Delivery::try_from)
        .collect()
    }

    /// Remove events (and their deliveries) created before `cutoff` whose deliveries are all
    /// finished.
    pub async fn prune_before(&self, cutoff: Timestamp) -> Result<u64> {
        Ok(sqlx::query(
            "DELETE FROM notification_events e WHERE e.created_at < $1
               AND NOT EXISTS (SELECT 1 FROM notification_deliveries d
                               WHERE d.event_id = e.id AND d.status IN ('pending', 'retrying'))",
        )
        .bind(cutoff)
        .execute(self.pool)
        .await?
        .rows_affected())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration as Delta, TimeZone, Utc};

    fn at(secs: i64) -> Timestamp {
        Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0)
            .single()
            .expect("time")
            + Delta::seconds(secs)
    }

    fn cand(dest: u128, due: i64, fresh: bool, above: Option<u32>) -> Candidate {
        Candidate {
            event_id: Uuid::now_v7(),
            destination_id: Uuid::from_u128(dest),
            due: at(due),
            fresh,
            above,
        }
    }

    fn burst(dest: u128, n: usize, above: Option<u32>) -> Vec<Candidate> {
        (0..n).map(|_| cand(dest, 0, true, above)).collect()
    }

    #[test]
    fn more_than_the_threshold_groups_and_equal_does_not() {
        assert!(!should_group(5, Some(5)));
        assert!(should_group(6, Some(5)));
        assert!(!should_group(1000, None), "None never groups");
    }

    #[test]
    fn group_above_reads_the_config_with_a_default_and_a_ceiling() {
        use serde_json::json;
        let g = |k, c: Value| group_above(k, &c);
        assert_eq!(g(DestinationKind::Email, json!({})), Some(5));
        assert_eq!(
            g(DestinationKind::Email, json!({"group_above": 12})),
            Some(12)
        );
        assert_eq!(g(DestinationKind::Discord, json!({"group_above": 0})), None);
        assert_eq!(g(DestinationKind::Slack, json!({})), Some(5));
        assert_eq!(
            g(DestinationKind::Telegram, json!({"group_above": 5000})),
            Some(100)
        );
        assert_eq!(
            g(DestinationKind::Telegram, json!({"group_above": "x"})),
            Some(5)
        );
        assert_eq!(g(DestinationKind::Teams, json!({})), Some(5));
        assert_eq!(g(DestinationKind::Webhook, json!({"group_above": 3})), None);
        assert_eq!(g(DestinationKind::Webhook, json!({})), None);
    }

    #[test]
    fn a_burst_is_held_until_the_gather_time_has_passed() {
        let wait = Some(Delta::seconds(5));
        assert!(plan_units(burst(1, 8, Some(5)), at(4), wait, 10).is_empty());
        let units = plan_units(burst(1, 8, Some(5)), at(5), wait, 10);
        assert_eq!(units.len(), 1);
        assert!(units[0].group);
        assert_eq!(units[0].members.len(), 8);
    }

    #[test]
    fn a_small_burst_goes_one_by_one_and_a_destination_that_does_not_group_is_never_held() {
        let wait = Some(Delta::seconds(5));
        let units = plan_units(burst(1, 5, Some(5)), at(5), wait, 10);
        assert_eq!(units.len(), 5);
        assert!(units.iter().all(|u| !u.group && u.members.len() == 1));
        let units = plan_units(burst(2, 30, None), at(0), wait, 100);
        assert_eq!(units.len(), 30, "a webhook is neither held nor grouped");
    }

    #[test]
    fn only_deliveries_never_attempted_join_a_group_and_retries_are_not_held() {
        let wait = Some(Delta::seconds(5));
        let mut v = burst(1, 6, Some(5));
        v.push(cand(1, -100, false, Some(5)));
        let units = plan_units(v, at(5), wait, 10);
        let groups: Vec<_> = units.iter().filter(|u| u.group).collect();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].members.len(), 6);
        assert_eq!(units.len(), 2, "the retry goes by itself");
        // Before the gather time ends the retry still goes, the fresh ones wait.
        let mut v = burst(1, 6, Some(5));
        v.push(cand(1, -100, false, Some(5)));
        assert_eq!(plan_units(v, at(1), wait, 10).len(), 1);
    }

    #[test]
    fn without_a_gather_time_nothing_groups() {
        let units = plan_units(burst(1, 50, None), at(0), None, 100);
        assert_eq!(units.len(), 50);
    }

    #[test]
    fn a_group_counts_as_one_send_and_a_long_backlog_is_cut() {
        let wait = Some(Delta::seconds(0));
        let mut v = burst(1, 1203, Some(5));
        v.extend(burst(2, 3, Some(5)));
        let units = plan_units(v, at(0), wait, 100);
        let sizes: Vec<usize> = units.iter().map(|u| u.members.len()).collect();
        assert_eq!(sizes.iter().filter(|s| **s == 500).count(), 2);
        assert!(sizes.contains(&203));
        assert_eq!(sizes.iter().filter(|s| **s == 1).count(), 3);
        let limited = plan_units(burst(1, 1203, Some(5)), at(0), wait, 2);
        assert_eq!(limited.len(), 2);
    }
}
