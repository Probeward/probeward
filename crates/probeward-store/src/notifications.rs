//! Notification events and their per-destination deliveries.
//!
//! An event is created once per `EventId` with the payload the server built. Each destination
//! gets a delivery row that the delivery workers claim, attempt and record. Retries reuse the
//! event id so receivers can deduplicate; an exhausted delivery stays visible.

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

/// A delivery a worker now owns until `lease_until`.
#[derive(Clone, Debug, PartialEq)]
pub struct ClaimedDelivery {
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
        })
    }
}

const DELIVERY_SELECT: &str = "SELECT d.event_id, d.destination_id, dst.name AS destination_name, \
     e.event_type, e.incident_id, d.status, d.attempts, d.next_attempt_at, d.last_attempt_at, \
     d.last_error, d.delivered_at, d.created_at \
     FROM notification_deliveries d \
     JOIN notification_events e ON e.id = d.event_id \
     JOIN notification_destinations dst ON dst.id = d.destination_id";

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

    /// Claim up to `limit` deliveries that are due at `now`. Each claimed row's next attempt is
    /// pushed to `now + lease`, so another worker will not take it unless this one dies and the
    /// lease runs out. Concurrent claimers never receive the same row (`FOR UPDATE SKIP LOCKED`).
    pub async fn claim_due(
        &self,
        now: Timestamp,
        limit: usize,
        lease: Duration,
    ) -> Result<Vec<ClaimedDelivery>> {
        /// `event_id, destination_id, attempts, event_type, incident_id, payload`
        type ClaimRow = (Uuid, Uuid, i32, String, Option<Uuid>, Json<Value>);
        let lease_until = now
            + chrono::Duration::from_std(lease)
                .map_err(|_| Error::Invalid("lease too long".into()))?;
        let rows: Vec<ClaimRow> = sqlx::query_as(
            "WITH due AS (
                 SELECT event_id, destination_id FROM notification_deliveries
                 WHERE status IN ('pending', 'retrying') AND next_attempt_at <= $1
                 ORDER BY next_attempt_at, event_id, destination_id
                 LIMIT $2
                 FOR UPDATE SKIP LOCKED),
             claimed AS (
                 UPDATE notification_deliveries d
                 SET attempts = d.attempts + 1, last_attempt_at = $1, next_attempt_at = $3
                 FROM due WHERE d.event_id = due.event_id AND d.destination_id = due.destination_id
                 RETURNING d.event_id, d.destination_id, d.attempts)
             SELECT c.event_id, c.destination_id, c.attempts, e.event_type, e.incident_id, e.payload
             FROM claimed c JOIN notification_events e ON e.id = c.event_id
             ORDER BY e.created_at, c.event_id, c.destination_id",
        )
        .bind(now)
        .bind(limit as i64)
        .bind(lease_until)
        .fetch_all(self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(
                |(e, d, attempts, event_type, incident, payload)| ClaimedDelivery {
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
        self.record_claim(claim, at, DeliveryStatus::Delivered, None, None)
            .await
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
        let status = if retry_at.is_some() {
            DeliveryStatus::Retrying
        } else {
            DeliveryStatus::Exhausted
        };
        self.record_claim(claim, at, status, Some(error), retry_at)
            .await
    }

    async fn record_claim(
        &self,
        claim: &ClaimedDelivery,
        at: Timestamp,
        status: DeliveryStatus,
        error: Option<&str>,
        retry_at: Option<Timestamp>,
    ) -> Result<bool> {
        let n = sqlx::query(
            "UPDATE notification_deliveries
             SET status = $3, last_attempt_at = $4,
                 last_error = CASE WHEN $3 = 'delivered' THEN last_error ELSE $5 END,
                 next_attempt_at = $6,
                 delivered_at = CASE WHEN $3 = 'delivered' THEN $4 ELSE delivered_at END
             WHERE event_id = $1 AND destination_id = $2 AND attempts = $7
               AND status IN ('pending', 'retrying')",
        )
        .bind(claim.event_id.0)
        .bind(claim.destination_id.0)
        .bind(status.as_str())
        .bind(at)
        .bind(error)
        .bind(retry_at)
        .bind(i32::try_from(claim.attempt).unwrap_or(i32::MAX))
        .execute(self.pool)
        .await?
        .rows_affected();
        Ok(n == 1)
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
        Ok(sqlx::query_scalar(
            "SELECT min(next_attempt_at) FROM notification_deliveries
             WHERE status IN ('pending', 'retrying')",
        )
        .fetch_one(self.pool)
        .await?)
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
