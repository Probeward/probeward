//! A Warden session's result as a notification: the report, a proposal waiting for approval,
//! or a session that failed or expired. It goes to the destinations the incident's opening
//! was sent to, so whoever was paged about the incident also hears what the Warden found.
//!
//! A session that a person cancelled or rejected, or that ended because its incident closed,
//! sends nothing: someone already knows, or the recovery notification said it.

use crate::notify::payload::{
    DeviceInfo, EventType, Named, SensorInfo, WardenEvent, WardenInfo, WardenProposalInfo,
    build_warden, trigger_info,
};
use probeward_model::{DestinationId, EventId, SessionState, Timestamp};
use probeward_store::{MaintenanceSession, NewEvent, NodeRef, PathNode, Store};

/// The event a session that just moved to its current state sends, if any.
pub fn event_type(s: &MaintenanceSession) -> Option<EventType> {
    match s.state {
        SessionState::Finished => Some(EventType::WardenReport),
        SessionState::AwaitingApproval => Some(EventType::WardenProposal),
        SessionState::Failed | SessionState::Expired => Some(EventType::WardenFailed),
        SessionState::Queued
        | SessionState::Running
        | SessionState::Approved
        | SessionState::Executing
        | SessionState::Cancelled
        | SessionState::Rejected => None,
    }
}

/// The groups above a node, outermost first, from a path that starts at the node.
fn groups(path: &[PathNode]) -> Vec<Named> {
    path.iter()
        .rev()
        .filter_map(|n| match n.node {
            NodeRef::Group(g) => Some(Named {
                id: g.0,
                name: n.name.clone(),
            }),
            _ => None,
        })
        .collect()
}

/// The notification for a session that just moved, built from the store. `None` when the
/// session's state sends nothing, or the incident is simulated or paged nobody.
pub async fn build(
    store: &Store,
    s: &MaintenanceSession,
    public_url: &str,
    now: Timestamp,
) -> probeward_store::Result<Option<NewEvent>> {
    let Some(event_type) = event_type(s) else {
        return Ok(None);
    };
    let incident = store.incidents().get(s.incident_id).await?;
    if incident.simulated {
        return Ok(None);
    }
    let Ok(facts) = serde_json::from_value::<probeward_engine::Incident>(incident.facts.clone())
    else {
        tracing::warn!(incident = %s.incident_id, "the incident's facts cannot be read; the Warden's result is not sent");
        return Ok(None);
    };
    let wanted: Vec<uuid::Uuid> = facts.destinations.iter().map(|d| d.0).collect();
    // A destination deleted since the incident opened is left out, so it cannot hold up the
    // others.
    let existing: Vec<uuid::Uuid> =
        sqlx::query_scalar("SELECT id FROM notification_destinations WHERE id = ANY($1)")
            .bind(&wanted)
            .fetch_all(store.pool())
            .await?;
    if existing.is_empty() {
        return Ok(None);
    }
    let tree = store.tree();
    let sensor = tree.sensor(s.sensor_id).await?;
    let device = tree.device(s.device_id).await?;
    let probe = tree.probe(s.probe_id).await?;
    let path = tree.path_to_root(NodeRef::Device(s.device_id)).await?;

    let proposal = s.proposal.as_ref().map(|p| {
        let action = s
            .playbook
            .as_ref()
            .and_then(|pb| pb.actions.iter().find(|a| a.id == p.action));
        WardenProposalInfo {
            action: p.action.clone(),
            title: action.map(|a| a.title.clone()),
            role: action.map(|a| a.role.clone()),
            reason: p.reason.clone(),
        }
    });
    let report = Some(s.report.clone()).filter(|r| !r.trim().is_empty());
    let ev = WardenEvent {
        event_id: EventId::new(),
        event_type,
        at: now,
        incident: incident.id,
        severity: facts.severity,
        opened_at: incident.opened_at,
        closed_at: incident.closed_at,
        trigger: trigger_info(&facts.trigger, &sensor.kind, &NoLookup),
        probe: Named {
            id: probe.id.0,
            name: probe.name,
        },
        device: DeviceInfo {
            id: device.id.0,
            name: device.name,
            address: Some(device.address),
        },
        group_path: groups(&path),
        sensor: SensorInfo {
            id: sensor.id.0,
            name: sensor.name,
            kind: sensor.kind,
        },
        warden: WardenInfo {
            session_id: s.id.0,
            state: s.state.as_str().to_owned(),
            mode: s.mode.as_str().to_owned(),
            outcome: s.outcome.map(|o| o.as_str().to_owned()),
            report,
            reason: s.reason.clone().filter(|r| !r.trim().is_empty()),
            proposal,
        },
    };
    let payload = build_warden(&ev, public_url);
    let Ok(body) = serde_json::to_value(&payload) else {
        return Ok(None);
    };
    Ok(Some(NewEvent {
        id: ev.event_id,
        event_type: event_type.as_str().to_owned(),
        incident_id: Some(incident.id),
        payload: body,
        created_at: now,
        destinations: existing.into_iter().map(DestinationId).collect(),
    }))
}

/// Store the notification for a session that just moved. A failure is logged and does not undo
/// the move, which has already happened: the session's result is on the incident either way.
pub async fn send(store: &Store, s: &MaintenanceSession, public_url: &str, now: Timestamp) {
    let result: probeward_store::Result<()> = async {
        if let Some(ev) = build(store, s, public_url, now).await? {
            store.notifications().enqueue(&ev).await?;
        }
        Ok(())
    }
    .await;
    if let Err(e) = result {
        tracing::warn!(session = %s.id, error = %e, "cannot queue the notification of a Warden session's result");
    }
}

/// The trigger needs no lookup beyond what the engine stored: channel names fall back to their
/// keys, and no user name is needed for a real incident.
struct NoLookup;

impl crate::notify::payload::Lookup for NoLookup {
    fn channel(&self, _kind: &str, _key: &probeward_model::ChannelKey) -> Option<(String, String)> {
        None
    }
    fn device_address(&self, _device: probeward_model::DeviceId) -> Option<std::net::IpAddr> {
        None
    }
    fn user_name(&self, _user: probeward_model::UserId) -> Option<String> {
        None
    }
    fn public_url(&self) -> &str {
        ""
    }
}
