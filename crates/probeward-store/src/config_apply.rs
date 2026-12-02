//! Applying a computed set of configuration changes in one transaction.
//!
//! The caller (the configuration import) has already validated everything and decided what
//! changes. This module only writes it, all or nothing: the configuration revision is locked
//! and compared with the one the changes were computed against, rows are written in an order
//! that satisfies the foreign keys, the history of removed sensors goes with them, and the
//! audit entries are appended in the same transaction. The configuration revision triggers fire
//! as for any other change, so the runtime rebuilds the engine configuration afterwards.

use crate::audit::{NewAuditEntry, append_with as append_audit_with};
use crate::calendars::NewMaintenanceWindow;
use crate::convert::inet;
use crate::destinations::NewDestination;
use crate::error::{Error, Result};
use crate::tree::{Dependent, Device, Group, Sensor};
use probeward_model::{
    DeviceId, GroupId, MaintenanceWindowId, NodeSettings, ProbeId, ScheduleId, ScheduleSpec,
    SensorId,
};
use sqlx::PgPool;
use sqlx::types::Json;
use std::collections::BTreeSet;
use uuid::Uuid;

/// A site (probe) to create or update. The local probe is only ever updated.
#[derive(Clone, Debug)]
pub struct ProbeWrite {
    pub id: ProbeId,
    pub name: String,
    pub settings: NodeSettings,
    pub position: i32,
    pub create: bool,
}

#[derive(Clone, Debug)]
pub struct ScheduleWrite {
    pub id: ScheduleId,
    pub name: String,
    pub spec: ScheduleSpec,
}

/// Everything one import changes. Lists hold only what differs from the current state.
#[derive(Clone, Debug, Default)]
pub struct ConfigChanges {
    /// The configuration revision the changes were computed against.
    pub expected_revision: i64,
    pub schedules: Vec<ScheduleWrite>,
    pub destinations: Vec<NewDestination>,
    pub probes: Vec<ProbeWrite>,
    /// Parents before children.
    pub groups: Vec<Group>,
    pub devices: Vec<Device>,
    pub sensors: Vec<Sensor>,
    /// The master check each listed device ends up with.
    pub device_masters: Vec<(DeviceId, Option<SensorId>)>,
    pub dependencies_remove: Vec<Uuid>,
    pub dependencies_add: Vec<(Uuid, Dependent, SensorId)>,
    pub windows_upsert: Vec<NewMaintenanceWindow>,
    pub windows_remove: Vec<MaintenanceWindowId>,
    pub remove_sensors: Vec<SensorId>,
    pub remove_devices: Vec<DeviceId>,
    pub remove_groups: Vec<GroupId>,
    pub audit: Vec<NewAuditEntry>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ApplyStats {
    /// Raw scans deleted with the sensors that were removed.
    pub scans_removed: u64,
}

/// The configuration revision's row lock plus the comparison, shared with callers that want to
/// read the tree and then write without anyone in between.
pub struct ConfigApply<'a> {
    pool: &'a PgPool,
}

impl<'a> ConfigApply<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        ConfigApply { pool }
    }

    /// Write `changes`, or nothing. A changed revision answers `VersionConflict` for the
    /// entity `configuration`.
    pub async fn apply(&self, changes: &ConfigChanges) -> Result<ApplyStats> {
        let mut tx = self.pool.begin().await?;
        let revision: i64 = sqlx::query_scalar("SELECT revision FROM config_revision FOR UPDATE")
            .fetch_one(&mut *tx)
            .await?;
        if revision != changes.expected_revision {
            return Err(Error::VersionConflict {
                entity: "configuration",
                id: "tree".into(),
                expected: changes.expected_revision,
            });
        }
        for s in &changes.schedules {
            sqlx::query(
                "INSERT INTO schedules (id, name, spec) VALUES ($1, $2, $3)
                 ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, spec = EXCLUDED.spec,
                     version = schedules.version + 1, updated_at = now()",
            )
            .bind(s.id.0)
            .bind(&s.name)
            .bind(Json(&s.spec))
            .execute(&mut *tx)
            .await?;
        }
        for d in &changes.destinations {
            sqlx::query(
                "INSERT INTO notification_destinations (id, name, kind, config, credential_id, enabled)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, config = EXCLUDED.config,
                     credential_id = EXCLUDED.credential_id, enabled = EXCLUDED.enabled,
                     version = notification_destinations.version + 1, updated_at = now()",
            )
            .bind(d.id.0)
            .bind(&d.name)
            .bind(d.kind.as_str())
            .bind(&d.config)
            .bind(d.credential_id.map(|c| c.0))
            .bind(d.enabled)
            .execute(&mut *tx)
            .await?;
        }
        for p in &changes.probes {
            if p.create {
                sqlx::query(
                    "INSERT INTO probes (id, name, is_local, settings, position)
                     VALUES ($1, $2, false, $3, $4)",
                )
                .bind(p.id.0)
                .bind(&p.name)
                .bind(Json(&p.settings))
                .bind(p.position)
                .execute(&mut *tx)
                .await?;
                sqlx::query("INSERT INTO probe_remote (probe_id) VALUES ($1)")
                    .bind(p.id.0)
                    .execute(&mut *tx)
                    .await?;
            } else {
                sqlx::query(
                    "UPDATE probes SET name = $2, settings = $3, position = $4,
                            version = version + 1, updated_at = now() WHERE id = $1",
                )
                .bind(p.id.0)
                .bind(&p.name)
                .bind(Json(&p.settings))
                .bind(p.position)
                .execute(&mut *tx)
                .await?;
            }
        }
        // A master check that moves with its sensor to another device would break the
        // composite foreign key, so it is cleared first and set again below.
        let moving: Vec<Uuid> = changes.sensors.iter().map(|s| s.id.0).collect();
        let new_devices: Vec<Uuid> = changes.sensors.iter().map(|s| s.device_id.0).collect();
        sqlx::query(
            "UPDATE devices d SET master_sensor_id = NULL
             FROM unnest($1::uuid[], $2::uuid[]) AS m(sensor_id, device_id), sensors s
             WHERE s.id = m.sensor_id AND s.device_id <> m.device_id AND d.master_sensor_id = s.id",
        )
        .bind(&moving)
        .bind(&new_devices)
        .execute(&mut *tx)
        .await?;
        for g in &changes.groups {
            sqlx::query(
                "INSERT INTO groups (id, probe_id, parent_group_id, name, settings, position)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (id) DO UPDATE SET probe_id = EXCLUDED.probe_id,
                     parent_group_id = EXCLUDED.parent_group_id, name = EXCLUDED.name,
                     settings = EXCLUDED.settings, position = EXCLUDED.position,
                     version = groups.version + 1, updated_at = now()",
            )
            .bind(g.id.0)
            .bind(g.probe_id.0)
            .bind(g.parent_group_id.map(|p| p.0))
            .bind(&g.name)
            .bind(Json(&g.settings))
            .bind(g.position)
            .execute(&mut *tx)
            .await?;
        }
        for d in &changes.devices {
            sqlx::query(
                "INSERT INTO devices (id, probe_id, group_id, name, address, hostname, protocol,
                                      template_id, template_version, settings, position,
                                      windows_transport)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
                 ON CONFLICT (id) DO UPDATE SET probe_id = EXCLUDED.probe_id,
                     group_id = EXCLUDED.group_id, name = EXCLUDED.name,
                     address = EXCLUDED.address, hostname = EXCLUDED.hostname,
                     protocol = EXCLUDED.protocol, template_id = EXCLUDED.template_id,
                     template_version = EXCLUDED.template_version,
                     settings = EXCLUDED.settings, position = EXCLUDED.position,
                     windows_transport = EXCLUDED.windows_transport,
                     version = devices.version + 1, updated_at = now()",
            )
            .bind(d.id.0)
            .bind(d.probe_id.0)
            .bind(d.group_id.map(|g| g.0))
            .bind(&d.name)
            .bind(inet(d.address))
            .bind(&d.hostname)
            .bind(&d.protocol)
            .bind(&d.template_id)
            .bind(&d.template_version)
            .bind(Json(&d.settings))
            .bind(d.position)
            .bind(d.windows_transport.as_str())
            .execute(&mut *tx)
            .await?;
        }
        for s in &changes.sensors {
            sqlx::query(
                "INSERT INTO sensors (id, device_id, kind, name, params, template_id,
                                      template_version, discovery_key, channel_limits, enabled,
                                      settings, position, channel_anomaly)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
                 ON CONFLICT (id) DO UPDATE SET device_id = EXCLUDED.device_id,
                     name = EXCLUDED.name, params = EXCLUDED.params,
                     template_id = EXCLUDED.template_id,
                     template_version = EXCLUDED.template_version,
                     discovery_key = EXCLUDED.discovery_key,
                     channel_limits = EXCLUDED.channel_limits,
                     channel_anomaly = EXCLUDED.channel_anomaly, enabled = EXCLUDED.enabled,
                     settings = EXCLUDED.settings, position = EXCLUDED.position,
                     version = sensors.version + 1, updated_at = now()",
            )
            .bind(s.id.0)
            .bind(s.device_id.0)
            .bind(&s.kind)
            .bind(&s.name)
            .bind(&s.params)
            .bind(&s.template_id)
            .bind(&s.template_version)
            .bind(&s.discovery_key)
            .bind(Json(&s.channel_limits))
            .bind(s.enabled)
            .bind(Json(&s.settings))
            .bind(s.position)
            .bind(Json(&s.channel_anomaly))
            .execute(&mut *tx)
            .await?;
        }
        // Incidents remember the device of their sensor.
        sqlx::query(
            "UPDATE incidents i SET device_id = s.device_id
             FROM sensors s
             WHERE i.sensor_id = s.id AND s.id = ANY($1) AND i.device_id IS DISTINCT FROM s.device_id",
        )
        .bind(&moving)
        .execute(&mut *tx)
        .await?;
        for (device, master) in &changes.device_masters {
            sqlx::query(
                "UPDATE devices SET master_sensor_id = $2, version = version + 1, updated_at = now()
                 WHERE id = $1 AND master_sensor_id IS DISTINCT FROM $2",
            )
            .bind(device.0)
            .bind(master.map(|m| m.0))
            .execute(&mut *tx)
            .await?;
        }
        if !changes.dependencies_remove.is_empty() {
            sqlx::query("DELETE FROM dependencies WHERE id = ANY($1)")
                .bind(&changes.dependencies_remove)
                .execute(&mut *tx)
                .await?;
        }
        for (id, dependent, check) in &changes.dependencies_add {
            let (sensor, device) = match dependent {
                Dependent::Sensor(s) => (Some(s.0), None),
                Dependent::Device(d) => (None, Some(d.0)),
            };
            sqlx::query(
                "INSERT INTO dependencies (id, dependent_sensor_id, dependent_device_id,
                                           health_check_sensor_id)
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(id)
            .bind(sensor)
            .bind(device)
            .bind(check.0)
            .execute(&mut *tx)
            .await?;
        }
        for w in &changes.windows_upsert {
            let [p, g, d, s] = match w.node {
                crate::NodeRef::Probe(p) => [Some(p.0), None, None, None],
                crate::NodeRef::Group(g) => [None, Some(g.0), None, None],
                crate::NodeRef::Device(d) => [None, None, Some(d.0), None],
                crate::NodeRef::Sensor(s) => [None, None, None, Some(s.0)],
            };
            sqlx::query(
                "INSERT INTO maintenance_windows (id, name, reason, probe_id, group_id, device_id,
                     sensor_id, timing, stop_polling, created_by)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                 ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, reason = EXCLUDED.reason,
                     probe_id = EXCLUDED.probe_id, group_id = EXCLUDED.group_id,
                     device_id = EXCLUDED.device_id, sensor_id = EXCLUDED.sensor_id,
                     timing = EXCLUDED.timing, stop_polling = EXCLUDED.stop_polling,
                     adjustment = NULL, version = maintenance_windows.version + 1,
                     updated_at = now()",
            )
            .bind(w.id.0)
            .bind(&w.name)
            .bind(&w.reason)
            .bind(p)
            .bind(g)
            .bind(d)
            .bind(s)
            .bind(Json(&w.timing))
            .bind(w.stop_polling)
            .bind(w.created_by.map(|u| u.0))
            .execute(&mut *tx)
            .await?;
        }
        if !changes.windows_remove.is_empty() {
            let ids: Vec<Uuid> = changes.windows_remove.iter().map(|w| w.0).collect();
            sqlx::query("DELETE FROM maintenance_windows WHERE id = ANY($1)")
                .bind(&ids)
                .execute(&mut *tx)
                .await?;
        }
        let mut stats = ApplyStats::default();
        let sensors: BTreeSet<Uuid> = changes.remove_sensors.iter().map(|s| s.0).collect();
        if !sensors.is_empty() {
            let ids: Vec<Uuid> = sensors.into_iter().collect();
            stats.scans_removed = crate::metrics::rollup::delete_sensors_on(&mut tx, &ids).await?;
            sqlx::query("DELETE FROM sensors WHERE id = ANY($1)")
                .bind(&ids)
                .execute(&mut *tx)
                .await?;
        }
        if !changes.remove_devices.is_empty() {
            let ids: Vec<Uuid> = changes.remove_devices.iter().map(|d| d.0).collect();
            sqlx::query("DELETE FROM devices WHERE id = ANY($1)")
                .bind(&ids)
                .execute(&mut *tx)
                .await?;
        }
        if !changes.remove_groups.is_empty() {
            let ids: Vec<Uuid> = changes.remove_groups.iter().map(|g| g.0).collect();
            sqlx::query("DELETE FROM groups WHERE id = ANY($1)")
                .bind(&ids)
                .execute(&mut *tx)
                .await?;
        }
        for entry in &changes.audit {
            append_audit_with(&mut *tx, entry).await?;
        }
        tx.commit().await?;
        Ok(stats)
    }
}
