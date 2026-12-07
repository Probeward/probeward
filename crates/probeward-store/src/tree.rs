//! The configuration tree: probes, groups, devices, sensors and explicit dependencies.

use crate::convert::{inet, ip};
use crate::error::{Error, Result, on_foreign_key, on_unique};
use ipnetwork::IpNetwork;
use probeward_model::{
    AnomalySettings, ChannelKey, CredentialId, DeviceId, GroupId, Limits, NodeSettings, ProbeId,
    SensorId, Timestamp, WindowsTransport,
};
use serde_json::Value;
use sqlx::types::Json;
use sqlx::{FromRow, PgConnection, PgPool};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use uuid::Uuid;

/// Any node of the tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NodeRef {
    Probe(ProbeId),
    Group(GroupId),
    Device(DeviceId),
    Sensor(SensorId),
}

/// Where a group or device hangs: directly under a probe, or inside a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ParentRef {
    Probe(ProbeId),
    Group(GroupId),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Probe {
    pub id: ProbeId,
    pub name: String,
    pub is_local: bool,
    pub settings: NodeSettings,
    pub position: i32,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub version: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Group {
    pub id: GroupId,
    pub probe_id: ProbeId,
    pub parent_group_id: Option<GroupId>,
    pub name: String,
    pub settings: NodeSettings,
    pub position: i32,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub version: i64,
}

impl Group {
    pub fn parent(&self) -> ParentRef {
        match self.parent_group_id {
            Some(g) => ParentRef::Group(g),
            None => ParentRef::Probe(self.probe_id),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Device {
    pub id: DeviceId,
    pub probe_id: ProbeId,
    pub group_id: Option<GroupId>,
    pub name: String,
    pub address: IpAddr,
    pub hostname: Option<String>,
    /// How its Windows sensors reach it.
    pub windows_transport: WindowsTransport,
    /// Protocol badge chosen at discovery.
    pub protocol: Option<String>,
    /// The device template that created this device, if any.
    pub template_id: Option<String>,
    pub template_version: Option<String>,
    pub master_sensor_id: Option<SensorId>,
    pub settings: NodeSettings,
    pub position: i32,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub version: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Sensor {
    pub id: SensorId,
    pub device_id: DeviceId,
    pub kind: String,
    pub name: String,
    pub params: Value,
    pub template_id: Option<String>,
    pub template_version: Option<String>,
    pub discovery_key: Option<String>,
    /// Operator overrides of the template's channel limits.
    pub channel_limits: BTreeMap<ChannelKey, Limits>,
    /// Operator overrides of the kind's anomaly settings, per channel as a whole.
    pub channel_anomaly: BTreeMap<ChannelKey, AnomalySettings>,
    /// History before this moment is not used to learn the usual range.
    pub anomaly_rebaseline_at: Option<Timestamp>,
    pub enabled: bool,
    pub settings: NodeSettings,
    pub position: i32,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub version: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Dependent {
    Sensor(SensorId),
    Device(DeviceId),
}

/// `dependent` is suppressed while `health_check` is down.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dependency {
    pub id: Uuid,
    pub dependent: Dependent,
    pub health_check: SensorId,
    pub created_at: Timestamp,
}

/// The whole tree as of one configuration revision.
#[derive(Clone, Debug, PartialEq)]
pub struct Tree {
    pub revision: i64,
    pub probes: Vec<Probe>,
    pub groups: Vec<Group>,
    pub devices: Vec<Device>,
    pub sensors: Vec<Sensor>,
    pub dependencies: Vec<Dependency>,
    /// Schedules and maintenance windows are configuration too, loaded in the same snapshot.
    pub schedules: Vec<crate::Schedule>,
    pub windows: Vec<crate::MaintenanceWindow>,
    /// The address ranges of the credentials that have them: a credential is used only on
    /// addresses inside its ranges.
    pub credential_ranges: HashMap<CredentialId, Vec<IpNetwork>>,
    /// The names of the credentials in `credential_ranges`, so a refusal can say which one it is.
    pub credential_names: HashMap<CredentialId, String>,
}

/// The parent links of the whole tree, see [`TreeRepo::shape`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TreeShape {
    pub revision: i64,
    pub probes: Vec<ProbeId>,
    /// `(group, probe, parent group)`.
    pub groups: Vec<(GroupId, ProbeId, Option<GroupId>)>,
    /// `(device, probe, group)`.
    pub devices: Vec<(DeviceId, ProbeId, Option<GroupId>)>,
    pub sensors: Vec<(SensorId, DeviceId)>,
}

/// One step on the path from a node up to its probe, nearest first.
#[derive(Clone, Debug, PartialEq)]
pub struct PathNode {
    pub node: NodeRef,
    pub name: String,
    pub settings: NodeSettings,
}

/// What a delete removes. `scans` counts stored scan rows of the removed sensors.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeletePreview {
    pub groups: i64,
    pub devices: i64,
    pub sensors: i64,
    pub dependencies: i64,
    pub incidents: i64,
    pub scans: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProbeUpdate {
    pub name: String,
    pub settings: NodeSettings,
    pub position: i32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NewGroup {
    pub id: GroupId,
    pub parent: ParentRef,
    pub name: String,
    pub settings: NodeSettings,
    pub position: i32,
}

impl NewGroup {
    pub fn new(parent: ParentRef, name: impl Into<String>) -> Self {
        NewGroup {
            id: GroupId::new(),
            parent,
            name: name.into(),
            settings: NodeSettings::default(),
            position: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct GroupUpdate {
    pub name: String,
    pub settings: NodeSettings,
    pub position: i32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NewDevice {
    pub id: DeviceId,
    pub parent: ParentRef,
    pub name: String,
    pub address: IpAddr,
    pub hostname: Option<String>,
    pub windows_transport: WindowsTransport,
    pub protocol: Option<String>,
    pub template_id: Option<String>,
    pub template_version: Option<String>,
    pub settings: NodeSettings,
    pub position: i32,
}

impl NewDevice {
    pub fn new(parent: ParentRef, name: impl Into<String>, address: IpAddr) -> Self {
        NewDevice {
            id: DeviceId::new(),
            parent,
            name: name.into(),
            address,
            hostname: None,
            windows_transport: WindowsTransport::Winrm,
            protocol: None,
            template_id: None,
            template_version: None,
            settings: NodeSettings::default(),
            position: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DeviceUpdate {
    pub name: String,
    pub address: IpAddr,
    pub hostname: Option<String>,
    pub windows_transport: WindowsTransport,
    pub protocol: Option<String>,
    pub template_id: Option<String>,
    pub template_version: Option<String>,
    pub settings: NodeSettings,
    pub position: i32,
}

impl From<&Device> for DeviceUpdate {
    fn from(d: &Device) -> Self {
        DeviceUpdate {
            name: d.name.clone(),
            address: d.address,
            hostname: d.hostname.clone(),
            windows_transport: d.windows_transport,
            protocol: d.protocol.clone(),
            template_id: d.template_id.clone(),
            template_version: d.template_version.clone(),
            settings: d.settings.clone(),
            position: d.position,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct NewSensor {
    pub id: SensorId,
    pub device_id: DeviceId,
    pub kind: String,
    pub name: String,
    pub params: Value,
    pub template_id: Option<String>,
    pub template_version: Option<String>,
    pub discovery_key: Option<String>,
    pub channel_limits: BTreeMap<ChannelKey, Limits>,
    pub channel_anomaly: BTreeMap<ChannelKey, AnomalySettings>,
    pub enabled: bool,
    pub settings: NodeSettings,
    pub position: i32,
}

impl NewSensor {
    pub fn new(device_id: DeviceId, kind: impl Into<String>, name: impl Into<String>) -> Self {
        NewSensor {
            id: SensorId::new(),
            device_id,
            kind: kind.into(),
            name: name.into(),
            params: Value::Object(Default::default()),
            template_id: None,
            template_version: None,
            discovery_key: None,
            channel_limits: BTreeMap::new(),
            channel_anomaly: BTreeMap::new(),
            enabled: true,
            settings: NodeSettings::default(),
            position: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SensorUpdate {
    pub name: String,
    pub params: Value,
    pub template_id: Option<String>,
    pub template_version: Option<String>,
    pub channel_limits: BTreeMap<ChannelKey, Limits>,
    pub channel_anomaly: BTreeMap<ChannelKey, AnomalySettings>,
    pub enabled: bool,
    pub settings: NodeSettings,
    pub position: i32,
}

impl From<&Sensor> for SensorUpdate {
    fn from(s: &Sensor) -> Self {
        SensorUpdate {
            name: s.name.clone(),
            params: s.params.clone(),
            template_id: s.template_id.clone(),
            template_version: s.template_version.clone(),
            channel_limits: s.channel_limits.clone(),
            channel_anomaly: s.channel_anomaly.clone(),
            enabled: s.enabled,
            settings: s.settings.clone(),
            position: s.position,
        }
    }
}

// Row types -----------------------------------------------------------------------------------

#[derive(FromRow)]
struct ProbeRow {
    id: Uuid,
    name: String,
    is_local: bool,
    settings: Json<NodeSettings>,
    position: i32,
    created_at: Timestamp,
    updated_at: Timestamp,
    version: i64,
}

impl From<ProbeRow> for Probe {
    fn from(r: ProbeRow) -> Self {
        Probe {
            id: ProbeId(r.id),
            name: r.name,
            is_local: r.is_local,
            settings: r.settings.0,
            position: r.position,
            created_at: r.created_at,
            updated_at: r.updated_at,
            version: r.version,
        }
    }
}

#[derive(FromRow)]
struct GroupRow {
    id: Uuid,
    probe_id: Uuid,
    parent_group_id: Option<Uuid>,
    name: String,
    settings: Json<NodeSettings>,
    position: i32,
    created_at: Timestamp,
    updated_at: Timestamp,
    version: i64,
}

impl From<GroupRow> for Group {
    fn from(r: GroupRow) -> Self {
        Group {
            id: GroupId(r.id),
            probe_id: ProbeId(r.probe_id),
            parent_group_id: r.parent_group_id.map(GroupId),
            name: r.name,
            settings: r.settings.0,
            position: r.position,
            created_at: r.created_at,
            updated_at: r.updated_at,
            version: r.version,
        }
    }
}

#[derive(FromRow)]
struct DeviceRow {
    id: Uuid,
    probe_id: Uuid,
    group_id: Option<Uuid>,
    name: String,
    address: IpNetwork,
    hostname: Option<String>,
    windows_transport: String,
    protocol: Option<String>,
    template_id: Option<String>,
    template_version: Option<String>,
    master_sensor_id: Option<Uuid>,
    settings: Json<NodeSettings>,
    position: i32,
    created_at: Timestamp,
    updated_at: Timestamp,
    version: i64,
}

impl From<DeviceRow> for Device {
    fn from(r: DeviceRow) -> Self {
        Device {
            id: DeviceId(r.id),
            probe_id: ProbeId(r.probe_id),
            group_id: r.group_id.map(GroupId),
            name: r.name,
            address: ip(r.address),
            hostname: r.hostname,
            // The column's CHECK allows only the values `parse` knows.
            windows_transport: WindowsTransport::parse(&r.windows_transport).unwrap_or_default(),
            protocol: r.protocol,
            template_id: r.template_id,
            template_version: r.template_version,
            master_sensor_id: r.master_sensor_id.map(SensorId),
            settings: r.settings.0,
            position: r.position,
            created_at: r.created_at,
            updated_at: r.updated_at,
            version: r.version,
        }
    }
}

#[derive(FromRow)]
struct SensorRow {
    id: Uuid,
    device_id: Uuid,
    kind: String,
    name: String,
    params: Json<Value>,
    template_id: Option<String>,
    template_version: Option<String>,
    discovery_key: Option<String>,
    channel_limits: Json<BTreeMap<ChannelKey, Limits>>,
    channel_anomaly: Json<BTreeMap<ChannelKey, AnomalySettings>>,
    anomaly_rebaseline_at: Option<Timestamp>,
    enabled: bool,
    settings: Json<NodeSettings>,
    position: i32,
    created_at: Timestamp,
    updated_at: Timestamp,
    version: i64,
}

impl From<SensorRow> for Sensor {
    fn from(r: SensorRow) -> Self {
        Sensor {
            id: SensorId(r.id),
            device_id: DeviceId(r.device_id),
            kind: r.kind,
            name: r.name,
            params: r.params.0,
            template_id: r.template_id,
            template_version: r.template_version,
            discovery_key: r.discovery_key,
            channel_limits: r.channel_limits.0,
            channel_anomaly: r.channel_anomaly.0,
            anomaly_rebaseline_at: r.anomaly_rebaseline_at,
            enabled: r.enabled,
            settings: r.settings.0,
            position: r.position,
            created_at: r.created_at,
            updated_at: r.updated_at,
            version: r.version,
        }
    }
}

#[derive(FromRow)]
struct DependencyRow {
    id: Uuid,
    dependent_sensor_id: Option<Uuid>,
    dependent_device_id: Option<Uuid>,
    health_check_sensor_id: Uuid,
    created_at: Timestamp,
}

impl TryFrom<DependencyRow> for Dependency {
    type Error = Error;
    fn try_from(r: DependencyRow) -> Result<Self> {
        let dependent = match (r.dependent_sensor_id, r.dependent_device_id) {
            (Some(s), None) => Dependent::Sensor(SensorId(s)),
            (None, Some(d)) => Dependent::Device(DeviceId(d)),
            _ => return Err(Error::decode("dependency", r.id)),
        };
        Ok(Dependency {
            id: r.id,
            dependent,
            health_check: SensorId(r.health_check_sensor_id),
            created_at: r.created_at,
        })
    }
}

const PROBE_COLS: &str = "id, name, is_local, settings, position, created_at, updated_at, version";
const GROUP_COLS: &str =
    "id, probe_id, parent_group_id, name, settings, position, created_at, updated_at, version";
const DEVICE_COLS: &str = "id, probe_id, group_id, name, address, hostname, windows_transport, \
     protocol, template_id, \
     template_version, master_sensor_id, settings, position, created_at, updated_at, version";
const SENSOR_COLS: &str = "id, device_id, kind, name, params, template_id, template_version, \
     discovery_key, channel_limits, channel_anomaly, anomaly_rebaseline_at, enabled, settings, \
     position, created_at, updated_at, version";
const DEPENDENCY_COLS: &str =
    "id, dependent_sensor_id, dependent_device_id, health_check_sensor_id, created_at";

fn json<T: serde::Serialize>(v: &T) -> Result<Value> {
    serde_json::to_value(v).map_err(|e| Error::Invalid(format!("cannot encode settings: {e}")))
}

/// Repository for the tree.
pub struct TreeRepo<'a> {
    pool: &'a PgPool,
}

impl<'a> TreeRepo<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        TreeRepo { pool }
    }

    /// The current configuration revision. It increases on every change to the tree, node
    /// settings, dependencies or notification destinations.
    pub async fn revision(&self) -> Result<i64> {
        Ok(sqlx::query_scalar("SELECT revision FROM config_revision")
            .fetch_one(self.pool)
            .await?)
    }

    /// Load the whole tree in one consistent snapshot (eight queries in a repeatable-read,
    /// read-only transaction). This is what the runtime builds the engine configuration from.
    pub async fn load(&self) -> Result<Tree> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await?;
        let revision: i64 = sqlx::query_scalar("SELECT revision FROM config_revision")
            .fetch_one(&mut *tx)
            .await?;
        let probes = sqlx::query_as::<_, ProbeRow>(&format!(
            "SELECT {PROBE_COLS} FROM probes ORDER BY position, name, id"
        ))
        .fetch_all(&mut *tx)
        .await?;
        let groups = sqlx::query_as::<_, GroupRow>(&format!(
            "SELECT {GROUP_COLS} FROM groups ORDER BY position, name, id"
        ))
        .fetch_all(&mut *tx)
        .await?;
        let devices = sqlx::query_as::<_, DeviceRow>(&format!(
            "SELECT {DEVICE_COLS} FROM devices ORDER BY position, name, id"
        ))
        .fetch_all(&mut *tx)
        .await?;
        let sensors = sqlx::query_as::<_, SensorRow>(&format!(
            "SELECT {SENSOR_COLS} FROM sensors ORDER BY device_id, position, name, id"
        ))
        .fetch_all(&mut *tx)
        .await?;
        let dependencies = sqlx::query_as::<_, DependencyRow>(&format!(
            "SELECT {DEPENDENCY_COLS} FROM dependencies ORDER BY created_at, id"
        ))
        .fetch_all(&mut *tx)
        .await?;
        let schedules = crate::calendars::load_schedules(&mut tx).await?;
        let windows = crate::calendars::load_windows(&mut tx).await?;
        let ranges: Vec<(Uuid, Vec<IpNetwork>, String)> = sqlx::query_as(
            "SELECT t.credential_id, t.ranges, c.name
             FROM credential_targets t JOIN credentials c ON c.id = t.credential_id",
        )
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Tree {
            revision,
            probes: probes.into_iter().map(Into::into).collect(),
            groups: groups.into_iter().map(Into::into).collect(),
            devices: devices.into_iter().map(Into::into).collect(),
            sensors: sensors.into_iter().map(Into::into).collect(),
            dependencies: dependencies
                .into_iter()
                .map(Dependency::try_from)
                .collect::<Result<_>>()?,
            schedules,
            windows,
            credential_names: ranges
                .iter()
                .map(|(id, _, name)| (CredentialId(*id), name.clone()))
                .collect(),
            credential_ranges: ranges
                .into_iter()
                .map(|(id, r, _)| (CredentialId(id), r))
                .collect(),
        })
    }

    /// Who hangs where, without names or settings, in one consistent snapshot: what access
    /// checks need to find the nodes above an object.
    pub async fn shape(&self) -> Result<TreeShape> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await?;
        let revision: i64 = sqlx::query_scalar("SELECT revision FROM config_revision")
            .fetch_one(&mut *tx)
            .await?;
        let probes: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM probes")
            .fetch_all(&mut *tx)
            .await?;
        let groups: Vec<(Uuid, Uuid, Option<Uuid>)> =
            sqlx::query_as("SELECT id, probe_id, parent_group_id FROM groups")
                .fetch_all(&mut *tx)
                .await?;
        let devices: Vec<(Uuid, Uuid, Option<Uuid>)> =
            sqlx::query_as("SELECT id, probe_id, group_id FROM devices")
                .fetch_all(&mut *tx)
                .await?;
        let sensors: Vec<(Uuid, Uuid)> = sqlx::query_as("SELECT id, device_id FROM sensors")
            .fetch_all(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(TreeShape {
            revision,
            probes: probes.into_iter().map(ProbeId).collect(),
            groups: groups
                .into_iter()
                .map(|(g, p, parent)| (GroupId(g), ProbeId(p), parent.map(GroupId)))
                .collect(),
            devices: devices
                .into_iter()
                .map(|(d, p, g)| (DeviceId(d), ProbeId(p), g.map(GroupId)))
                .collect(),
            sensors: sensors
                .into_iter()
                .map(|(s, d)| (SensorId(s), DeviceId(d)))
                .collect(),
        })
    }

    // Probes ----------------------------------------------------------------------------------

    /// The probe row for the in-process probe, created on first call. Idempotent and safe if
    /// two processes start at once.
    pub async fn ensure_local_probe(&self, name: &str) -> Result<Probe> {
        if let Some(p) = self.local_probe().await? {
            return Ok(p);
        }
        sqlx::query(
            "INSERT INTO probes (id, name, is_local) VALUES ($1, $2, true)
             ON CONFLICT (is_local) WHERE is_local DO NOTHING",
        )
        .bind(ProbeId::new().0)
        .bind(name)
        .execute(self.pool)
        .await?;
        self.local_probe()
            .await?
            .ok_or_else(|| Error::not_found("local probe", "-"))
    }

    pub async fn local_probe(&self) -> Result<Option<Probe>> {
        Ok(sqlx::query_as::<_, ProbeRow>(&format!(
            "SELECT {PROBE_COLS} FROM probes WHERE is_local"
        ))
        .fetch_optional(self.pool)
        .await?
        .map(Into::into))
    }

    pub async fn probe(&self, id: ProbeId) -> Result<Probe> {
        sqlx::query_as::<_, ProbeRow>(&format!("SELECT {PROBE_COLS} FROM probes WHERE id = $1"))
            .bind(id.0)
            .fetch_optional(self.pool)
            .await?
            .map(Into::into)
            .ok_or_else(|| Error::not_found("probe", id))
    }

    pub async fn update_probe(
        &self,
        id: ProbeId,
        expected_version: i64,
        u: &ProbeUpdate,
    ) -> Result<Probe> {
        let row = sqlx::query_as::<_, ProbeRow>(&format!(
            "UPDATE probes SET name = $3, settings = $4, position = $5,
                    version = version + 1, updated_at = now()
             WHERE id = $1 AND version = $2 RETURNING {PROBE_COLS}"
        ))
        .bind(id.0)
        .bind(expected_version)
        .bind(&u.name)
        .bind(json(&u.settings)?)
        .bind(u.position)
        .fetch_optional(self.pool)
        .await?;
        match row {
            Some(r) => Ok(r.into()),
            None => Err(self
                .missing_or_conflict("probes", "probe", id.0, expected_version)
                .await),
        }
    }

    // Groups ----------------------------------------------------------------------------------

    pub async fn create_group(&self, g: &NewGroup) -> Result<Group> {
        let mut tx = self.pool.begin().await?;
        let (probe_id, parent_group_id) = resolve_parent(&mut tx, g.parent).await?;
        let row = sqlx::query_as::<_, GroupRow>(&format!(
            "INSERT INTO groups (id, probe_id, parent_group_id, name, settings, position)
             VALUES ($1, $2, $3, $4, $5, $6) RETURNING {GROUP_COLS}"
        ))
        .bind(g.id.0)
        .bind(probe_id)
        .bind(parent_group_id)
        .bind(&g.name)
        .bind(json(&g.settings)?)
        .bind(g.position)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| on_unique(e, || format!("group {} already exists", g.id)))?;
        tx.commit().await?;
        Ok(row.into())
    }

    pub async fn group(&self, id: GroupId) -> Result<Group> {
        sqlx::query_as::<_, GroupRow>(&format!("SELECT {GROUP_COLS} FROM groups WHERE id = $1"))
            .bind(id.0)
            .fetch_optional(self.pool)
            .await?
            .map(Into::into)
            .ok_or_else(|| Error::not_found("group", id))
    }

    pub async fn update_group(
        &self,
        id: GroupId,
        expected_version: i64,
        u: &GroupUpdate,
    ) -> Result<Group> {
        let row = sqlx::query_as::<_, GroupRow>(&format!(
            "UPDATE groups SET name = $3, settings = $4, position = $5,
                    version = version + 1, updated_at = now()
             WHERE id = $1 AND version = $2 RETURNING {GROUP_COLS}"
        ))
        .bind(id.0)
        .bind(expected_version)
        .bind(&u.name)
        .bind(json(&u.settings)?)
        .bind(u.position)
        .fetch_optional(self.pool)
        .await?;
        match row {
            Some(r) => Ok(r.into()),
            None => Err(self
                .missing_or_conflict("groups", "group", id.0, expected_version)
                .await),
        }
    }

    /// Move a group (with everything below it) under another probe or group. Refuses a move
    /// that would put the group inside itself.
    pub async fn move_group(
        &self,
        id: GroupId,
        expected_version: i64,
        to: ParentRef,
    ) -> Result<Group> {
        let mut tx = self.pool.begin().await?;
        // Serialise structural changes so two crossing moves cannot both pass the cycle check.
        sqlx::query("SELECT revision FROM config_revision FOR UPDATE")
            .execute(&mut *tx)
            .await?;
        let (probe_id, parent_group_id) = resolve_parent(&mut tx, to).await?;
        if let Some(parent) = parent_group_id {
            let inside: bool = sqlx::query_scalar(
                "WITH RECURSIVE sub AS (
                     SELECT id FROM groups WHERE id = $1
                     UNION ALL
                     SELECT g.id FROM groups g JOIN sub ON g.parent_group_id = sub.id)
                 SELECT EXISTS (SELECT 1 FROM sub WHERE id = $2)",
            )
            .bind(id.0)
            .bind(parent)
            .fetch_one(&mut *tx)
            .await?;
            if inside {
                return Err(Error::Invalid(format!(
                    "cannot move group {id} into itself or one of its own subgroups"
                )));
            }
        }
        let row = sqlx::query_as::<_, GroupRow>(&format!(
            "UPDATE groups SET probe_id = $3, parent_group_id = $4,
                    version = version + 1, updated_at = now()
             WHERE id = $1 AND version = $2 RETURNING {GROUP_COLS}"
        ))
        .bind(id.0)
        .bind(expected_version)
        .bind(probe_id)
        .bind(parent_group_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Err(self
                .missing_or_conflict("groups", "group", id.0, expected_version)
                .await);
        };
        // Everything below follows the group to its probe.
        sqlx::query(
            "WITH RECURSIVE sub AS (
                 SELECT id FROM groups WHERE id = $1
                 UNION ALL
                 SELECT g.id FROM groups g JOIN sub ON g.parent_group_id = sub.id)
             UPDATE groups SET probe_id = $2 WHERE id IN (SELECT id FROM sub) AND probe_id <> $2",
        )
        .bind(id.0)
        .bind(probe_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "WITH RECURSIVE sub AS (
                 SELECT id FROM groups WHERE id = $1
                 UNION ALL
                 SELECT g.id FROM groups g JOIN sub ON g.parent_group_id = sub.id)
             UPDATE devices SET probe_id = $2
             WHERE group_id IN (SELECT id FROM sub) AND probe_id <> $2",
        )
        .bind(id.0)
        .bind(probe_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row.into())
    }

    // Devices ---------------------------------------------------------------------------------

    pub async fn create_device(&self, d: &NewDevice) -> Result<Device> {
        let mut tx = self.pool.begin().await?;
        let (probe_id, group_id) = resolve_parent(&mut tx, d.parent).await?;
        let row = sqlx::query_as::<_, DeviceRow>(&format!(
            "INSERT INTO devices (id, probe_id, group_id, name, address, hostname, protocol,
                                  template_id, template_version, settings, position,
                                  windows_transport)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING {DEVICE_COLS}"
        ))
        .bind(d.id.0)
        .bind(probe_id)
        .bind(group_id)
        .bind(&d.name)
        .bind(inet(d.address))
        .bind(&d.hostname)
        .bind(&d.protocol)
        .bind(&d.template_id)
        .bind(&d.template_version)
        .bind(json(&d.settings)?)
        .bind(d.position)
        .bind(d.windows_transport.as_str())
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| on_unique(e, || format!("device {} already exists", d.id)))?;
        tx.commit().await?;
        Ok(row.into())
    }

    pub async fn device(&self, id: DeviceId) -> Result<Device> {
        sqlx::query_as::<_, DeviceRow>(&format!("SELECT {DEVICE_COLS} FROM devices WHERE id = $1"))
            .bind(id.0)
            .fetch_optional(self.pool)
            .await?
            .map(Into::into)
            .ok_or_else(|| Error::not_found("device", id))
    }

    /// Devices with this address, for discovery to recognise what it already knows.
    /// The device discovery merges an address into: the first created with it on the probe,
    /// whichever group it is in. See [`TreeRepo::apply_discovered`].
    pub async fn discovery_device(
        &self,
        probe: ProbeId,
        address: IpAddr,
    ) -> Result<Option<Device>> {
        let row = sqlx::query_as::<_, DeviceRow>(&discovery_device_sql())
            .bind(probe.0)
            .bind(inet(address))
            .fetch_optional(self.pool)
            .await?;
        Ok(row.map(Into::into))
    }

    pub async fn devices_by_address(&self, probe: ProbeId, address: IpAddr) -> Result<Vec<Device>> {
        let rows = sqlx::query_as::<_, DeviceRow>(&format!(
            "SELECT {DEVICE_COLS} FROM devices WHERE probe_id = $1 AND address = $2 ORDER BY id"
        ))
        .bind(probe.0)
        .bind(inet(address))
        .fetch_all(self.pool)
        .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    pub async fn update_device(
        &self,
        id: DeviceId,
        expected_version: i64,
        u: &DeviceUpdate,
    ) -> Result<Device> {
        let row = sqlx::query_as::<_, DeviceRow>(&format!(
            "UPDATE devices SET name = $3, address = $4, hostname = $5, protocol = $6,
                    template_id = $7, template_version = $8, settings = $9, position = $10,
                    windows_transport = $11, version = version + 1, updated_at = now()
             WHERE id = $1 AND version = $2 RETURNING {DEVICE_COLS}"
        ))
        .bind(id.0)
        .bind(expected_version)
        .bind(&u.name)
        .bind(inet(u.address))
        .bind(&u.hostname)
        .bind(&u.protocol)
        .bind(&u.template_id)
        .bind(&u.template_version)
        .bind(json(&u.settings)?)
        .bind(u.position)
        .bind(u.windows_transport.as_str())
        .fetch_optional(self.pool)
        .await?;
        match row {
            Some(r) => Ok(r.into()),
            None => Err(self
                .missing_or_conflict("devices", "device", id.0, expected_version)
                .await),
        }
    }

    pub async fn move_device(
        &self,
        id: DeviceId,
        expected_version: i64,
        to: ParentRef,
    ) -> Result<Device> {
        let mut tx = self.pool.begin().await?;
        let (probe_id, group_id) = resolve_parent(&mut tx, to).await?;
        let row = sqlx::query_as::<_, DeviceRow>(&format!(
            "UPDATE devices SET probe_id = $3, group_id = $4, version = version + 1, updated_at = now()
             WHERE id = $1 AND version = $2 RETURNING {DEVICE_COLS}"
        ))
        .bind(id.0)
        .bind(expected_version)
        .bind(probe_id)
        .bind(group_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Err(self
                .missing_or_conflict("devices", "device", id.0, expected_version)
                .await);
        };
        tx.commit().await?;
        Ok(row.into())
    }

    /// Set or clear the device's master check. The sensor must belong to the device.
    pub async fn set_master_sensor(
        &self,
        id: DeviceId,
        expected_version: i64,
        sensor: Option<SensorId>,
    ) -> Result<Device> {
        let row = sqlx::query_as::<_, DeviceRow>(&format!(
            "UPDATE devices SET master_sensor_id = $3, version = version + 1, updated_at = now()
             WHERE id = $1 AND version = $2 RETURNING {DEVICE_COLS}"
        ))
        .bind(id.0)
        .bind(expected_version)
        .bind(sensor.map(|s| s.0))
        .fetch_optional(self.pool)
        .await
        .map_err(Error::from)
        .map_err(|e| {
            on_foreign_key(e, || {
                format!("sensor is not one of device {id}'s own sensors")
            })
        })?;
        match row {
            Some(r) => Ok(r.into()),
            None => Err(self
                .missing_or_conflict("devices", "device", id.0, expected_version)
                .await),
        }
    }

    // Sensors ---------------------------------------------------------------------------------

    /// Create a sensor. A second sensor with the same discovery key on the same device is a
    /// `Conflict`.
    pub async fn create_sensor(&self, s: &NewSensor) -> Result<Sensor> {
        let row = sqlx::query_as::<_, SensorRow>(&format!(
            "INSERT INTO sensors (id, device_id, kind, name, params, template_id, template_version,
                                  discovery_key, channel_limits, channel_anomaly, enabled, settings, position)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) RETURNING {SENSOR_COLS}"
        ))
        .bind(s.id.0)
        .bind(s.device_id.0)
        .bind(&s.kind)
        .bind(&s.name)
        .bind(&s.params)
        .bind(&s.template_id)
        .bind(&s.template_version)
        .bind(&s.discovery_key)
        .bind(json(&s.channel_limits)?)
        .bind(json(&s.channel_anomaly)?)
        .bind(s.enabled)
        .bind(json(&s.settings)?)
        .bind(s.position)
        .fetch_one(self.pool)
        .await
        .map_err(|e| {
            on_unique(e, || match &s.discovery_key {
                Some(k) => format!("device {} already has a sensor for {k:?}", s.device_id),
                None => format!("sensor {} already exists", s.id),
            })
        })
        .map_err(|e| on_foreign_key(e, || format!("device {} does not exist", s.device_id)))?;
        Ok(row.into())
    }

    /// For discovery: create the sensor unless the device already has one with the same
    /// discovery key, in which case the existing sensor is returned untouched (overrides and
    /// history preserved). The flag says whether it was created.
    pub async fn create_or_get_discovered(&self, s: &NewSensor) -> Result<(Sensor, bool)> {
        let Some(key) = &s.discovery_key else {
            return Err(Error::Invalid(
                "a discovered sensor needs a discovery key".into(),
            ));
        };
        let created = sqlx::query_as::<_, SensorRow>(&format!(
            "INSERT INTO sensors (id, device_id, kind, name, params, template_id, template_version,
                                  discovery_key, channel_limits, channel_anomaly, enabled, settings, position)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
             ON CONFLICT (device_id, discovery_key) DO NOTHING RETURNING {SENSOR_COLS}"
        ))
        .bind(s.id.0)
        .bind(s.device_id.0)
        .bind(&s.kind)
        .bind(&s.name)
        .bind(&s.params)
        .bind(&s.template_id)
        .bind(&s.template_version)
        .bind(key)
        .bind(json(&s.channel_limits)?)
        .bind(json(&s.channel_anomaly)?)
        .bind(s.enabled)
        .bind(json(&s.settings)?)
        .bind(s.position)
        .fetch_optional(self.pool)
        .await?;
        if let Some(row) = created {
            return Ok((row.into(), true));
        }
        let existing = self
            .sensor_by_discovery_key(s.device_id, key)
            .await?
            .ok_or_else(|| Error::not_found("sensor", key))?;
        Ok((existing, false))
    }

    pub async fn sensor(&self, id: SensorId) -> Result<Sensor> {
        sqlx::query_as::<_, SensorRow>(&format!("SELECT {SENSOR_COLS} FROM sensors WHERE id = $1"))
            .bind(id.0)
            .fetch_optional(self.pool)
            .await?
            .map(Into::into)
            .ok_or_else(|| Error::not_found("sensor", id))
    }

    pub async fn sensor_by_discovery_key(
        &self,
        device: DeviceId,
        key: &str,
    ) -> Result<Option<Sensor>> {
        Ok(sqlx::query_as::<_, SensorRow>(&format!(
            "SELECT {SENSOR_COLS} FROM sensors WHERE device_id = $1 AND discovery_key = $2"
        ))
        .bind(device.0)
        .bind(key)
        .fetch_optional(self.pool)
        .await?
        .map(Into::into))
    }

    pub async fn sensors_of_device(&self, device: DeviceId) -> Result<Vec<Sensor>> {
        let rows = sqlx::query_as::<_, SensorRow>(&format!(
            "SELECT {SENSOR_COLS} FROM sensors WHERE device_id = $1 ORDER BY position, name, id"
        ))
        .bind(device.0)
        .fetch_all(self.pool)
        .await?;
        Ok(rows.into_iter().map(Into::into).collect())
    }

    pub async fn update_sensor(
        &self,
        id: SensorId,
        expected_version: i64,
        u: &SensorUpdate,
    ) -> Result<Sensor> {
        let row = sqlx::query_as::<_, SensorRow>(&format!(
            "UPDATE sensors SET name = $3, params = $4, template_id = $5, template_version = $6,
                    channel_limits = $7, channel_anomaly = $11, enabled = $8, settings = $9,
                    position = $10,
                    version = version + 1, updated_at = now()
             WHERE id = $1 AND version = $2 RETURNING {SENSOR_COLS}"
        ))
        .bind(id.0)
        .bind(expected_version)
        .bind(&u.name)
        .bind(&u.params)
        .bind(&u.template_id)
        .bind(&u.template_version)
        .bind(json(&u.channel_limits)?)
        .bind(u.enabled)
        .bind(json(&u.settings)?)
        .bind(u.position)
        .bind(json(&u.channel_anomaly)?)
        .fetch_optional(self.pool)
        .await?;
        match row {
            Some(r) => Ok(r.into()),
            None => Err(self
                .missing_or_conflict("sensors", "sensor", id.0, expected_version)
                .await),
        }
    }

    /// Forget the history before `at` when learning the usual range of the sensor's channels.
    /// Returns the updated sensor.
    pub async fn set_anomaly_rebaseline(&self, id: SensorId, at: Timestamp) -> Result<Sensor> {
        let row = sqlx::query_as::<_, SensorRow>(&format!(
            "UPDATE sensors SET anomaly_rebaseline_at = $2, version = version + 1, updated_at = now()
             WHERE id = $1 RETURNING {SENSOR_COLS}"
        ))
        .bind(id.0)
        .bind(at)
        .fetch_optional(self.pool)
        .await?;
        row.map(Into::into)
            .ok_or_else(|| Error::not_found("sensor", id.0))
    }

    // Settings on any node ----------------------------------------------------------------------

    /// Replace the settings of any node. Returns the new version.
    pub async fn set_settings(
        &self,
        node: NodeRef,
        expected_version: i64,
        settings: &NodeSettings,
    ) -> Result<i64> {
        let (table, entity, id) = node_table(node);
        let v: Option<i64> = sqlx::query_scalar(&format!(
            "UPDATE {table} SET settings = $3, version = version + 1, updated_at = now()
             WHERE id = $1 AND version = $2 RETURNING version"
        ))
        .bind(id)
        .bind(expected_version)
        .bind(json(settings)?)
        .fetch_optional(self.pool)
        .await?;
        match v {
            Some(v) => Ok(v),
            None => Err(self
                .missing_or_conflict(table, entity, id, expected_version)
                .await),
        }
    }

    /// The node and its ancestors up to the probe, nearest first, with their own settings.
    /// Inheritance resolution itself lives in the engine crate.
    pub async fn path_to_root(&self, node: NodeRef) -> Result<Vec<PathNode>> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await?;
        let mut path = Vec::new();
        let mut next_group: Option<Uuid> = None;
        let mut probe: Option<Uuid> = None;
        let mut current = node;
        if let NodeRef::Sensor(id) = current {
            let (name, settings, device): (String, Json<NodeSettings>, Uuid) =
                sqlx::query_as("SELECT name, settings, device_id FROM sensors WHERE id = $1")
                    .bind(id.0)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| Error::not_found("sensor", id))?;
            path.push(PathNode {
                node: current,
                name,
                settings: settings.0,
            });
            current = NodeRef::Device(DeviceId(device));
        }
        if let NodeRef::Device(id) = current {
            let (name, settings, group, p): (String, Json<NodeSettings>, Option<Uuid>, Uuid) =
                sqlx::query_as(
                    "SELECT name, settings, group_id, probe_id FROM devices WHERE id = $1",
                )
                .bind(id.0)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or_else(|| Error::not_found("device", id))?;
            path.push(PathNode {
                node: current,
                name,
                settings: settings.0,
            });
            next_group = group;
            probe = Some(p);
        }
        if let NodeRef::Group(id) = current {
            next_group = Some(id.0);
        }
        if let Some(start) = next_group {
            let rows: Vec<(Uuid, String, Json<NodeSettings>, Uuid)> = sqlx::query_as(
                "WITH RECURSIVE up AS (
                     SELECT id, parent_group_id, name, settings, probe_id, 0 AS depth
                     FROM groups WHERE id = $1
                     UNION ALL
                     SELECT g.id, g.parent_group_id, g.name, g.settings, g.probe_id, up.depth + 1
                     FROM groups g JOIN up ON g.id = up.parent_group_id)
                 SELECT id, name, settings, probe_id FROM up ORDER BY depth",
            )
            .bind(start)
            .fetch_all(&mut *tx)
            .await?;
            if rows.is_empty() {
                return Err(Error::not_found("group", start));
            }
            for (id, name, settings, p) in rows {
                path.push(PathNode {
                    node: NodeRef::Group(GroupId(id)),
                    name,
                    settings: settings.0,
                });
                probe = Some(p);
            }
        }
        if let NodeRef::Probe(id) = current {
            probe = Some(id.0);
        }
        if let Some(p) = probe {
            let (name, settings): (String, Json<NodeSettings>) =
                sqlx::query_as("SELECT name, settings FROM probes WHERE id = $1")
                    .bind(p)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| Error::not_found("probe", p))?;
            path.push(PathNode {
                node: NodeRef::Probe(ProbeId(p)),
                name,
                settings: settings.0,
            });
        }
        tx.commit().await?;
        Ok(path)
    }

    // Dependencies ----------------------------------------------------------------------------

    /// Record that `dependent` is suppressed while `health_check` is down. Adding the same pair
    /// twice is a `Conflict`. Cycles are the engine's to reject.
    pub async fn add_dependency(
        &self,
        dependent: Dependent,
        health_check: SensorId,
    ) -> Result<Dependency> {
        let (s, d) = match dependent {
            Dependent::Sensor(s) => (Some(s.0), None),
            Dependent::Device(d) => (None, Some(d.0)),
        };
        if s == Some(health_check.0) {
            return Err(Error::Invalid("a sensor cannot depend on itself".into()));
        }
        let row = sqlx::query_as::<_, DependencyRow>(&format!(
            "INSERT INTO dependencies (id, dependent_sensor_id, dependent_device_id, health_check_sensor_id)
             VALUES ($1, $2, $3, $4) RETURNING {DEPENDENCY_COLS}"
        ))
        .bind(Uuid::now_v7())
        .bind(s)
        .bind(d)
        .bind(health_check.0)
        .fetch_one(self.pool)
        .await
        .map_err(|e| on_unique(e, || "this dependency already exists".into()))
        .map_err(|e| on_foreign_key(e, || "dependent or health check does not exist".into()))?;
        row.try_into()
    }

    pub async fn remove_dependency(&self, id: Uuid) -> Result<()> {
        let n = sqlx::query("DELETE FROM dependencies WHERE id = $1")
            .bind(id)
            .execute(self.pool)
            .await?
            .rows_affected();
        if n == 0 {
            return Err(Error::not_found("dependency", id));
        }
        Ok(())
    }

    // Delete ----------------------------------------------------------------------------------

    /// What deleting `node` would remove, without removing anything.
    pub async fn delete_preview(&self, node: NodeRef) -> Result<DeletePreview> {
        let mut conn = self.pool.acquire().await?;
        let (preview, _) = preview_on(&mut conn, node).await?;
        Ok(preview)
    }

    /// Delete `node` and everything below it, including the scan history of its sensors and
    /// their incidents, in one transaction. Timeline and audit entries are kept.
    pub async fn delete(&self, node: NodeRef, expected_version: i64) -> Result<DeletePreview> {
        let (table, entity, id) = node_table(node);
        let mut tx = self.pool.begin().await?;
        let locked: Option<i64> = sqlx::query_scalar(&format!(
            "SELECT version FROM {table} WHERE id = $1 FOR UPDATE"
        ))
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        match locked {
            None => return Err(Error::not_found(entity, id)),
            Some(v) if v != expected_version => {
                return Err(Error::VersionConflict {
                    entity,
                    id: id.to_string(),
                    expected: expected_version,
                });
            }
            Some(_) => {}
        }
        let (preview, sensors) = preview_on(&mut tx, node).await?;
        crate::metrics::rollup::delete_sensors_on(&mut tx, &sensors).await?;
        sqlx::query(&format!("DELETE FROM {table} WHERE id = $1"))
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(preview)
    }

    async fn missing_or_conflict(
        &self,
        table: &str,
        entity: &'static str,
        id: Uuid,
        expected: i64,
    ) -> Error {
        let exists = sqlx::query_scalar::<_, bool>(&format!(
            "SELECT EXISTS (SELECT 1 FROM {table} WHERE id = $1)"
        ))
        .bind(id)
        .fetch_one(self.pool)
        .await;
        match exists {
            Ok(true) => Error::VersionConflict {
                entity,
                id: id.to_string(),
                expected,
            },
            Ok(false) => Error::not_found(entity, id),
            Err(e) => Error::Database(e),
        }
    }

    /// Apply one discovered device in a single transaction: reuse the device with this address
    /// on the probe or create it, add the proposed sensors that are missing (by discovery key;
    /// existing ones are left untouched), set the master check and the working credentials
    /// where the device has none, and give the target group a notification rule if it has
    /// none. Nothing is ever deleted. Either all of it happens or none of it.
    pub async fn apply_discovered(&self, d: &DiscoveredDevice) -> Result<AppliedDiscovery> {
        let mut tx = self.pool.begin().await?;
        // The same lock every tree change takes, so concurrent applies of one address cannot
        // both create the device.
        sqlx::query("SELECT revision FROM config_revision FOR UPDATE")
            .execute(&mut *tx)
            .await?;
        let (probe_id, group_id) = resolve_parent(&mut tx, d.device.parent).await?;
        let existing = sqlx::query_as::<_, DeviceRow>(&discovery_device_sql())
            .bind(probe_id)
            .bind(inet(d.device.address))
            .fetch_optional(&mut *tx)
            .await?;
        if let Reuse::Exactly(expected) = d.reuse
            && existing.as_ref().map(|r| DeviceId(r.id)) != expected
        {
            return Err(Error::Conflict(format!(
                "the devices at {} changed while discovery was being applied; preview and apply again",
                d.device.address
            )));
        }
        let (device, device_created): (Device, bool) = match existing {
            Some(row) => (row.into(), false),
            None => {
                let n = &d.device;
                let row = sqlx::query_as::<_, DeviceRow>(&format!(
                    "INSERT INTO devices (id, probe_id, group_id, name, address, hostname, protocol,
                                          template_id, template_version, settings, position,
                                          windows_transport)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
                     RETURNING {DEVICE_COLS}"
                ))
                .bind(n.id.0)
                .bind(probe_id)
                .bind(group_id)
                .bind(&n.name)
                .bind(inet(n.address))
                .bind(&n.hostname)
                .bind(&n.protocol)
                .bind(&n.template_id)
                .bind(&n.template_version)
                .bind(json(&n.settings)?)
                .bind(n.position)
                .bind(n.windows_transport.as_str())
                .fetch_one(&mut *tx)
                .await?;
                (row.into(), true)
            }
        };
        let mut created = Vec::new();
        let mut existing_ids = Vec::new();
        let mut master = None;
        for s in &d.sensors {
            let Some(key) = &s.discovery_key else {
                return Err(Error::Invalid(
                    "a discovered sensor needs a discovery key".into(),
                ));
            };
            let row = sqlx::query_as::<_, SensorRow>(&format!(
                "INSERT INTO sensors (id, device_id, kind, name, params, template_id, template_version,
                                      discovery_key, channel_limits, channel_anomaly, enabled, settings, position)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
                 ON CONFLICT (device_id, discovery_key) DO NOTHING RETURNING {SENSOR_COLS}"
            ))
            .bind(s.id.0)
            .bind(device.id.0)
            .bind(&s.kind)
            .bind(&s.name)
            .bind(&s.params)
            .bind(&s.template_id)
            .bind(&s.template_version)
            .bind(key)
            .bind(json(&s.channel_limits)?)
        .bind(json(&s.channel_anomaly)?)
            .bind(s.enabled)
            .bind(json(&s.settings)?)
            .bind(s.position)
            .fetch_optional(&mut *tx)
            .await?;
            let id = match row {
                Some(r) => {
                    created.push(SensorId(r.id));
                    SensorId(r.id)
                }
                None => {
                    let id: Uuid = sqlx::query_scalar(
                        "SELECT id FROM sensors WHERE device_id = $1 AND discovery_key = $2",
                    )
                    .bind(device.id.0)
                    .bind(key)
                    .fetch_one(&mut *tx)
                    .await?;
                    existing_ids.push(SensorId(id));
                    SensorId(id)
                }
            };
            if d.master_key.as_deref() == Some(key.as_str()) {
                master = Some(id);
            }
        }
        // A master check that depends on something itself could make a dependency cycle; such
        // a device is left for the operator to decide.
        let master_set = match master {
            Some(m) if device.master_sensor_id.is_none() => {
                sqlx::query(
                    "UPDATE devices SET master_sensor_id = $2, version = version + 1, updated_at = now()
                     WHERE id = $1 AND master_sensor_id IS NULL
                       AND NOT EXISTS (SELECT 1 FROM dependencies WHERE dependent_sensor_id = $2)",
                )
                .bind(device.id.0)
                .bind(m.0)
                .execute(&mut *tx)
                .await?
                .rows_affected()
                    == 1
            }
            _ => false,
        };
        let mut settings = device.settings.clone();
        let mut credentials_set = false;
        if settings.snmp_credential.is_none() && d.snmp_credential.is_some() {
            settings.snmp_credential = d.snmp_credential;
            credentials_set = true;
        }
        if settings.ssh_credential.is_none() && d.ssh_credential.is_some() {
            settings.ssh_credential = d.ssh_credential;
            credentials_set = true;
        }
        if settings.windows_credential.is_none() && d.windows_credential.is_some() {
            settings.windows_credential = d.windows_credential;
            credentials_set = true;
        }
        if settings.vsphere_credential.is_none() && d.vsphere_credential.is_some() {
            settings.vsphere_credential = d.vsphere_credential;
            credentials_set = true;
        }
        if settings.tls_client_credential.is_none() && d.tls_client_credential.is_some() {
            settings.tls_client_credential = d.tls_client_credential;
            credentials_set = true;
        }
        if settings.secret_credential.is_none() && d.secret_credential.is_some() {
            settings.secret_credential = d.secret_credential;
            credentials_set = true;
        }
        if settings.kubernetes_credential.is_none() && d.kubernetes_credential.is_some() {
            settings.kubernetes_credential = d.kubernetes_credential;
            credentials_set = true;
        }
        if credentials_set {
            sqlx::query(
                "UPDATE devices SET settings = $2, version = version + 1, updated_at = now()
                 WHERE id = $1",
            )
            .bind(device.id.0)
            .bind(json(&settings)?)
            .execute(&mut *tx)
            .await?;
        }
        let mut notify_rule_set = false;
        if let Some(dest) = d.notify_destination {
            // Devices placed directly under the probe inherit from the probe.
            let (table, id) = match d.device.parent {
                ParentRef::Group(g) => ("groups", g.0),
                ParentRef::Probe(p) => ("probes", p.0),
            };
            let current: Option<Json<NodeSettings>> = sqlx::query_scalar(&format!(
                "SELECT settings FROM {table} WHERE id = $1 FOR UPDATE"
            ))
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some(Json(mut gs)) = current
                && gs.notify.is_none()
            {
                gs.notify = Some(vec![probeward_model::NotifyRule {
                    destination: dest,
                    on_warning: false,
                    schedule: None,
                }]);
                sqlx::query(&format!(
                    "UPDATE {table} SET settings = $2, version = version + 1, updated_at = now()
                     WHERE id = $1"
                ))
                .bind(id)
                .bind(json(&gs)?)
                .execute(&mut *tx)
                .await?;
                notify_rule_set = true;
            }
        }
        tx.commit().await?;
        Ok(AppliedDiscovery {
            device_id: device.id,
            device_created,
            sensors_created: created,
            sensors_existing: existing_ids,
            master_set,
            credentials_set,
            notify_rule_set,
        })
    }
}

fn discovery_device_sql() -> String {
    format!(
        "SELECT {DEVICE_COLS} FROM devices WHERE probe_id = $1 AND address = $2
         ORDER BY created_at, id LIMIT 1"
    )
}

/// Which existing device an apply from discovery may merge into.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Reuse {
    /// Whichever device has the address on the probe, as [`TreeRepo::discovery_device`] finds it.
    #[default]
    Any,
    /// Only this device, or none (create one). Anything else under the lock is a conflict, so an
    /// access decision the caller made about the device still holds when the change is written.
    Exactly(Option<DeviceId>),
}

/// One device to apply from discovery; see [`TreeRepo::apply_discovered`].
#[derive(Clone, Debug, PartialEq)]
pub struct DiscoveredDevice {
    /// Used when no device with the address exists on the parent's probe yet.
    pub device: NewDevice,
    /// Every sensor needs a discovery key; `device_id` is ignored.
    pub sensors: Vec<NewSensor>,
    /// Discovery key of the sensor to make the master check if the device has none.
    pub master_key: Option<String>,
    pub snmp_credential: Option<probeward_model::CredentialId>,
    pub ssh_credential: Option<probeward_model::CredentialId>,
    pub windows_credential: Option<probeward_model::CredentialId>,
    pub vsphere_credential: Option<probeward_model::CredentialId>,
    /// The `tls_client` credential that the Docker daemon accepted.
    pub tls_client_credential: Option<probeward_model::CredentialId>,
    /// The API token that Proxmox accepted, stored as the device's secret credential.
    pub secret_credential: Option<probeward_model::CredentialId>,
    /// The service account token that could read a Kubernetes cluster.
    pub kubernetes_credential: Option<probeward_model::CredentialId>,
    /// Becomes the notification rule of the target group (or of the probe, without one) if it has none.
    pub notify_destination: Option<probeward_model::DestinationId>,
    pub reuse: Reuse,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppliedDiscovery {
    pub device_id: DeviceId,
    pub device_created: bool,
    pub sensors_created: Vec<SensorId>,
    pub sensors_existing: Vec<SensorId>,
    pub master_set: bool,
    pub credentials_set: bool,
    pub notify_rule_set: bool,
}

fn node_table(node: NodeRef) -> (&'static str, &'static str, Uuid) {
    match node {
        NodeRef::Probe(id) => ("probes", "probe", id.0),
        NodeRef::Group(id) => ("groups", "group", id.0),
        NodeRef::Device(id) => ("devices", "device", id.0),
        NodeRef::Sensor(id) => ("sensors", "sensor", id.0),
    }
}

/// Resolve a parent to `(probe_id, group_id)`, checking it exists.
async fn resolve_parent(
    conn: &mut PgConnection,
    parent: ParentRef,
) -> Result<(Uuid, Option<Uuid>)> {
    match parent {
        ParentRef::Probe(p) => {
            let exists: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM probes WHERE id = $1)")
                    .bind(p.0)
                    .fetch_one(&mut *conn)
                    .await?;
            if !exists {
                return Err(Error::not_found("probe", p));
            }
            Ok((p.0, None))
        }
        ParentRef::Group(g) => {
            let probe: Option<Uuid> =
                sqlx::query_scalar("SELECT probe_id FROM groups WHERE id = $1")
                    .bind(g.0)
                    .fetch_optional(&mut *conn)
                    .await?;
            let probe = probe.ok_or_else(|| Error::not_found("group", g))?;
            Ok((probe, Some(g.0)))
        }
    }
}

/// Counts for a delete, plus the ids of the sensors it would remove.
async fn preview_on(conn: &mut PgConnection, node: NodeRef) -> Result<(DeletePreview, Vec<Uuid>)> {
    let (groups, devices, sensors): (Vec<Uuid>, Vec<Uuid>, Vec<Uuid>) = match node {
        NodeRef::Probe(p) => {
            let groups = sqlx::query_scalar("SELECT id FROM groups WHERE probe_id = $1")
                .bind(p.0)
                .fetch_all(&mut *conn)
                .await?;
            let devices = sqlx::query_scalar("SELECT id FROM devices WHERE probe_id = $1")
                .bind(p.0)
                .fetch_all(&mut *conn)
                .await?;
            (groups, devices, Vec::new())
        }
        NodeRef::Group(g) => {
            let groups: Vec<Uuid> = sqlx::query_scalar(
                "WITH RECURSIVE sub AS (
                     SELECT id FROM groups WHERE id = $1
                     UNION ALL
                     SELECT c.id FROM groups c JOIN sub ON c.parent_group_id = sub.id)
                 SELECT id FROM sub",
            )
            .bind(g.0)
            .fetch_all(&mut *conn)
            .await?;
            let devices = sqlx::query_scalar("SELECT id FROM devices WHERE group_id = ANY($1)")
                .bind(&groups)
                .fetch_all(&mut *conn)
                .await?;
            (groups, devices, Vec::new())
        }
        NodeRef::Device(d) => (Vec::new(), vec![d.0], Vec::new()),
        NodeRef::Sensor(s) => (Vec::new(), Vec::new(), vec![s.0]),
    };
    let sensors: Vec<Uuid> = if devices.is_empty() {
        sensors
    } else {
        sqlx::query_scalar("SELECT id FROM sensors WHERE device_id = ANY($1)")
            .bind(&devices)
            .fetch_all(&mut *conn)
            .await?
    };
    let dependencies: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM dependencies
         WHERE dependent_sensor_id = ANY($1) OR health_check_sensor_id = ANY($1)
            OR dependent_device_id = ANY($2)",
    )
    .bind(&sensors)
    .bind(&devices)
    .fetch_one(&mut *conn)
    .await?;
    let probe = match node {
        NodeRef::Probe(p) => Some(p.0),
        _ => None,
    };
    let incidents: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM incidents WHERE sensor_id = ANY($1) OR probe_id = $2",
    )
    .bind(&sensors)
    .bind(probe)
    .fetch_one(&mut *conn)
    .await?;
    let scans: i64 = sqlx::query_scalar("SELECT count(*) FROM scans WHERE sensor_id = ANY($1)")
        .bind(&sensors)
        .fetch_one(&mut *conn)
        .await?;
    let preview = DeletePreview {
        groups: groups.len() as i64,
        devices: devices.len() as i64,
        sensors: sensors.len() as i64,
        dependencies,
        incidents,
        scans,
    };
    Ok((preview, sensors))
}
