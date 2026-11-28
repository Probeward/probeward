use probeward_model::{DeviceId, GroupId, ProbeId, SensorId, Timestamp, UserId};
use uuid::Uuid;

/// One page of results in keyset order, with the cursor for the next page if there may be one.
#[derive(Clone, Debug, PartialEq)]
pub struct Page<T, C> {
    pub items: Vec<T>,
    pub next: Option<C>,
}

impl<T, C> Page<T, C> {
    pub(crate) fn from_overfetch(
        mut items: Vec<T>,
        limit: usize,
        cursor_of: impl Fn(&T) -> C,
    ) -> Self {
        let next = if items.len() > limit {
            items.truncate(limit);
            items.last().map(cursor_of)
        } else {
            None
        };
        Page { items, next }
    }
}

/// Position in an append-only log (timeline, audit). Entries are ordered newest first by
/// `(at, id)`; `id` breaks ties between entries with the same timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogCursor {
    pub at: Timestamp,
    pub id: i64,
}

/// Who did something.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Actor {
    System,
    /// A user, with the username at the time so the record still reads well after a rename.
    User {
        id: UserId,
        name: String,
    },
}

impl Actor {
    pub(crate) fn columns(&self) -> (Option<Uuid>, Option<String>) {
        match self {
            Actor::System => (None, None),
            Actor::User { id, name } => (Some(id.0), Some(name.clone())),
        }
    }

    pub(crate) fn from_columns(id: Option<Uuid>, name: Option<String>) -> Actor {
        match id {
            Some(id) => Actor::User {
                id: UserId(id),
                name: name.unwrap_or_default(),
            },
            None => Actor::System,
        }
    }
}

/// A part of the tree used to filter lists (alarms, timeline). `All` is the whole tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    All,
    Probe(ProbeId),
    Group(GroupId),
    Device(DeviceId),
    Sensor(SensorId),
}

impl Scope {
    /// `(kind, id)` parameters for the shared scope filter SQL.
    pub(crate) fn params(&self) -> (&'static str, Option<Uuid>) {
        match self {
            Scope::All => ("all", None),
            Scope::Probe(id) => ("probe", Some(id.0)),
            Scope::Group(id) => ("group", Some(id.0)),
            Scope::Device(id) => ("device", Some(id.0)),
            Scope::Sensor(id) => ("sensor", Some(id.0)),
        }
    }
}

/// What a caller may see, for filtering rows that hang on a probe, device or sensor. The most
/// specific column decides: a row with a sensor is visible when the sensor is, one with only a
/// device when the device is, one with only a probe when the probe is, and one with none of them
/// only to callers who see everything.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Visible {
    pub all: bool,
    pub probes: Vec<Uuid>,
    pub devices: Vec<Uuid>,
    pub sensors: Vec<Uuid>,
}

impl Visible {
    pub fn everything() -> Visible {
        Visible {
            all: true,
            ..Visible::default()
        }
    }
}

/// The [`Visible`] predicate over a row with `probe_id`, `device_id` and `sensor_id` columns.
/// `p` is the number of the first of four parameters: all, probes, devices, sensors.
pub(crate) fn visible_predicate(alias: &str, p: usize) -> String {
    let (all, probes, devices, sensors) = (p, p + 1, p + 2, p + 3);
    format!(
        "(${all}::bool
          OR {alias}.sensor_id = ANY(${sensors}::uuid[])
          OR ({alias}.sensor_id IS NULL AND {alias}.device_id = ANY(${devices}::uuid[]))
          OR ({alias}.sensor_id IS NULL AND {alias}.device_id IS NULL
              AND {alias}.probe_id = ANY(${probes}::uuid[])))"
    )
}

/// A recursive CTE named `scope_groups` holding the group given by `$kind_param = 'group'` and
/// all groups below it. Empty for other scopes.
pub(crate) fn scope_groups_cte(kind_param: &str, id_param: &str) -> String {
    format!(
        "scope_groups AS (
            SELECT id FROM groups WHERE {kind_param} = 'group' AND id = {id_param}
            UNION ALL
            SELECT g.id FROM groups g JOIN scope_groups s ON g.parent_group_id = s.id
        )"
    )
}

/// The scope predicate over a row with `probe_id`, `device_id` and `sensor_id` columns,
/// prefixed by `alias`. Requires the `scope_groups` CTE.
pub(crate) fn scope_predicate(alias: &str, kind_param: &str, id_param: &str) -> String {
    format!(
        "({kind_param} = 'all'
          OR ({kind_param} = 'probe' AND {alias}.probe_id = {id_param})
          OR ({kind_param} = 'device' AND {alias}.device_id = {id_param})
          OR ({kind_param} = 'sensor' AND {alias}.sensor_id = {id_param})
          OR ({kind_param} = 'group' AND {alias}.device_id IN (
                SELECT d.id FROM devices d WHERE d.group_id IN (SELECT id FROM scope_groups))))"
    )
}
