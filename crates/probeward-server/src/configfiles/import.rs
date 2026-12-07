//! Turning a document into the tree it describes, checking it with the API's own rules, and
//! comparing that tree with the current one.
//!
//! [`compute`] is pure: it reads a snapshot of the installation and returns either the problems
//! found in the files or a [`Ready`] plan with the exact changes to write. The caller applies
//! them in one transaction (`apply`), after checking that the plan it shows is the plan it
//! applies.
//!
//! Matching decides what "the same object" means, and with it whether history survives:
//!
//! * An object that carries an `id` is that object, wherever the files now put it and whatever
//!   they now call it. A move or a rename keeps its history.
//! * An object without an `id` (a file written by hand) is matched by name among the children
//!   of the matched parent. An unambiguous match keeps the object and its history; an ambiguous
//!   one is an error.
//! * Anything else is created.
//!
//! An import never deletes by default. With `prune`, the objects below the imported root that
//! the files do not mention are removed, and a removed sensor takes its history with it.

use super::doc::{
    DestinationDoc, DeviceDoc, GroupDoc, Root, ScheduleDoc, ScopeKind, SensorDoc, SensorRef,
    SiteDoc, TimingDoc, WindowDoc,
};
use super::export::{
    self, CredentialInfo, ExportData, SETTINGS_FIELDS, SIGNING_NAME_KEY, Target, Treatment,
};
use super::layout::{FileSet, Problem};
use super::plan::{
    Blocked, Counts, CredentialNeed, HistoryLoss, Plan, PlanOptions, TargetInfo, diff, index,
};
use super::yaml::{Parsed, Pos, Step, YamlLimits};
use crate::api::calendars::{MAX_EXCEPTIONS, MAX_RANGES, MAX_REASON};
use crate::api::destinations::check_with as check_destination;
use crate::api::nodes::{
    SettingsRefs, check_limits, check_name, check_params_with, parse_hostname, settings_errors,
};
use crate::catalog::SensorCatalog;
use crate::dto::LimitsDto;
use crate::engine_config::build_engine_config;
use chrono::{DateTime, Utc};
use probeward_engine::calendar::{validate_schedule, validate_window};
use probeward_engine::{ConfigError, validate_config};
use probeward_model::{
    ChannelKey, CredentialId, DestinationId, DeviceId, GroupId, MaintenanceWindowId, NodeSettings,
    ProbeId, ScheduleId, ScheduleSpec, SensorId, UserId, WeeklyRange, WindowTiming,
    WindowsTransport,
};
use probeward_store::{
    Actor, ConfigChanges, Dependency, Dependent, Destination, DestinationKind, Device, Group,
    MaintenanceWindow, NewAuditEntry, NewDestination, NewMaintenanceWindow, NodeRef, Probe,
    ProbeWrite, Schedule, ScheduleWrite, Sensor, Tree,
};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use uuid::Uuid;

/// The most objects one import may hold, so that a hostile file cannot make the computation
/// unbounded. Far above any real installation.
pub const MAX_OBJECTS: usize = 400_000;
/// The deepest nesting of groups.
pub const MAX_GROUP_DEPTH: usize = 32;

/// Who imports, for the permission rules that hold whatever the route allows.
#[derive(Clone, Debug)]
pub struct Importer {
    pub user: Option<UserId>,
    pub admin: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Remove what is below the imported root and not in the files.
    pub prune: bool,
    /// Ignore every id in the files and create everything as new. For copying a group or a
    /// device, under the same or another parent.
    pub clone: bool,
    /// Where a group or device export goes, instead of where it came from.
    pub under: Option<Under>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Under {
    Id(Uuid),
    /// Names from the site down, for example `["Branch", "Servers"]`.
    Path(Vec<String>),
}

pub struct Input<'a> {
    pub root: &'a Root,
    pub files: &'a FileSet,
    pub options: &'a Options,
    pub importer: &'a Importer,
    pub tree: &'a Tree,
    pub destinations: &'a [Destination],
    pub credentials: &'a [CredentialInfo],
    /// Every Warden playbook, by id and name: a policy in the files names its playbook.
    pub playbooks: &'a [(probeward_model::PlaybookId, String)],
    pub catalog: &'a dyn SensorCatalog,
    pub now: DateTime<Utc>,
    /// Who and from where, for the audit record. Without it no audit entries are built.
    pub audit: Option<AuditContext>,
}

#[derive(Clone, Debug)]
pub struct AuditContext {
    pub actor: Actor,
    pub ip: Option<std::net::IpAddr>,
    pub import_id: Uuid,
    /// `api` or `command line`.
    pub via: String,
}

pub struct Ready {
    pub plan: Plan,
    pub changes: ConfigChanges,
    pub removed_sensors: Vec<SensorId>,
}

pub enum Computed {
    Invalid(Vec<Problem>),
    Ready(Box<Ready>),
}

// Origins and problems -----------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Origin {
    file: String,
    steps: Vec<Step>,
}

impl Origin {
    fn child(&self, doc_file: &str, key: &str, index: usize) -> Origin {
        if !doc_file.is_empty() {
            return Origin {
                file: doc_file.to_owned(),
                steps: Vec::new(),
            };
        }
        let mut steps = self.steps.clone();
        steps.push(Step::Key(key.to_owned()));
        steps.push(Step::Index(index));
        Origin {
            file: self.file.clone(),
            steps,
        }
    }

    fn within(&self, key: &str, index: usize) -> Origin {
        let mut steps = self.steps.clone();
        steps.push(Step::Key(key.to_owned()));
        steps.push(Step::Index(index));
        Origin {
            file: self.file.clone(),
            steps,
        }
    }
}

fn steps_text(steps: &[Step]) -> String {
    let mut s = String::new();
    for st in steps {
        match st {
            Step::Key(k) => {
                if !s.is_empty() {
                    s.push('.');
                }
                s.push_str(k);
            }
            Step::Index(i) => s.push_str(&format!("[{i}]")),
        }
    }
    s
}

/// `settings.notify[1].destination` as steps.
fn field_steps(field: &str) -> Vec<Step> {
    let mut out = Vec::new();
    for part in field.split('.').filter(|p| !p.is_empty()) {
        let (name, mut rest) = match part.find('[') {
            Some(i) => (&part[..i], &part[i..]),
            None => (part, ""),
        };
        if !name.is_empty() {
            out.push(Step::Key(name.to_owned()));
        }
        while let Some(r) = rest.strip_prefix('[') {
            let Some((n, tail)) = r.split_once(']') else {
                break;
            };
            if let Ok(i) = n.parse() {
                out.push(Step::Index(i));
            }
            rest = tail;
        }
    }
    out
}

// Shared tables --------------------------------------------------------------------------------

struct Refs<'a> {
    credentials: &'a HashMap<CredentialId, String>,
    destinations: &'a HashSet<DestinationId>,
    schedules: &'a HashSet<ScheduleId>,
    playbooks: &'a [(probeward_model::PlaybookId, String)],
}

impl SettingsRefs for Refs<'_> {
    fn credential_kind(&self, id: CredentialId) -> Option<String> {
        self.credentials.get(&id).cloned()
    }
    fn destination_exists(&self, id: DestinationId) -> bool {
        self.destinations.contains(&id)
    }
    fn schedule_exists(&self, id: ScheduleId) -> bool {
        self.schedules.contains(&id)
    }
    fn playbook_exists(&self, id: probeward_model::PlaybookId) -> bool {
        self.playbooks.iter().any(|(p, _)| *p == id)
    }
}

#[derive(Default)]
struct Need {
    kind: Option<String>,
    details: Map<String, Value>,
    used_by: Vec<String>,
    total: usize,
}

struct Builder<'a> {
    inp: &'a Input<'a>,
    t: Tree,
    probe_ix: HashMap<Uuid, usize>,
    group_ix: HashMap<Uuid, usize>,
    device_ix: HashMap<Uuid, usize>,
    sensor_ix: HashMap<Uuid, usize>,
    window_ix: HashMap<Uuid, usize>,
    o_groups: HashMap<(ProbeId, Option<GroupId>), Vec<usize>>,
    o_devices: HashMap<(ProbeId, Option<GroupId>), Vec<usize>>,
    o_sensors: HashMap<DeviceId, Vec<usize>>,
    o_windows: HashMap<NodeRef, Vec<usize>>,
    /// Ids that appear in the files; an object without an id never takes one of these by name.
    doc_ids: HashSet<Uuid>,
    claimed: HashSet<Uuid>,
    idmap: HashMap<Uuid, Uuid>,
    region: Option<HashSet<Uuid>>,
    touched: HashSet<String>,
    prune_roots: Vec<NodeRef>,
    deps_wanted: Vec<(Dependent, Vec<SensorRef>, Origin)>,
    masters: Vec<(DeviceId, Option<SensorId>)>,
    problems: Vec<Problem>,
    blocked: Vec<Blocked>,
    needs: BTreeMap<String, (String, Need)>,
    synthetic: HashMap<String, CredentialId>,
    cred_kinds: HashMap<CredentialId, String>,
    cred_by_name: HashMap<String, CredentialId>,
    dest_by_name: HashMap<String, DestinationId>,
    sched_by_name: HashMap<String, ScheduleId>,
    dest_ids: HashSet<DestinationId>,
    sched_ids: HashSet<ScheduleId>,
    destinations: Vec<Destination>,
    new_destinations: Vec<NewDestination>,
    new_schedules: Vec<ScheduleWrite>,
    cache: HashMap<String, Option<Parsed>>,
    objects: usize,
    removed_windows: Vec<MaintenanceWindowId>,
    removed_dependencies: Vec<Uuid>,
    names_sensor: HashMap<Vec<String>, Vec<SensorId>>,
}

fn lower(s: &str) -> String {
    s.to_lowercase()
}

fn fresh() -> Uuid {
    Uuid::now_v7()
}

/// What to do with a doc object: the existing one it is, or a new id for it.
enum Found<T> {
    Existing(T),
    New(Uuid),
}

impl<'a> Builder<'a> {
    fn new(inp: &'a Input<'a>) -> Self {
        let t = inp.tree.clone();
        let mut b = Builder {
            inp,
            probe_ix: t
                .probes
                .iter()
                .enumerate()
                .map(|(i, p)| (p.id.0, i))
                .collect(),
            group_ix: t
                .groups
                .iter()
                .enumerate()
                .map(|(i, g)| (g.id.0, i))
                .collect(),
            device_ix: t
                .devices
                .iter()
                .enumerate()
                .map(|(i, d)| (d.id.0, i))
                .collect(),
            sensor_ix: t
                .sensors
                .iter()
                .enumerate()
                .map(|(i, s)| (s.id.0, i))
                .collect(),
            window_ix: t
                .windows
                .iter()
                .enumerate()
                .map(|(i, w)| (w.id.0, i))
                .collect(),
            o_groups: HashMap::new(),
            o_devices: HashMap::new(),
            o_sensors: HashMap::new(),
            o_windows: HashMap::new(),
            doc_ids: HashSet::new(),
            claimed: HashSet::new(),
            idmap: HashMap::new(),
            region: None,
            touched: HashSet::new(),
            prune_roots: Vec::new(),
            deps_wanted: Vec::new(),
            masters: Vec::new(),
            problems: Vec::new(),
            blocked: Vec::new(),
            needs: BTreeMap::new(),
            synthetic: HashMap::new(),
            cred_kinds: inp
                .credentials
                .iter()
                .map(|c| (c.id, c.kind.clone()))
                .collect(),
            cred_by_name: inp
                .credentials
                .iter()
                .map(|c| (lower(&c.name), c.id))
                .collect(),
            dest_by_name: HashMap::new(),
            sched_by_name: HashMap::new(),
            dest_ids: inp.destinations.iter().map(|d| d.id).collect(),
            sched_ids: t.schedules.iter().map(|s| s.id).collect(),
            destinations: inp.destinations.to_vec(),
            new_destinations: Vec::new(),
            new_schedules: Vec::new(),
            cache: HashMap::new(),
            objects: 0,
            removed_windows: Vec::new(),
            removed_dependencies: Vec::new(),
            names_sensor: HashMap::new(),
            t,
        };
        for (i, g) in b.t.groups.iter().enumerate() {
            b.o_groups
                .entry((g.probe_id, g.parent_group_id))
                .or_default()
                .push(i);
        }
        for (i, d) in b.t.devices.iter().enumerate() {
            b.o_devices
                .entry((d.probe_id, d.group_id))
                .or_default()
                .push(i);
        }
        for (i, s) in b.t.sensors.iter().enumerate() {
            b.o_sensors.entry(s.device_id).or_default().push(i);
        }
        for (i, w) in b.t.windows.iter().enumerate() {
            b.o_windows.entry(w.node).or_default().push(i);
        }
        b
    }

    // Problems ---------------------------------------------------------------------------------

    fn pos(&mut self, o: &Origin, field_steps: &[Step]) -> Option<Pos> {
        if !self.cache.contains_key(&o.file) {
            let parsed = self
                .inp
                .files
                .get(&o.file)
                .and_then(|text| super::yaml::parse(text, &YamlLimits::default()).ok());
            self.cache.insert(o.file.clone(), parsed);
        }
        let parsed = self.cache.get(&o.file)?.as_ref()?;
        let mut steps = o.steps.clone();
        steps.extend_from_slice(field_steps);
        Some(parsed.locate(&steps))
    }

    fn problem(&mut self, o: &Origin, field: &str, message: impl Into<String>) {
        if self.problems.len() >= 200 {
            return;
        }
        let fs = field_steps(field);
        let pos = self.pos(o, &fs);
        let mut all = o.steps.clone();
        all.extend(fs);
        let path = steps_text(&all);
        let message = message.into();
        self.problems.push(match pos {
            Some(p) => Problem::at(o.file.clone(), p, path, message),
            None => Problem {
                file: o.file.clone(),
                line: None,
                column: None,
                path,
                message,
            },
        });
    }

    fn block(&mut self, code: &'static str, message: impl Into<String>) {
        self.blocked.push(Blocked {
            code,
            message: message.into(),
        });
    }

    fn count(&mut self, o: &Origin) -> bool {
        self.objects += 1;
        if self.objects > MAX_OBJECTS {
            if self.objects == MAX_OBJECTS + 1 {
                self.problem(
                    o,
                    "",
                    format!("more than {MAX_OBJECTS} objects in one import"),
                );
            }
            return false;
        }
        true
    }

    // Names of things ----------------------------------------------------------------------------

    fn credential(&mut self, name: &str, used_by: &str) -> CredentialId {
        let key = lower(name.trim());
        let declared = self
            .inp
            .root
            .credentials
            .iter()
            .find(|c| lower(&c.name) == key);
        if let Some(id) = self.cred_by_name.get(&key) {
            return *id;
        }
        let entry = self.needs.entry(key.clone()).or_insert_with(|| {
            (
                name.trim().to_owned(),
                Need {
                    kind: declared.map(|c| c.kind.clone()),
                    details: declared.map(|c| c.details.clone()).unwrap_or_default(),
                    ..Need::default()
                },
            )
        });
        entry.1.total += 1;
        if entry.1.used_by.len() < 20 {
            entry.1.used_by.push(used_by.to_owned());
        }
        let kind = entry.1.kind.clone();
        let n = self.synthetic.len() as u128 + 1;
        let id = *self
            .synthetic
            .entry(key)
            .or_insert(CredentialId(Uuid::from_u128(
                (0x4000 << 64) | (0x8000 << 48) | n,
            )));
        if let Some(k) = kind {
            self.cred_kinds.insert(id, k);
        }
        id
    }

    fn destination_id(&self, name: &str) -> Option<DestinationId> {
        self.dest_by_name.get(&lower(name.trim())).copied()
    }

    fn schedule_id(&self, name: &str) -> Option<ScheduleId> {
        self.sched_by_name.get(&lower(name.trim())).copied()
    }

    // Settings -------------------------------------------------------------------------------------

    fn settings(
        &mut self,
        doc: &Map<String, Value>,
        keep_pause: Option<probeward_model::Pause>,
        o: &Origin,
        what: &str,
    ) -> NodeSettings {
        let mut m = Map::new();
        for (key, value) in doc {
            let treatment = SETTINGS_FIELDS.iter().find(|(k, _)| *k == key).map_or_else(
                || {
                    if key.ends_with("_credential") {
                        Treatment::CredentialName
                    } else {
                        Treatment::Plain
                    }
                },
                |(_, t)| *t,
            );
            let field = format!("settings.{key}");
            match treatment {
                Treatment::NotConfiguration(why) => {
                    self.problem(
                        o,
                        &field,
                        format!("{what}: `{key}` is not part of the files ({why})"),
                    );
                }
                Treatment::CredentialName => match value {
                    Value::String(n) => {
                        let id = self.credential(n, &format!("{what}, {field}"));
                        m.insert(key.clone(), Value::String(id.to_string()));
                    }
                    _ => self.problem(
                        o,
                        &field,
                        format!("{what}: must be the name of a credential"),
                    ),
                },
                Treatment::NotifyRules => {
                    let Value::Array(rules) = value else {
                        self.problem(
                            o,
                            &field,
                            format!("{what}: must be a list of notification rules"),
                        );
                        continue;
                    };
                    let mut out = Vec::new();
                    for (i, rule) in rules.iter().enumerate() {
                        let Value::Object(r) = rule else {
                            self.problem(
                                o,
                                &format!("{field}[{i}]"),
                                format!("{what}: must be a mapping"),
                            );
                            continue;
                        };
                        let mut r = r.clone();
                        if let Some(Value::String(n)) = r.get("destination").cloned() {
                            match self.destination_id(&n) {
                                Some(id) => {
                                    r.insert("destination".into(), Value::String(id.to_string()));
                                }
                                None => self.problem(
                                    o,
                                    &format!("{field}[{i}].destination"),
                                    format!("{what}: there is no destination named `{n}` in the files or in this installation"),
                                ),
                            }
                        }
                        if let Some(Value::String(n)) = r.get("schedule").cloned() {
                            match self.schedule_id(&n) {
                                Some(id) => {
                                    r.insert("schedule".into(), Value::String(id.to_string()));
                                }
                                None => self.problem(
                                    o,
                                    &format!("{field}[{i}].schedule"),
                                    format!("{what}: there is no schedule named `{n}` in the files or in this installation"),
                                ),
                            }
                        }
                        out.push(Value::Object(r));
                    }
                    m.insert(key.clone(), Value::Array(out));
                }
                Treatment::ScheduleChoice => {
                    let rendered = match value {
                        Value::Object(obj) => match obj.get("schedule") {
                            Some(Value::String(n)) => match self.schedule_id(n) {
                                Some(id) => {
                                    let mut x = Map::new();
                                    x.insert("schedule".into(), Value::String(id.to_string()));
                                    Value::Object(x)
                                }
                                None => {
                                    self.problem(
                                        o,
                                        &field,
                                        format!("{what}: there is no schedule named `{n}` in the files or in this installation"),
                                    );
                                    continue;
                                }
                            },
                            _ => value.clone(),
                        },
                        other => other.clone(),
                    };
                    m.insert(key.clone(), rendered);
                }
                Treatment::WardenPolicy => {
                    let mut policy = value.clone();
                    if let Value::Object(obj) = &mut policy
                        && let Some(Value::String(n)) = obj.get("playbook").cloned()
                    {
                        let found = self
                            .inp
                            .playbooks
                            .iter()
                            .find(|(_, name)| lower(name.trim()) == lower(n.trim()));
                        match found {
                            Some((id, _)) => {
                                obj.insert("playbook".into(), Value::String(id.to_string()));
                            }
                            None => {
                                self.problem(
                                    o,
                                    &format!("{field}.playbook"),
                                    format!("{what}: there is no Warden playbook named `{n}` in this installation"),
                                );
                                continue;
                            }
                        }
                    }
                    m.insert(key.clone(), policy);
                }
                Treatment::Plain | Treatment::Elsewhere(_) => {
                    m.insert(key.clone(), value.clone());
                }
            }
        }
        let input = Value::Object(m);
        let parsed: Result<NodeSettings, _> = serde_path_to_error::deserialize(&input);
        let mut s = match parsed {
            Ok(s) => s,
            Err(e) => {
                let p = e.path().to_string();
                self.problem(
                    o,
                    &format!("settings.{p}"),
                    format!("{what}: has the wrong type or value"),
                );
                return NodeSettings::default();
            }
        };
        // A key the model dropped is a key it does not know.
        if let (Value::Object(given), Ok(Value::Object(kept))) = (&input, serde_json::to_value(&s))
        {
            for k in given.keys() {
                if !kept.contains_key(k) && !given[k].is_null() {
                    self.problem(
                        o,
                        &format!("settings.{k}"),
                        format!("{what}: `{k}` is not a recognised setting"),
                    );
                }
            }
        }
        let refs = Refs {
            credentials: &self.cred_kinds,
            destinations: &self.dest_ids,
            schedules: &self.sched_ids,
            playbooks: self.inp.playbooks,
        };
        for e in settings_errors(&s, &refs) {
            // Credentials that are only missing are reported as a requirement, not twice.
            if e.message.contains("does not exist") && e.field.ends_with("_credential") {
                continue;
            }
            self.problem(o, &e.field, format!("{what}: {}", e.message));
        }
        s.pause = keep_pause;
        s
    }

    // Shared definitions ----------------------------------------------------------------------------

    fn shared(&mut self) {
        let root = self.inp.root;
        let top = Origin {
            file: super::doc::ROOT_FILE.into(),
            steps: Vec::new(),
        };
        // Schedules.
        for s in &self.t.schedules {
            self.sched_by_name.insert(lower(&s.name), s.id);
        }
        let mut doc_names = HashSet::new();
        let mut final_names: HashMap<ScheduleId, String> = self
            .t
            .schedules
            .iter()
            .map(|s| (s.id, s.name.clone()))
            .collect();
        let mut staged: Vec<(Origin, ScheduleId, String, ScheduleSpec, bool)> = Vec::new();
        for (i, d) in root.schedules.iter().enumerate() {
            let o = top.within("schedules", i);
            self.count(&o);
            let Ok(name) = check_name("name", &d.name) else {
                self.problem(&o, "name", "must be 1 to 200 characters");
                continue;
            };
            if !doc_names.insert(lower(&name)) {
                self.problem(&o, "name", format!("two schedules are named `{name}`"));
                continue;
            }
            let spec = self.schedule_spec(d, &o);
            // A schedule is shared, not copied: it is the one with this id, or else this name.
            let existing =
                d.id.and_then(|id| self.t.schedules.iter().find(|s| s.id.0 == id))
                    .or_else(|| {
                        self.t
                            .schedules
                            .iter()
                            .find(|s| lower(&s.name) == lower(&name))
                    });
            let (id, exists) = match existing {
                Some(e) => (e.id, true),
                None => (ScheduleId(d.id.unwrap_or_else(fresh)), false),
            };
            self.sched_by_name.insert(lower(&name), id);
            self.sched_ids.insert(id);
            final_names.insert(id, name.clone());
            self.touched.insert(id.to_string());
            staged.push((o, id, name, spec, exists));
        }
        let mut seen: HashMap<String, ScheduleId> = HashMap::new();
        for (id, n) in &final_names {
            if let Some(other) = seen.insert(lower(n), *id)
                && other != *id
                && let Some((o, ..)) = staged.iter().find(|s| s.1 == *id || s.1 == other)
            {
                let o = o.clone();
                self.problem(
                    &o,
                    "name",
                    format!("another schedule is already named `{n}`"),
                );
            }
        }
        for (_, id, name, spec, exists) in staged {
            let existing = self.t.schedules.iter().find(|s| s.id == id).cloned();
            let same = existing
                .as_ref()
                .is_some_and(|e| e.name == name && e.spec == spec);
            if same {
                continue;
            }
            if !self.inp.importer.admin {
                self.block(
                    "needs_admin",
                    format!("schedule `{name}`: schedules are shared by every node that names them, so only administrators change them"),
                );
            }
            self.new_schedules.push(ScheduleWrite {
                id,
                name: name.clone(),
                spec: spec.clone(),
            });
            let sched = Schedule {
                id,
                name,
                spec,
                created_at: self.inp.now,
                updated_at: self.inp.now,
                version: existing.as_ref().map_or(1, |e| e.version),
            };
            match self.t.schedules.iter().position(|s| s.id == id) {
                Some(i) => self.t.schedules[i] = sched,
                None if !exists => self.t.schedules.push(sched),
                None => {}
            }
        }
        // Destinations.
        for d in &self.destinations {
            self.dest_by_name.entry(lower(&d.name)).or_insert(d.id);
        }
        let mut doc_names = HashSet::new();
        for (i, d) in root.destinations.iter().enumerate() {
            let o = top.within("destinations", i);
            self.count(&o);
            self.destination(d, &o, &mut doc_names);
        }
        let mut seen = HashSet::new();
        for d in &self.destinations {
            if !seen.insert(lower(&d.name)) {
                self.problems.push(Problem::new(
                    super::doc::ROOT_FILE,
                    format!("two destinations would be named `{}`", d.name),
                ));
            }
        }
    }

    fn schedule_spec(&mut self, d: &ScheduleDoc, o: &Origin) -> ScheduleSpec {
        if d.ranges.len() > MAX_RANGES {
            self.problem(o, "ranges", format!("may hold at most {MAX_RANGES} ranges"));
        }
        if d.exceptions.len() > MAX_EXCEPTIONS {
            self.problem(
                o,
                "exceptions",
                format!("may hold at most {MAX_EXCEPTIONS} dates"),
            );
        }
        let mut ranges = Vec::new();
        for (i, r) in d.ranges.iter().enumerate() {
            if r.days.is_empty() {
                self.problem(
                    o,
                    &format!("ranges[{i}].days"),
                    "pick at least one day of the week",
                );
            }
            let mut days = r.days.clone();
            days.sort();
            days.dedup();
            ranges.push(WeeklyRange {
                days,
                start: r.start,
                end: r.end,
            });
        }
        let mut exceptions = d.exceptions.clone();
        exceptions.sort();
        exceptions.dedup();
        let spec = ScheduleSpec {
            time_zone: d.time_zone.trim().to_owned(),
            ranges,
            exceptions,
        };
        if let Err(e) = validate_schedule(&spec) {
            self.problem(o, "", format!("schedule `{}`: {e}", d.name));
        }
        spec
    }

    fn destination(&mut self, d: &DestinationDoc, o: &Origin, doc_names: &mut HashSet<String>) {
        let Ok(name) = check_name("name", &d.name) else {
            self.problem(o, "name", "must be 1 to 200 characters");
            return;
        };
        if !doc_names.insert(lower(&name)) {
            self.problem(o, "name", format!("two destinations are named `{name}`"));
            return;
        }
        let kind = match d.kind.as_str() {
            "email" => DestinationKind::Email,
            "webhook" => DestinationKind::Webhook,
            "discord" => DestinationKind::Discord,
            "telegram" => DestinationKind::Telegram,
            "slack" => DestinationKind::Slack,
            "teams" => DestinationKind::Teams,
            _ => {
                self.problem(
                    o,
                    "kind",
                    "must be email, webhook, discord, telegram, slack or teams",
                );
                return;
            }
        };
        let used = format!("destination `{name}`");
        let credential = d.credential.as_ref().map(|c| self.credential(c, &used));
        let mut config = d.config.clone();
        if config.contains_key(crate::notify::SIGNING_CREDENTIAL_KEY) {
            self.problem(
                o,
                &format!("config.{}", crate::notify::SIGNING_CREDENTIAL_KEY),
                format!("{used}: name the signing credential with `{SIGNING_NAME_KEY}`, not by id"),
            );
            return;
        }
        match config.remove(SIGNING_NAME_KEY) {
            Some(Value::String(n)) => {
                let id = self.credential(&n, &used);
                config.insert(
                    crate::notify::SIGNING_CREDENTIAL_KEY.into(),
                    Value::String(id.to_string()),
                );
            }
            Some(_) => self.problem(
                o,
                &format!("config.{SIGNING_NAME_KEY}"),
                format!("{used}: must be the name of a credential"),
            ),
            None => {}
        }
        let kinds = &self.cred_kinds;
        let checked = check_destination(kind, Value::Object(config), credential, &|id| {
            kinds.get(&id).cloned()
        });
        let config = match checked {
            Ok(c) => c,
            Err(errors) => {
                for e in errors {
                    if e.message.contains("does not exist") {
                        continue;
                    }
                    self.problem(o, &e.field, format!("{used}: {}", e.message));
                }
                return;
            }
        };
        let existing =
            d.id.and_then(|id| self.destinations.iter().find(|x| x.id.0 == id))
                .or_else(|| {
                    self.destinations
                        .iter()
                        .find(|x| lower(&x.name) == lower(&name))
                })
                .cloned();
        let id = existing
            .as_ref()
            .map_or_else(|| DestinationId(d.id.unwrap_or_else(fresh)), |e| e.id);
        self.dest_by_name.insert(lower(&name), id);
        self.dest_ids.insert(id);
        self.touched.insert(id.to_string());
        let new = Destination {
            id,
            name: name.clone(),
            kind,
            config: config.clone(),
            credential_id: credential,
            enabled: d.enabled,
            created_at: existing.as_ref().map_or(self.inp.now, |e| e.created_at),
            updated_at: self.inp.now,
            version: existing.as_ref().map_or(1, |e| e.version),
        };
        let same = existing.as_ref().is_some_and(|e| {
            e.name == new.name
                && e.kind == new.kind
                && e.config == new.config
                && e.credential_id == new.credential_id
                && e.enabled == new.enabled
        });
        match self.destinations.iter().position(|x| x.id == id) {
            Some(i) => self.destinations[i] = new,
            None => self.destinations.push(new),
        }
        if same {
            return;
        }
        if !self.inp.importer.admin {
            self.block(
                "needs_admin",
                format!("{used}: only administrators change notification destinations"),
            );
        }
        self.new_destinations.push(NewDestination {
            id,
            name,
            kind,
            config,
            credential_id: credential,
            enabled: d.enabled,
        });
    }

    // Walking the document -----------------------------------------------------------------------

    fn collect_ids(&mut self) {
        let root = self.inp.root;
        let mut seen: HashSet<Uuid> = HashSet::new();
        let mut dup: Vec<Uuid> = Vec::new();
        let mut take = |id: Option<Uuid>| {
            if let Some(id) = id
                && !seen.insert(id)
            {
                dup.push(id);
            }
        };
        fn dev(d: &DeviceDoc, take: &mut impl FnMut(Option<Uuid>)) {
            take(d.id);
            d.maintenance_windows.iter().for_each(|w| take(w.id));
            for s in &d.sensors {
                take(s.id);
                s.maintenance_windows.iter().for_each(|w| take(w.id));
            }
        }
        fn grp(g: &GroupDoc, take: &mut impl FnMut(Option<Uuid>)) {
            take(g.id);
            g.maintenance_windows.iter().for_each(|w| take(w.id));
            g.groups.iter().for_each(|c| grp(c, take));
            g.devices.iter().for_each(|d| dev(d, take));
        }
        for s in &root.sites {
            take(s.id);
            s.maintenance_windows.iter().for_each(|w| take(w.id));
            s.groups.iter().for_each(|g| grp(g, &mut take));
            s.devices.iter().for_each(|d| dev(d, &mut take));
        }
        root.groups.iter().for_each(|g| grp(g, &mut take));
        root.devices.iter().for_each(|d| dev(d, &mut take));
        if !self.inp.options.clone {
            self.doc_ids = seen;
            for id in dup {
                self.problems.push(Problem::new(
                    super::doc::ROOT_FILE,
                    format!("the id {id} is used by more than one object in the files; every object needs its own id (or none)"),
                ));
            }
        }
    }

    fn in_region(&self, id: Uuid) -> bool {
        self.region.as_ref().is_none_or(|r| r.contains(&id))
    }

    fn outside(&mut self, o: &Origin, what: &str, id: Uuid) {
        self.problem(
            o,
            "id",
            format!(
                "{what} (id {id}) exists in this installation outside the part of the tree these files cover; import the whole tree to move it, or use clone to copy it"
            ),
        );
    }

    fn subtree(&self, node: NodeRef) -> HashSet<Uuid> {
        let mut out = HashSet::new();
        let mut groups: Vec<GroupId> = Vec::new();
        let mut devices: Vec<DeviceId> = Vec::new();
        match node {
            NodeRef::Probe(p) => {
                out.insert(p.0);
                groups.extend(
                    self.inp
                        .tree
                        .groups
                        .iter()
                        .filter(|g| g.probe_id == p)
                        .map(|g| g.id),
                );
                devices.extend(
                    self.inp
                        .tree
                        .devices
                        .iter()
                        .filter(|d| d.probe_id == p)
                        .map(|d| d.id),
                );
            }
            NodeRef::Group(g) => {
                let mut stack = vec![g];
                while let Some(x) = stack.pop() {
                    groups.push(x);
                    stack.extend(
                        self.inp
                            .tree
                            .groups
                            .iter()
                            .filter(|c| c.parent_group_id == Some(x))
                            .map(|c| c.id),
                    );
                }
                let set: HashSet<GroupId> = groups.iter().copied().collect();
                devices.extend(
                    self.inp
                        .tree
                        .devices
                        .iter()
                        .filter(|d| d.group_id.is_some_and(|g| set.contains(&g)))
                        .map(|d| d.id),
                );
            }
            NodeRef::Device(d) => devices.push(d),
            NodeRef::Sensor(s) => {
                out.insert(s.0);
            }
        }
        let dset: HashSet<DeviceId> = devices.iter().copied().collect();
        out.extend(groups.iter().map(|g| g.0));
        out.extend(devices.iter().map(|d| d.0));
        out.extend(
            self.inp
                .tree
                .sensors
                .iter()
                .filter(|s| dset.contains(&s.device_id))
                .map(|s| s.id.0),
        );
        // Windows hang on any node of the set.
        let sensors: HashSet<Uuid> = out.clone();
        for w in &self.inp.tree.windows {
            let n = match w.node {
                NodeRef::Probe(p) => p.0,
                NodeRef::Group(g) => g.0,
                NodeRef::Device(d) => d.0,
                NodeRef::Sensor(s) => s.0,
            };
            if sensors.contains(&n) {
                out.insert(w.id.0);
            }
        }
        out
    }

    fn match_site(&mut self, d: &SiteDoc, o: &Origin) -> Found<usize> {
        let opts = self.inp.options;
        if d.local && opts.clone {
            self.problem(o, "local", "the local site cannot be cloned");
        }
        if !opts.clone {
            if d.local {
                if let Some(i) = self.t.probes.iter().position(|p| p.is_local) {
                    if self.claimed.insert(self.t.probes[i].id.0) {
                        return Found::Existing(i);
                    }
                    self.problem(o, "local", "more than one site is marked local");
                }
                return Found::New(fresh());
            }
            if let Some(id) = d.id {
                if let Some(&i) = self.probe_ix.get(&id) {
                    if self.claimed.insert(id) {
                        return Found::Existing(i);
                    }
                    self.problem(o, "id", "this site appears twice in the files");
                }
                return Found::New(id);
            }
            let names: Vec<usize> = self
                .t
                .probes
                .iter()
                .enumerate()
                .filter(|(_, p)| {
                    p.name == d.name.trim()
                        && !self.claimed.contains(&p.id.0)
                        && !self.doc_ids.contains(&p.id.0)
                })
                .map(|(i, _)| i)
                .collect();
            match names.as_slice() {
                [i] => {
                    self.claimed.insert(self.t.probes[*i].id.0);
                    return Found::Existing(*i);
                }
                [] => {}
                _ => self.problem(
                    o,
                    "name",
                    format!(
                        "more than one site is named `{}`; add the id of the one meant",
                        d.name
                    ),
                ),
            }
        }
        Found::New(fresh())
    }

    fn windows(&mut self, node: NodeRef, docs: &[WindowDoc], o: &Origin, node_name: &str) {
        let existing: Vec<usize> = self.o_windows.get(&node).cloned().unwrap_or_default();
        let mut matched: HashSet<Uuid> = HashSet::new();
        for (i, w) in docs.iter().enumerate() {
            let wo = o.within("maintenance_windows", i);
            self.count(&wo);
            let what = format!("maintenance window `{}` of {node_name}", w.name);
            let name = match check_name("name", &w.name) {
                Ok(n) => n,
                Err(_) => {
                    self.problem(&wo, "name", format!("{what}: must be 1 to 200 characters"));
                    continue;
                }
            };
            let reason = w.reason.trim().to_owned();
            if reason.is_empty() || reason.chars().count() > MAX_REASON {
                self.problem(
                    &wo,
                    "reason",
                    format!("{what}: a reason of 1 to {MAX_REASON} characters is required"),
                );
            }
            let timing = match &w.timing {
                TimingDoc::Once { .. } => {
                    self.problem(
                        &wo,
                        "timing.type",
                        format!("{what}: one-off windows are operational state and are not part of the files; use a recurring window or the API"),
                    );
                    continue;
                }
                TimingDoc::Weekly {
                    time_zone,
                    days,
                    start,
                    duration_minutes,
                } => {
                    let mut days = days.clone();
                    days.sort();
                    days.dedup();
                    WindowTiming::Weekly {
                        time_zone: time_zone.trim().to_owned(),
                        days,
                        start: *start,
                        duration_minutes: *duration_minutes,
                    }
                }
                TimingDoc::Monthly {
                    time_zone,
                    day,
                    start,
                    duration_minutes,
                } => WindowTiming::Monthly {
                    time_zone: time_zone.trim().to_owned(),
                    day: day.into(),
                    start: *start,
                    duration_minutes: *duration_minutes,
                },
            };
            if let Err(e) = validate_window(&timing) {
                self.problem(&wo, "timing", format!("{what}: {e}"));
                continue;
            }
            // Match: by id anywhere in the region, else by name on this node.
            let by_id = if self.inp.options.clone {
                None
            } else {
                w.id.and_then(|id| self.window_ix.get(&id).copied())
            };
            let found = match by_id {
                Some(ix) => {
                    let id = self.t.windows[ix].id.0;
                    if !self.in_region(id) || self.inp.tree.windows.iter().all(|x| x.id.0 != id) {
                        self.outside(&wo, &what, id);
                        continue;
                    }
                    Some(ix)
                }
                None if w.id.is_some() && !self.inp.options.clone => None,
                None if self.inp.options.clone => None,
                None => {
                    let c: Vec<usize> = existing
                        .iter()
                        .copied()
                        .filter(|&ix| {
                            let x = &self.t.windows[ix];
                            x.name == name
                                && !matched.contains(&x.id.0)
                                && !self.doc_ids.contains(&x.id.0)
                        })
                        .collect();
                    match c.as_slice() {
                        [ix] => Some(*ix),
                        [] => None,
                        _ => {
                            self.problem(
                                &wo,
                                "name",
                                format!("{what}: more than one window of that name; add ids"),
                            );
                            continue;
                        }
                    }
                }
            };
            let id = found.map_or_else(
                || {
                    MaintenanceWindowId(if self.inp.options.clone {
                        fresh()
                    } else {
                        w.id.unwrap_or_else(fresh)
                    })
                },
                |ix| self.t.windows[ix].id,
            );
            if !matched.insert(id.0) {
                self.problem(&wo, "id", format!("{what}: appears twice"));
                continue;
            }
            self.touched.insert(id.to_string());
            let old = found.map(|ix| self.t.windows[ix].clone());
            let adjustment = old
                .as_ref()
                .filter(|x| x.timing == timing)
                .and_then(|x| x.adjustment);
            let new = MaintenanceWindow {
                id,
                name,
                reason,
                node,
                timing,
                adjustment,
                stop_polling: w.stop_polling,
                created_by: old
                    .as_ref()
                    .and_then(|x| x.created_by)
                    .or(self.inp.importer.user),
                created_at: old.as_ref().map_or(self.inp.now, |x| x.created_at),
                updated_at: self.inp.now,
                version: old.as_ref().map_or(1, |x| x.version),
            };
            match found {
                Some(ix) => self.t.windows[ix] = new,
                None => {
                    self.window_ix.insert(id.0, self.t.windows.len());
                    self.t.windows.push(new);
                }
            }
        }
        // Without prune the others stay; with it they go, except one-off windows.
        if self.inp.options.prune {
            for ix in existing {
                let x = &self.t.windows[ix];
                if !matched.contains(&x.id.0)
                    && x.timing.is_recurring()
                    && self.inp.tree.windows.iter().any(|y| y.id == x.id)
                {
                    self.removed_windows.push(x.id);
                }
            }
        }
    }

    fn site(&mut self, d: &SiteDoc, o: &Origin) -> Option<(ProbeId, usize)> {
        if !self.count(o) {
            return None;
        }
        let name = match check_name("name", &d.name) {
            Ok(n) => n,
            Err(_) => {
                self.problem(o, "name", "must be 1 to 200 characters");
                return None;
            }
        };
        let what = format!("site `{name}`");
        let found = self.match_site(d, o);
        let (id, existing) = match found {
            Found::Existing(i) => (self.t.probes[i].id, Some(self.t.probes[i].clone())),
            Found::New(id) => (ProbeId(id), None),
        };
        if existing.is_none() && !self.inp.importer.admin {
            self.block(
                "needs_admin",
                format!("{what}: creating a site needs an administrator"),
            );
        }
        let settings = self.settings(
            &d.settings,
            existing.as_ref().and_then(|p| p.settings.pause.clone()),
            o,
            &what,
        );
        let probe = Probe {
            id,
            name,
            is_local: existing.as_ref().is_some_and(|p| p.is_local),
            settings,
            position: d.position,
            created_at: existing.as_ref().map_or(self.inp.now, |p| p.created_at),
            updated_at: self.inp.now,
            version: existing.as_ref().map_or(1, |p| p.version),
        };
        self.touched.insert(if probe.is_local {
            "local".into()
        } else {
            id.to_string()
        });
        let ix = match self.probe_ix.get(&id.0) {
            Some(&ix) => {
                self.t.probes[ix] = probe;
                ix
            }
            None => {
                self.probe_ix.insert(id.0, self.t.probes.len());
                self.t.probes.push(probe);
                self.t.probes.len() - 1
            }
        };
        if existing.is_some() {
            self.prune_roots.push(NodeRef::Probe(id));
        }
        self.windows(NodeRef::Probe(id), &d.maintenance_windows, o, &what);
        Some((id, ix))
    }

    fn group(
        &mut self,
        d: &GroupDoc,
        o: &Origin,
        probe: ProbeId,
        parent: Option<GroupId>,
        depth: usize,
    ) -> Option<(Uuid, bool)> {
        if !self.count(o) {
            return None;
        }
        if depth > MAX_GROUP_DEPTH {
            self.problem(
                o,
                "",
                format!("groups are nested more than {MAX_GROUP_DEPTH} levels deep"),
            );
            return None;
        }
        let name = match check_name("name", &d.name) {
            Ok(n) => n,
            Err(_) => {
                self.problem(o, "name", "must be 1 to 200 characters");
                return None;
            }
        };
        let what = format!("group `{name}`");
        let found = self.match_in(
            d.id,
            &name,
            o,
            &what,
            |b| {
                b.o_groups
                    .get(&(probe, parent))
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|i| (i, b.t.groups[i].id.0, b.t.groups[i].name.clone()))
                    .collect()
            },
            |b, id| b.group_ix.get(&id).copied(),
        );
        let found = found?;
        let (id, existing) = match found {
            Found::Existing(i) => (self.t.groups[i].id, Some(self.t.groups[i].clone())),
            Found::New(id) => (GroupId(id), None),
        };
        self.idmap.insert(d.id.unwrap_or(id.0), id.0);
        let settings = self.settings(
            &d.settings,
            existing.as_ref().and_then(|g| g.settings.pause.clone()),
            o,
            &what,
        );
        let g = Group {
            id,
            probe_id: probe,
            parent_group_id: parent,
            name,
            settings,
            position: d.position,
            created_at: existing.as_ref().map_or(self.inp.now, |g| g.created_at),
            updated_at: self.inp.now,
            version: existing.as_ref().map_or(1, |g| g.version),
        };
        self.touched.insert(id.to_string());
        match self.group_ix.get(&id.0) {
            Some(&ix) => self.t.groups[ix] = g,
            None => {
                self.group_ix.insert(id.0, self.t.groups.len());
                self.t.groups.push(g);
            }
        }
        self.windows(NodeRef::Group(id), &d.maintenance_windows, o, &what);
        for (i, c) in d.groups.iter().enumerate() {
            let co = o.child(&c.file, "groups", i);
            self.group(c, &co, probe, Some(id), depth + 1);
        }
        for (i, dev) in d.devices.iter().enumerate() {
            let co = o.child(&dev.file, "devices", i);
            self.device(dev, &co, probe, Some(id));
        }
        Some((id.0, existing.is_some()))
    }

    /// Find the existing object a doc object is, by id or else by name, or decide it is new.
    fn match_in(
        &mut self,
        doc_id: Option<Uuid>,
        name: &str,
        o: &Origin,
        what: &str,
        candidates: impl Fn(&Self) -> Vec<(usize, Uuid, String)>,
        by_id: impl Fn(&Self, Uuid) -> Option<usize>,
    ) -> Option<Found<usize>> {
        if self.inp.options.clone {
            return Some(Found::New(fresh()));
        }
        if let Some(id) = doc_id {
            return match by_id(self, id) {
                Some(ix) => {
                    if !self.in_region(id) {
                        self.outside(o, what, id);
                        return None;
                    }
                    if !self.claimed.insert(id) {
                        self.problem(o, "id", format!("{what} appears twice in the files"));
                        return None;
                    }
                    Some(Found::Existing(ix))
                }
                None => Some(Found::New(id)),
            };
        }
        let c: Vec<(usize, Uuid)> = candidates(self)
            .into_iter()
            .filter(|(_, id, n)| {
                n == name && !self.claimed.contains(id) && !self.doc_ids.contains(id)
            })
            .map(|(i, id, _)| (i, id))
            .collect();
        match c.as_slice() {
            [(ix, id)] => {
                self.claimed.insert(*id);
                Some(Found::Existing(*ix))
            }
            [] => Some(Found::New(fresh())),
            _ => {
                self.problem(
                    o,
                    "name",
                    format!("more than one existing object matches {what}; add the `id` of the one meant"),
                );
                None
            }
        }
    }

    fn device(
        &mut self,
        d: &DeviceDoc,
        o: &Origin,
        probe: ProbeId,
        group: Option<GroupId>,
    ) -> Option<(Uuid, bool)> {
        if !self.count(o) {
            return None;
        }
        let name = match check_name("name", &d.name) {
            Ok(n) => n,
            Err(_) => {
                self.problem(o, "name", "must be 1 to 200 characters");
                return None;
            }
        };
        let what = format!("device `{name}`");
        let address = match d.address.trim().parse() {
            Ok(a) => a,
            Err(_) => {
                self.problem(
                    o,
                    "address",
                    format!("{what}: must be an IPv4 or IPv6 address"),
                );
                return None;
            }
        };
        let hostname = match parse_hostname("hostname", d.hostname.as_deref()) {
            Ok(h) => h,
            Err(f) => {
                self.problem(o, "hostname", format!("{what}: {}", f.message));
                return None;
            }
        };
        let found = self.match_in(
            d.id,
            &name,
            o,
            &what,
            |b| {
                b.o_devices
                    .get(&(probe, group))
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|i| (i, b.t.devices[i].id.0, b.t.devices[i].name.clone()))
                    .collect()
            },
            |b, id| b.device_ix.get(&id).copied(),
        );
        let found = found?;
        let (id, existing) = match found {
            Found::Existing(i) => (self.t.devices[i].id, Some(self.t.devices[i].clone())),
            Found::New(id) => (DeviceId(id), None),
        };
        self.idmap.insert(d.id.unwrap_or(id.0), id.0);
        let settings = self.settings(
            &d.settings,
            existing.as_ref().and_then(|x| x.settings.pause.clone()),
            o,
            &what,
        );
        let windows_transport = match d.windows_transport.as_deref() {
            None => WindowsTransport::default(),
            Some(t) => match WindowsTransport::parse(t) {
                Some(t) => t,
                None => {
                    self.problem(
                        o,
                        "windows_transport",
                        format!("{what}: must be `winrm` or `wmi`"),
                    );
                    return None;
                }
            },
        };
        let dev = Device {
            id,
            probe_id: probe,
            group_id: group,
            name,
            address,
            hostname,
            protocol: d.protocol.clone(),
            windows_transport,
            template_id: d.template.as_ref().map(|t| t.id.clone()),
            template_version: d.template.as_ref().and_then(|t| t.version.clone()),
            master_sensor_id: existing.as_ref().and_then(|x| x.master_sensor_id),
            settings,
            position: d.position,
            created_at: existing.as_ref().map_or(self.inp.now, |x| x.created_at),
            updated_at: self.inp.now,
            version: existing.as_ref().map_or(1, |x| x.version),
        };
        self.touched.insert(id.to_string());
        match self.device_ix.get(&id.0) {
            Some(&ix) => self.t.devices[ix] = dev,
            None => {
                self.device_ix.insert(id.0, self.t.devices.len());
                self.t.devices.push(dev);
            }
        }
        self.windows(NodeRef::Device(id), &d.maintenance_windows, o, &what);
        self.deps_wanted
            .push((Dependent::Device(id), d.depends_on.clone(), o.clone()));
        let mut master: Option<SensorId> = None;
        let mut keys: HashSet<String> = HashSet::new();
        for (i, s) in d.sensors.iter().enumerate() {
            let so = o.within("sensors", i);
            if let Some(sid) = self.sensor(s, &so, id, &d.name) {
                if s.master {
                    if master.is_some() {
                        self.problem(
                            &so,
                            "master",
                            format!("{what}: more than one sensor is the master check"),
                        );
                    }
                    master = Some(sid);
                }
                if let Some(k) = &s.discovery_key
                    && !keys.insert(k.clone())
                {
                    self.problem(
                        &so,
                        "discovery_key",
                        format!("{what}: two sensors have the discovery key `{k}`"),
                    );
                }
            }
        }
        self.masters.push((id, master));
        if let Some(&ix) = self.device_ix.get(&id.0) {
            self.t.devices[ix].master_sensor_id = master;
        }
        Some((id.0, existing.is_some()))
    }

    fn sensor(
        &mut self,
        s: &SensorDoc,
        o: &Origin,
        device: DeviceId,
        device_name: &str,
    ) -> Option<SensorId> {
        if !self.count(o) {
            return None;
        }
        let name = match check_name("name", &s.name) {
            Ok(n) => n,
            Err(_) => {
                self.problem(o, "name", "must be 1 to 200 characters");
                return None;
            }
        };
        let what = format!("sensor `{name}` of device `{device_name}`");
        let Some(info) = self.inp.catalog.kind(&s.kind) else {
            self.problem(
                o,
                "kind",
                format!("{what}: `{}` is not a known sensor kind", s.kind),
            );
            return None;
        };
        // By id, else by discovery key, else by name.
        let key = s.discovery_key.clone();
        let found = if self.inp.options.clone {
            Some(Found::New(fresh()))
        } else if s.id.is_some() {
            self.match_in(
                s.id,
                &name,
                o,
                &what,
                |_| Vec::new(),
                |b, id| b.sensor_ix.get(&id).copied(),
            )
        } else {
            let by_key = key.as_ref().and_then(|k| {
                self.o_sensors.get(&device).and_then(|v| {
                    v.iter().copied().find(|&i| {
                        let x = &self.t.sensors[i];
                        x.discovery_key.as_ref() == Some(k)
                            && !self.claimed.contains(&x.id.0)
                            && !self.doc_ids.contains(&x.id.0)
                    })
                })
            });
            match by_key {
                Some(i) => {
                    self.claimed.insert(self.t.sensors[i].id.0);
                    Some(Found::Existing(i))
                }
                None => self.match_in(
                    None,
                    &name,
                    o,
                    &what,
                    |b| {
                        b.o_sensors
                            .get(&device)
                            .cloned()
                            .unwrap_or_default()
                            .into_iter()
                            .map(|i| (i, b.t.sensors[i].id.0, b.t.sensors[i].name.clone()))
                            .collect()
                    },
                    |_, _| None,
                ),
            }
        };
        let found = found?;
        let (id, existing) = match found {
            Found::Existing(i) => (self.t.sensors[i].id, Some(self.t.sensors[i].clone())),
            Found::New(id) => (SensorId(id), None),
        };
        self.idmap.insert(s.id.unwrap_or(id.0), id.0);
        if let Some(e) = &existing
            && e.kind != s.kind
        {
            self.problem(
                o,
                "kind",
                format!("{what} is a `{}` sensor here and the files say `{}`; a sensor's kind cannot change, so give the new sensor another name and remove this one", e.kind, s.kind),
            );
            return None;
        }
        let params = Value::Object(s.params.clone());
        for e in check_params_with(self.inp.catalog, &s.kind, &params) {
            self.problem(o, &e.field, format!("{what}: {}", e.message));
        }
        let params_changed = existing.as_ref().is_none_or(|e| e.params != params);
        if info.admin_only && params_changed && !self.inp.importer.admin {
            self.block(
                "needs_admin",
                format!("{what}: sensors that run programs on the probe host, or send a query of the administrator's own, can be attached and changed by administrators only"),
            );
        }
        let limits_dto: BTreeMap<String, LimitsDto> = s
            .limits
            .iter()
            .map(|(k, l)| {
                (
                    k.clone(),
                    LimitsDto {
                        error_min: l.error_min,
                        warn_min: l.warn_min,
                        warn_max: l.warn_max,
                        error_max: l.error_max,
                    },
                )
            })
            .collect();
        for e in check_limits("limits", &limits_dto) {
            self.problem(o, &e.field, format!("{what}: {}", e.message));
        }
        for (k, a) in &s.channel_anomaly {
            if k.trim().is_empty() {
                self.problem(
                    o,
                    "channel_anomaly",
                    format!("{what}: channel keys must not be empty"),
                );
            }
            if let Err(m) = probeward_model::AnomalySettings::from(a).validate() {
                self.problem(o, &format!("channel_anomaly.{k}"), format!("{what}: {m}"));
            }
        }
        let settings = self.settings(
            &s.settings,
            existing.as_ref().and_then(|x| x.settings.pause.clone()),
            o,
            &what,
        );
        let sensor = Sensor {
            id,
            device_id: device,
            kind: s.kind.clone(),
            name,
            params,
            template_id: s.template.as_ref().map(|t| t.id.clone()),
            template_version: s.template.as_ref().and_then(|t| t.version.clone()),
            // Set by discovery; a file without it does not take it away.
            discovery_key: key.or_else(|| existing.as_ref().and_then(|e| e.discovery_key.clone())),
            channel_limits: s
                .limits
                .iter()
                .filter(|(_, l)| !probeward_model::Limits::from(*l).is_empty())
                .map(|(k, l)| (ChannelKey::new(k.clone()), l.into()))
                .collect(),
            channel_anomaly: s
                .channel_anomaly
                .iter()
                .map(|(k, a)| (ChannelKey::new(k.clone()), a.into()))
                .collect(),
            // Operational state: an import neither sets nor clears it.
            anomaly_rebaseline_at: existing.as_ref().and_then(|e| e.anomaly_rebaseline_at),
            enabled: s.enabled,
            settings,
            position: s.position,
            created_at: existing.as_ref().map_or(self.inp.now, |e| e.created_at),
            updated_at: self.inp.now,
            version: existing.as_ref().map_or(1, |e| e.version),
        };
        self.touched.insert(id.to_string());
        match self.sensor_ix.get(&id.0) {
            Some(&ix) => self.t.sensors[ix] = sensor,
            None => {
                self.sensor_ix.insert(id.0, self.t.sensors.len());
                self.t.sensors.push(sensor);
            }
        }
        self.windows(NodeRef::Sensor(id), &s.maintenance_windows, o, &what);
        self.deps_wanted
            .push((Dependent::Sensor(id), s.depends_on.clone(), o.clone()));
        Some(id)
    }

    // Targets ----------------------------------------------------------------------------------------

    /// The probe or group a group or device export goes under.
    fn target_parent(&mut self) -> Option<(ProbeId, Option<GroupId>, Vec<String>)> {
        let root = self.inp.root;
        let top = Origin {
            file: super::doc::ROOT_FILE.into(),
            steps: Vec::new(),
        };
        let tree = self.inp.tree;
        let by_id = |id: Uuid| -> Option<(ProbeId, Option<GroupId>)> {
            if let Some(p) = tree.probes.iter().find(|p| p.id.0 == id) {
                return Some((p.id, None));
            }
            tree.groups
                .iter()
                .find(|g| g.id.0 == id)
                .map(|g| (g.probe_id, Some(g.id)))
        };
        let by_path = |path: &[String]| -> Result<Option<(ProbeId, Option<GroupId>)>, String> {
            let Some((site, rest)) = path.split_first() else {
                return Ok(None);
            };
            let probes: Vec<&Probe> = tree.probes.iter().filter(|p| &p.name == site).collect();
            let probe = match probes.as_slice() {
                [p] => p.id,
                [] => return Ok(None),
                _ => return Err(format!("more than one site is named `{site}`")),
            };
            let mut parent: Option<GroupId> = None;
            for name in rest {
                let c: Vec<&Group> = tree
                    .groups
                    .iter()
                    .filter(|g| {
                        g.probe_id == probe && g.parent_group_id == parent && &g.name == name
                    })
                    .collect();
                match c.as_slice() {
                    [g] => parent = Some(g.id),
                    [] => return Ok(None),
                    _ => return Err(format!("more than one group is named `{name}` there")),
                }
            }
            Ok(Some((probe, parent)))
        };
        let path_of = |t: (ProbeId, Option<GroupId>)| -> Vec<String> {
            let mut names = Vec::new();
            let mut g = t.1;
            while let Some(gid) = g {
                if let Some(x) = tree.groups.iter().find(|x| x.id == gid) {
                    names.push(x.name.clone());
                    g = x.parent_group_id;
                } else {
                    break;
                }
            }
            names.push(
                tree.probes
                    .iter()
                    .find(|p| p.id == t.0)
                    .map(|p| p.name.clone())
                    .unwrap_or_default(),
            );
            names.reverse();
            names
        };
        let resolved = match &self.inp.options.under {
            Some(Under::Id(id)) => {
                by_id(*id).ok_or_else(|| format!("--under: nothing has the id {id}"))
            }
            Some(Under::Path(p)) => match by_path(p) {
                Ok(Some(t)) => Ok(t),
                Ok(None) => Err(format!("--under: there is no `{}`", p.join(" / "))),
                Err(e) => Err(format!("--under: {e}")),
            },
            None => match &root.scope.parent {
                None => Err(
                    "the files do not say where they belong; give the parent with --under".into(),
                ),
                Some(p) => {
                    if let Some(t) = p.id.and_then(by_id) {
                        Ok(t)
                    } else {
                        match by_path(&p.path) {
                            Ok(Some(t)) => Ok(t),
                            Ok(None) => Err(format!(
                                "the parent these files were exported from (`{}`) does not exist here; give another with --under",
                                p.path.join(" / ")
                            )),
                            Err(e) => Err(format!("{e}; give the parent with --under")),
                        }
                    }
                }
            },
        };
        match resolved {
            Ok(t) => {
                let path = path_of(t);
                Some((t.0, t.1, path))
            }
            Err(msg) => {
                self.problems.push(Problem {
                    file: top.file,
                    line: None,
                    column: None,
                    path: "scope.parent".into(),
                    message: msg,
                });
                None
            }
        }
    }

    fn walk(&mut self) -> Vec<String> {
        let root = self.inp.root;
        let top = Origin {
            file: super::doc::ROOT_FILE.into(),
            steps: Vec::new(),
        };
        match root.scope.kind {
            ScopeKind::Tree | ScopeKind::Site => {
                if self.inp.options.under.is_some() {
                    self.problems.push(Problem::new(
                        super::doc::ROOT_FILE,
                        "--under applies to group and device exports only",
                    ));
                }
                // Sites first, so that the region of a site export is known before its objects.
                for (i, s) in root.sites.iter().enumerate() {
                    let so = top.within("sites", i);
                    if root.scope.kind == ScopeKind::Site && !self.inp.options.clone {
                        // The region is what the matched site holds now.
                        let probe = match self.match_peek(s) {
                            Some(p) => self.subtree(NodeRef::Probe(p)),
                            None => HashSet::new(),
                        };
                        self.region = Some(probe);
                    }
                    let Some((pid, _)) = self.site(s, &so) else {
                        continue;
                    };
                    for (j, g) in s.groups.iter().enumerate() {
                        let go = so.child(&g.file, "groups", j);
                        self.group(g, &go, pid, None, 1);
                    }
                    for (j, d) in s.devices.iter().enumerate() {
                        let dobj = so.child(&d.file, "devices", j);
                        self.device(d, &dobj, pid, None);
                    }
                }
                Vec::new()
            }
            ScopeKind::Group => {
                let Some((probe, parent, path)) = self.target_parent() else {
                    return Vec::new();
                };
                if let Some(g) = root.groups.first() {
                    let o = top.within("groups", 0);
                    self.region = Some(self.root_region(g.id, probe, parent, true));
                    if let Some((id, true)) = self.group(g, &o, probe, parent, 1)
                        && !self.inp.options.clone
                    {
                        self.prune_roots.push(NodeRef::Group(GroupId(id)));
                    }
                }
                path
            }
            ScopeKind::Device => {
                let Some((probe, parent, path)) = self.target_parent() else {
                    return Vec::new();
                };
                if let Some(d) = root.devices.first() {
                    let o = top.within("devices", 0);
                    self.region = Some(self.root_region(d.id, probe, parent, false));
                    if let Some((id, true)) = self.device(d, &o, probe, parent)
                        && !self.inp.options.clone
                    {
                        self.prune_roots.push(NodeRef::Device(DeviceId(id)));
                    }
                }
                path
            }
        }
    }

    /// The probe a site doc will match, without claiming it.
    fn match_peek(&self, s: &SiteDoc) -> Option<ProbeId> {
        if s.local {
            return self
                .inp
                .tree
                .probes
                .iter()
                .find(|p| p.is_local)
                .map(|p| p.id);
        }
        if let Some(id) = s.id {
            return self
                .inp
                .tree
                .probes
                .iter()
                .find(|p| p.id.0 == id)
                .map(|p| p.id);
        }
        let c: Vec<&Probe> = self
            .inp
            .tree
            .probes
            .iter()
            .filter(|p| p.name == s.name.trim())
            .collect();
        match c.as_slice() {
            [p] => Some(p.id),
            _ => None,
        }
    }

    /// What a group or device export may match by id: the root it is, if it exists under the
    /// target parent, and everything below it.
    fn root_region(
        &self,
        id: Option<Uuid>,
        probe: ProbeId,
        parent: Option<GroupId>,
        group: bool,
    ) -> HashSet<Uuid> {
        if self.inp.options.clone {
            return HashSet::new();
        }
        let Some(id) = id else { return HashSet::new() };
        if group {
            match self.inp.tree.groups.iter().find(|g| g.id.0 == id) {
                Some(g) if g.probe_id == probe && g.parent_group_id == parent => {
                    self.subtree(NodeRef::Group(g.id))
                }
                _ => HashSet::new(),
            }
        } else {
            match self.inp.tree.devices.iter().find(|d| d.id.0 == id) {
                Some(d) if d.probe_id == probe && d.group_id == parent => {
                    self.subtree(NodeRef::Device(d.id))
                }
                _ => HashSet::new(),
            }
        }
    }

    // Dependencies ----------------------------------------------------------------------------------------

    fn path_index(&mut self) {
        let mut names: HashMap<Vec<String>, Vec<SensorId>> = HashMap::new();
        let group_by: HashMap<GroupId, &Group> = self.t.groups.iter().map(|g| (g.id, g)).collect();
        let probe_by: HashMap<ProbeId, &Probe> = self.t.probes.iter().map(|p| (p.id, p)).collect();
        let device_by: HashMap<DeviceId, &Device> =
            self.t.devices.iter().map(|d| (d.id, d)).collect();
        for s in &self.t.sensors {
            let Some(d) = device_by.get(&s.device_id) else {
                continue;
            };
            let mut path = vec![s.name.clone(), d.name.clone()];
            let mut g = d.group_id;
            while let Some(gid) = g {
                let Some(x) = group_by.get(&gid) else { break };
                path.push(x.name.clone());
                g = x.parent_group_id;
            }
            path.push(
                probe_by
                    .get(&d.probe_id)
                    .map(|p| p.name.clone())
                    .unwrap_or_default(),
            );
            path.reverse();
            names.entry(path).or_default().push(s.id);
        }
        self.names_sensor = names;
    }

    fn resolve_ref(&mut self, r: &SensorRef, o: &Origin, i: usize) -> Option<SensorId> {
        if let Some(id) = r.id {
            let mapped = self.idmap.get(&id).copied().unwrap_or(id);
            if self.sensor_ix.contains_key(&mapped) {
                return Some(SensorId(mapped));
            }
        }
        if !r.path.is_empty() {
            match self.names_sensor.get(&r.path).map(Vec::as_slice) {
                Some([one]) => return Some(*one),
                Some(many) if many.len() > 1 => {
                    self.problem(
                        o,
                        &format!("depends_on[{i}]"),
                        format!(
                            "`{}` names more than one sensor; give its id",
                            r.path.join(" / ")
                        ),
                    );
                    return None;
                }
                _ => {}
            }
        }
        let shown = if r.path.is_empty() {
            r.id.map(|i| i.to_string()).unwrap_or_default()
        } else {
            r.path.join(" / ")
        };
        self.problem(
            o,
            &format!("depends_on[{i}]"),
            format!("`{shown}` is not a sensor in this installation or in the files"),
        );
        None
    }

    fn dependencies(&mut self) {
        self.path_index();
        let wanted = std::mem::take(&mut self.deps_wanted);
        let mut desired: HashMap<Dependent, HashSet<SensorId>> = HashMap::new();
        for (dep, refs, o) in &wanted {
            let set = desired.entry(*dep).or_default();
            for (i, r) in refs.iter().enumerate() {
                if let Some(h) = self.resolve_ref(r, o, i) {
                    if matches!(dep, Dependent::Sensor(s) if *s == h) {
                        self.problem(
                            o,
                            &format!("depends_on[{i}]"),
                            "a sensor cannot depend on itself",
                        );
                    } else {
                        set.insert(h);
                    }
                }
            }
        }
        let mut keep: Vec<Dependency> = Vec::new();
        let mut present: HashSet<(Dependent, SensorId)> = HashSet::new();
        for d in std::mem::take(&mut self.t.dependencies) {
            let in_docs = desired.contains_key(&d.dependent);
            let wanted_now = desired
                .get(&d.dependent)
                .is_some_and(|s| s.contains(&d.health_check));
            if in_docs && !wanted_now && self.inp.options.prune {
                self.removed_dependencies.push(d.id);
                continue;
            }
            present.insert((d.dependent, d.health_check));
            keep.push(d);
        }
        let mut adds: Vec<(Dependent, SensorId)> = desired
            .iter()
            .flat_map(|(d, s)| s.iter().map(|h| (*d, *h)))
            .filter(|p| !present.contains(p))
            .collect();
        adds.sort_by_key(|(d, h)| (format!("{d:?}"), h.0));
        for (d, h) in adds {
            keep.push(Dependency {
                id: fresh(),
                dependent: d,
                health_check: h,
                created_at: self.inp.now,
            });
        }
        self.t.dependencies = keep;
    }

    // Prune -------------------------------------------------------------------------------------------------

    /// Remove what is below the imported roots and not in the files; count it when `prune` is
    /// off. Returns what was left alone, by kind.
    fn prune(
        &mut self,
    ) -> (
        BTreeMap<&'static str, usize>,
        Vec<SensorId>,
        Vec<DeviceId>,
        Vec<GroupId>,
    ) {
        let mut members: HashSet<Uuid> = HashSet::new();
        for r in self.prune_roots.clone() {
            members.extend(self.subtree(r));
        }
        let touched: HashSet<Uuid> = self
            .touched
            .iter()
            .filter_map(|k| Uuid::parse_str(k).ok())
            .collect();
        let mut left: BTreeMap<&'static str, usize> = BTreeMap::new();
        let mut rm_s = Vec::new();
        let mut rm_d = Vec::new();
        let mut rm_g = Vec::new();
        for g in &self.inp.tree.groups {
            if members.contains(&g.id.0)
                && !touched.contains(&g.id.0)
                && !self.claimed.contains(&g.id.0)
            {
                rm_g.push(g.id);
            }
        }
        for d in &self.inp.tree.devices {
            if members.contains(&d.id.0)
                && !touched.contains(&d.id.0)
                && !self.claimed.contains(&d.id.0)
            {
                rm_d.push(d.id);
            }
        }
        for s in &self.inp.tree.sensors {
            if members.contains(&s.id.0)
                && !touched.contains(&s.id.0)
                && !self.claimed.contains(&s.id.0)
            {
                rm_s.push(s.id);
            }
        }
        // Whatever hangs below a removed group or device goes with it.
        let mut rg: HashSet<GroupId> = rm_g.iter().copied().collect();
        loop {
            let before = rg.len();
            for g in &self.t.groups {
                if g.parent_group_id.is_some_and(|p| rg.contains(&p)) {
                    rg.insert(g.id);
                }
            }
            if rg.len() == before {
                break;
            }
        }
        let mut rd: HashSet<DeviceId> = rm_d.iter().copied().collect();
        for d in &self.t.devices {
            if d.group_id.is_some_and(|g| rg.contains(&g)) {
                rd.insert(d.id);
            }
        }
        let mut rs: HashSet<SensorId> = rm_s.iter().copied().collect();
        for s in &self.t.sensors {
            if rd.contains(&s.device_id) {
                rs.insert(s.id);
            }
        }
        if !self.inp.options.prune {
            left.insert("group", rg.len());
            left.insert("device", rd.len());
            left.insert("sensor", rs.len());
            left.retain(|_, n| *n > 0);
            return (left, Vec::new(), Vec::new(), Vec::new());
        }
        self.t.groups.retain(|g| !rg.contains(&g.id));
        self.t.devices.retain(|d| !rd.contains(&d.id));
        self.t.sensors.retain(|s| !rs.contains(&s.id));
        self.t.dependencies.retain(|d| {
            !rs.contains(&d.health_check)
                && match d.dependent {
                    Dependent::Sensor(s) => !rs.contains(&s),
                    Dependent::Device(x) => !rd.contains(&x),
                }
        });
        let gone: HashSet<Uuid> = rg
            .iter()
            .map(|g| g.0)
            .chain(rd.iter().map(|d| d.0))
            .chain(rs.iter().map(|s| s.0))
            .collect();
        let removed_w: HashSet<MaintenanceWindowId> =
            self.removed_windows.iter().copied().collect();
        self.t.windows.retain(|w| {
            let n = match w.node {
                NodeRef::Probe(p) => p.0,
                NodeRef::Group(g) => g.0,
                NodeRef::Device(d) => d.0,
                NodeRef::Sensor(s) => s.0,
            };
            !gone.contains(&n) && !removed_w.contains(&w.id)
        });
        let mut sorted_s: Vec<SensorId> = rs.into_iter().collect();
        sorted_s.sort();
        let mut sorted_d: Vec<DeviceId> = rd.into_iter().collect();
        sorted_d.sort();
        let mut sorted_g: Vec<GroupId> = rg.into_iter().collect();
        sorted_g.sort();
        (left, sorted_s, sorted_d, sorted_g)
    }

    // Validation of the whole ------------------------------------------------------------------------------------

    fn validate_whole(&mut self) {
        let config = build_engine_config(&self.t, self.inp.catalog, self.inp.now);
        if let Err(errors) = validate_config(&config) {
            let sensor_name = |id: SensorId| -> String {
                self.t
                    .sensors
                    .iter()
                    .find(|s| s.id == id)
                    .map_or_else(|| id.to_string(), |s| s.name.clone())
            };
            let mut messages = Vec::new();
            for e in &errors {
                match e {
                    ConfigError::DependencyCycle { path } => {
                        let names: Vec<String> = path.iter().map(|s| sensor_name(*s)).collect();
                        messages.push(format!(
                            "the dependencies would form a cycle: {}",
                            names.join(" -> ")
                        ));
                    }
                    other => messages.push(other.to_string()),
                }
            }
            for m in messages {
                self.problems.push(Problem::new("", m));
            }
        }
    }
}

// The whole computation -----------------------------------------------------------------------------------------------

fn depth_of(groups: &[Group]) -> HashMap<GroupId, usize> {
    let by: HashMap<GroupId, &Group> = groups.iter().map(|g| (g.id, g)).collect();
    let mut out = HashMap::new();
    for g in groups {
        let mut d = 0;
        let mut cur = Some(g.id);
        while let Some(c) = cur {
            d += 1;
            cur = by.get(&c).and_then(|x| x.parent_group_id);
            if d > 1000 {
                break;
            }
        }
        out.insert(g.id, d);
    }
    out
}

fn audit_name(kind: &str) -> &'static str {
    match kind {
        "site" => "probe",
        "group" => "group",
        "device" => "device",
        "sensor" => "sensor",
        "maintenance_window" => "maintenance_window",
        "schedule" => "schedule",
        _ => "destination",
    }
}

pub fn compute(inp: &Input<'_>) -> Computed {
    let mut b = Builder::new(inp);
    b.collect_ids();
    b.shared();
    let parent_path = b.walk();
    b.dependencies();
    let (left_alone, rm_s, rm_d, rm_g) = b.prune();
    b.validate_whole();

    // Credentials the files need and this installation lacks.
    let mut requirements: Vec<CredentialNeed> = Vec::new();
    let mut used_missing = 0usize;
    for (name, need) in b.needs.values() {
        if need.total > 0 {
            used_missing += 1;
        }
        requirements.push(CredentialNeed {
            name: name.clone(),
            kind: need.kind.clone(),
            status: "missing",
            found_kind: None,
            details: need.details.clone(),
            used_by: need.used_by.clone(),
            used_by_total: need.total,
        });
    }
    for c in &inp.root.credentials {
        let k = lower(&c.name);
        if !b.cred_by_name.contains_key(&k) && !b.needs.contains_key(&k) {
            requirements.push(CredentialNeed {
                name: c.name.clone(),
                kind: Some(c.kind.clone()),
                status: "missing",
                found_kind: None,
                details: c.details.clone(),
                used_by: Vec::new(),
                used_by_total: 0,
            });
        }
    }
    if used_missing > 0 {
        let names: Vec<&str> = b.needs.values().map(|(n, _)| n.as_str()).collect();
        b.blocked.push(Blocked {
            code: "credentials_missing",
            message: format!(
                "create these credentials first (Settings, Credentials) and plan again: {}",
                names.join(", ")
            ),
        });
    }

    if !b.problems.is_empty() {
        return Computed::Invalid(b.problems);
    }

    // The two documents to compare.
    let infos_new: Vec<CredentialInfo> = {
        let mut v: Vec<CredentialInfo> = inp.credentials.to_vec();
        for (key, id) in &b.synthetic {
            if let Some((name, need)) = b.needs.get(key) {
                v.push(CredentialInfo {
                    id: *id,
                    name: name.clone(),
                    kind: need.kind.clone().unwrap_or_default(),
                    details: Map::new(),
                });
            }
        }
        v
    };
    let old = export::build(
        &ExportData {
            tree: inp.tree,
            destinations: inp.destinations,
            credentials: inp.credentials,
            playbooks: inp.playbooks,
        },
        Target::Tree,
        super::doc::Layout::Single,
    );
    let new = export::build(
        &ExportData {
            tree: &b.t,
            destinations: &b.destinations,
            credentials: &infos_new,
            playbooks: inp.playbooks,
        },
        Target::Tree,
        super::doc::Layout::Single,
    );
    let (old, new) = match (old, new) {
        (Ok(o), Ok(n)) => (o.root, n.root),
        (Err(e), _) | (_, Err(e)) => {
            return Computed::Invalid(vec![Problem::new("", e.to_string())]);
        }
    };
    let (old_ix, new_ix) = (index(&old), index(&new));
    let mut summary: BTreeMap<&'static str, Counts> = BTreeMap::new();
    let mut touched = b.touched.clone();
    touched.insert("local".into());
    let items = diff(&old_ix, &new_ix, &touched, &mut summary);

    // The writes, from the difference.
    let mut written: HashSet<String> = items
        .iter()
        .filter(|i| i.action != super::plan::Action::Removed)
        .map(|i| i.key.clone())
        .collect();
    // A group that moves to another site takes what is below it along, so the rows below
    // change their site although nothing in the files says so.
    let old_groups: HashMap<GroupId, &Group> = inp.tree.groups.iter().map(|g| (g.id, g)).collect();
    let old_devices: HashMap<DeviceId, &Device> =
        inp.tree.devices.iter().map(|d| (d.id, d)).collect();
    for g in &b.t.groups {
        if old_groups
            .get(&g.id)
            .is_some_and(|o| (o.probe_id, o.parent_group_id) != (g.probe_id, g.parent_group_id))
        {
            written.insert(g.id.to_string());
        }
    }
    for d in &b.t.devices {
        if old_devices
            .get(&d.id)
            .is_some_and(|o| (o.probe_id, o.group_id) != (d.probe_id, d.group_id))
        {
            written.insert(d.id.to_string());
        }
    }
    let mut changes = ConfigChanges {
        expected_revision: inp.tree.revision,
        schedules: b.new_schedules.clone(),
        destinations: b.new_destinations.clone(),
        ..ConfigChanges::default()
    };
    for p in &b.t.probes {
        let key = if p.is_local {
            "local".to_owned()
        } else {
            p.id.to_string()
        };
        if written.contains(&key) {
            changes.probes.push(ProbeWrite {
                id: p.id,
                name: p.name.clone(),
                settings: p.settings.clone(),
                position: p.position,
                create: !inp.tree.probes.iter().any(|x| x.id == p.id),
            });
        }
    }
    let depth = depth_of(&b.t.groups);
    let mut groups: Vec<&Group> =
        b.t.groups
            .iter()
            .filter(|g| written.contains(&g.id.to_string()))
            .collect();
    groups.sort_by_key(|g| (depth.get(&g.id).copied().unwrap_or(0), g.id));
    changes.groups = groups.into_iter().cloned().collect();
    changes.devices =
        b.t.devices
            .iter()
            .filter(|d| written.contains(&d.id.to_string()))
            .cloned()
            .collect();
    changes.sensors =
        b.t.sensors
            .iter()
            .filter(|s| written.contains(&s.id.to_string()))
            .cloned()
            .collect();
    let old_master: HashMap<DeviceId, Option<SensorId>> = inp
        .tree
        .devices
        .iter()
        .map(|d| (d.id, d.master_sensor_id))
        .collect();
    changes.device_masters = b
        .masters
        .iter()
        .filter(|(d, m)| {
            old_master.get(d).copied().flatten() != *m
                || changes.sensors.iter().any(|s| s.device_id == *d)
        })
        .copied()
        .collect();
    let old_deps: HashMap<(Dependent, SensorId), Uuid> = inp
        .tree
        .dependencies
        .iter()
        .map(|d| ((d.dependent, d.health_check), d.id))
        .collect();
    let new_deps: HashSet<(Dependent, SensorId)> =
        b.t.dependencies
            .iter()
            .map(|d| (d.dependent, d.health_check))
            .collect();
    changes.dependencies_remove = old_deps
        .iter()
        .filter(|(k, _)| !new_deps.contains(k))
        .map(|(_, id)| *id)
        .collect();
    changes.dependencies_remove.sort();
    for d in &b.t.dependencies {
        if !old_deps.contains_key(&(d.dependent, d.health_check)) {
            changes
                .dependencies_add
                .push((d.id, d.dependent, d.health_check));
        }
    }
    for w in &b.t.windows {
        if written.contains(&w.id.to_string()) {
            changes.windows_upsert.push(NewMaintenanceWindow {
                id: w.id,
                name: w.name.clone(),
                reason: w.reason.clone(),
                node: w.node,
                timing: w.timing.clone(),
                stop_polling: w.stop_polling,
                created_by: w.created_by,
            });
        }
    }
    changes.windows_remove = b.removed_windows.clone();
    changes.remove_sensors = rm_s.clone();
    changes.remove_devices = rm_d;
    changes.remove_groups = rm_g;

    let unused_credentials = requirements.iter().filter(|r| r.used_by_total == 0).count();
    let mut notes = Vec::new();
    if unused_credentials > 0 {
        notes.push(format!(
            "{unused_credentials} credential(s) named in the files do not exist here; nothing in this import uses them, so they do not block it"
        ));
    }
    if !inp.options.prune && !left_alone.is_empty() {
        notes.push("objects below the imported root that the files do not mention are left as they are; use prune to remove them".into());
    }
    let mut plan = Plan {
        plan_id: String::new(),
        revision: inp.tree.revision,
        applicable: b.blocked.is_empty(),
        options: PlanOptions {
            prune: inp.options.prune,
            clone: inp.options.clone,
        },
        target: TargetInfo {
            kind: inp.root.scope.kind,
            parent_path,
        },
        summary,
        items,
        requirements,
        blocked: b.blocked.clone(),
        left_alone,
        history_loss: HistoryLoss {
            sensors: rm_s.len(),
            scans: 0,
            incidents: 0,
        },
        notes,
    };
    plan.seal();

    if let Some(a) = &inp.audit {
        let mut counts = serde_json::Map::new();
        for (k, c) in &plan.summary {
            counts.insert((*k).to_owned(), serde_json::to_value(c).unwrap_or_default());
        }
        changes.audit.push(NewAuditEntry {
            at: inp.now,
            actor: a.actor.clone(),
            action: "config.import".into(),
            object_type: "configuration".into(),
            object_id: None,
            before: None,
            after: Some(serde_json::json!({
                "import_id": a.import_id,
                "via": a.via,
                "plan_id": plan.plan_id,
                "prune": inp.options.prune,
                "clone": inp.options.clone,
                "scope": inp.root.scope.kind,
                "changes": counts,
            })),
            source_ip: a.ip,
        });
        for item in &plan.items {
            let verb = match item.action {
                super::plan::Action::Created => "create",
                super::plan::Action::Moved => "move",
                super::plan::Action::Removed => "delete",
                _ => "update",
            };
            let wrap = |m: &Option<Map<String, Value>>| {
                m.as_ref().map(|m| {
                    let mut m = m.clone();
                    m.insert("name".into(), Value::String(item.name.clone()));
                    m.insert("import_id".into(), Value::String(a.import_id.to_string()));
                    crate::audit::redact(Value::Object(m))
                })
            };
            let (before, after) = if item.action == super::plan::Action::Removed {
                (
                    wrap(&item.before),
                    Some(serde_json::json!({"import_id": a.import_id})),
                )
            } else {
                (wrap(&item.before), wrap(&item.after))
            };
            changes.audit.push(NewAuditEntry {
                at: inp.now,
                actor: a.actor.clone(),
                action: format!("{}.{verb}", audit_name(item.kind)),
                object_type: audit_name(item.kind).to_owned(),
                object_id: Some(item.key.clone()),
                before,
                after,
                source_ip: a.ip,
            });
        }
    }
    Computed::Ready(Box::new(Ready {
        plan,
        changes,
        removed_sensors: rm_s,
    }))
}
