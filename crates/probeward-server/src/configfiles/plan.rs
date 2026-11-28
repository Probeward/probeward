//! The plan an import shows before it changes anything: what it would create, change, move,
//! rename and remove, field by field, and what cannot be applied and why.
//!
//! The plan is computed by exporting the tree as it is and the tree as it would be, with the
//! same code, and comparing the two documents object by object. Everything that is not
//! configuration is absent from both, so it can never show up as a difference.

use super::doc::{Root, ScopeKind};
use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Created,
    Changed,
    Moved,
    Renamed,
    Removed,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct FieldChange {
    /// Dotted path, for example `settings.interval_secs` or `params.port`.
    pub field: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new: Option<Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Item {
    pub action: Action,
    /// `site`, `group`, `device`, `sensor`, `maintenance_window`, `schedule` or `destination`.
    pub kind: &'static str,
    /// Absent for an object that will be created: its id is chosen when it is applied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    /// Names from the site down to the object.
    pub path: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub moved_from: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub renamed_from: Option<String>,
    pub changes: Vec<FieldChange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// The id of the object once the plan is applied; used for the audit record.
    #[serde(skip)]
    pub key: String,
    #[serde(skip)]
    pub before: Option<Map<String, Value>>,
    #[serde(skip)]
    pub after: Option<Map<String, Value>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Counts {
    pub created: usize,
    pub changed: usize,
    pub moved: usize,
    pub renamed: usize,
    pub removed: usize,
    pub unchanged: usize,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct CredentialNeed {
    pub name: String,
    /// What the files say it is, when they say.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// `missing`, or `wrong_kind` when a credential of that name exists but is another kind.
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub found_kind: Option<String>,
    /// The settings of it that are not secret, as the files carry them.
    #[serde(skip_serializing_if = "Map::is_empty")]
    pub details: Map<String, Value>,
    pub used_by: Vec<String>,
    pub used_by_total: usize,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Blocked {
    pub code: &'static str,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PlanOptions {
    pub prune: bool,
    pub clone: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct TargetInfo {
    pub kind: ScopeKind,
    /// Where the files' root object goes: the names above it. Empty for the whole tree.
    pub parent_path: Vec<String>,
}

/// What is lost for good when removed sensors are deleted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct HistoryLoss {
    pub sensors: usize,
    pub scans: i64,
    pub incidents: i64,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Plan {
    /// Names this exact plan. `apply` refuses unless it still computes to the same value.
    pub plan_id: String,
    /// The configuration revision the plan was computed against.
    pub revision: i64,
    pub applicable: bool,
    pub options: PlanOptions,
    pub target: TargetInfo,
    pub summary: BTreeMap<&'static str, Counts>,
    pub items: Vec<Item>,
    pub requirements: Vec<CredentialNeed>,
    pub blocked: Vec<Blocked>,
    /// Objects the files do not mention, left as they are because `prune` is off.
    pub left_alone: BTreeMap<&'static str, usize>,
    pub history_loss: HistoryLoss,
    pub notes: Vec<String>,
}

impl Plan {
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Compute `plan_id`. Ids of objects that do not exist yet and the history figures (which
    /// move on their own) are left out.
    pub fn seal(&mut self) {
        let mut v = serde_json::to_value(&*self).unwrap_or(Value::Null);
        if let Value::Object(m) = &mut v {
            m.remove("plan_id");
            m.remove("history_loss");
        }
        let bytes = serde_json::to_vec(&v).unwrap_or_default();
        let digest = Sha256::digest(&bytes);
        self.plan_id = data_encoding::HEXLOWER.encode(&digest);
    }
}

// Indexing and comparing ----------------------------------------------------------------------

#[derive(Debug)]
pub struct Entry {
    pub kind: &'static str,
    pub key: String,
    pub parent: Option<String>,
    pub name: String,
    pub path: Vec<String>,
    pub image: Map<String, Value>,
    /// Ids of the sensors depended on, sorted, for comparing; the image holds their paths.
    pub dep_ids: Option<Vec<String>>,
}

fn flat(v: &impl Serialize, drop: &[&str]) -> Map<String, Value> {
    match serde_json::to_value(v) {
        Ok(Value::Object(mut m)) => {
            m.remove("id");
            for d in drop {
                m.remove(*d);
            }
            m
        }
        _ => Map::new(),
    }
}

fn key_of(id: Option<uuid::Uuid>, local: bool) -> String {
    if local {
        "local".into()
    } else {
        id.map(|i| i.to_string()).unwrap_or_default()
    }
}

fn deps(refs: &[super::doc::SensorRef], image: &mut Map<String, Value>) -> Option<Vec<String>> {
    if refs.is_empty() {
        image.remove("depends_on");
        return None;
    }
    let mut ids: Vec<String> = refs
        .iter()
        .map(|r| r.id.map(|i| i.to_string()).unwrap_or_default())
        .collect();
    ids.sort();
    image.insert(
        "depends_on".into(),
        Value::Array(
            refs.iter()
                .map(|r| Value::String(r.path.join(" / ")))
                .collect(),
        ),
    );
    Some(ids)
}

fn windows(out: &mut Vec<Entry>, parent: &str, path: &[String], list: &[super::doc::WindowDoc]) {
    for w in list {
        let mut p = path.to_vec();
        p.push(w.name.clone());
        out.push(Entry {
            kind: "maintenance_window",
            key: key_of(w.id, false),
            parent: Some(parent.to_owned()),
            name: w.name.clone(),
            path: p,
            image: flat(w, &[]),
            dep_ids: None,
        });
    }
}

fn device(out: &mut Vec<Entry>, parent: &str, base: &[String], d: &super::doc::DeviceDoc) {
    let mut path = base.to_vec();
    path.push(d.name.clone());
    let key = key_of(d.id, false);
    let mut image = flat(d, &["sensors", "maintenance_windows"]);
    let dep_ids = deps(&d.depends_on, &mut image);
    out.push(Entry {
        kind: "device",
        key: key.clone(),
        parent: Some(parent.to_owned()),
        name: d.name.clone(),
        path: path.clone(),
        image,
        dep_ids,
    });
    windows(out, &key, &path, &d.maintenance_windows);
    for s in &d.sensors {
        let mut sp = path.clone();
        sp.push(s.name.clone());
        let skey = key_of(s.id, false);
        let mut image = flat(s, &["maintenance_windows"]);
        let dep_ids = deps(&s.depends_on, &mut image);
        out.push(Entry {
            kind: "sensor",
            key: skey.clone(),
            parent: Some(key.clone()),
            name: s.name.clone(),
            path: sp.clone(),
            image,
            dep_ids,
        });
        windows(out, &skey, &sp, &s.maintenance_windows);
    }
}

fn group(out: &mut Vec<Entry>, parent: &str, base: &[String], g: &super::doc::GroupDoc) {
    let mut path = base.to_vec();
    path.push(g.name.clone());
    let key = key_of(g.id, false);
    out.push(Entry {
        kind: "group",
        key: key.clone(),
        parent: Some(parent.to_owned()),
        name: g.name.clone(),
        path: path.clone(),
        image: flat(g, &["groups", "devices", "maintenance_windows"]),
        dep_ids: None,
    });
    windows(out, &key, &path, &g.maintenance_windows);
    for c in &g.groups {
        group(out, &key, &path, c);
    }
    for d in &g.devices {
        device(out, &key, &path, d);
    }
}

/// Every object of a document, parents before children, in document order.
pub fn index(root: &Root) -> Vec<Entry> {
    let mut out = Vec::new();
    for s in &root.schedules {
        out.push(Entry {
            kind: "schedule",
            key: key_of(s.id, false),
            parent: None,
            name: s.name.clone(),
            path: vec![s.name.clone()],
            image: flat(s, &[]),
            dep_ids: None,
        });
    }
    for d in &root.destinations {
        out.push(Entry {
            kind: "destination",
            key: key_of(d.id, false),
            parent: None,
            name: d.name.clone(),
            path: vec![d.name.clone()],
            image: flat(d, &[]),
            dep_ids: None,
        });
    }
    for s in &root.sites {
        let key = key_of(s.id, s.local);
        let path = vec![s.name.clone()];
        out.push(Entry {
            kind: "site",
            key: key.clone(),
            parent: None,
            name: s.name.clone(),
            path: path.clone(),
            image: flat(s, &["groups", "devices", "maintenance_windows"]),
            dep_ids: None,
        });
        windows(&mut out, &key, &path, &s.maintenance_windows);
        for g in &s.groups {
            group(&mut out, &key, &path, g);
        }
        for d in &s.devices {
            device(&mut out, &key, &path, d);
        }
    }
    let scope_parent = root
        .scope
        .parent
        .as_ref()
        .map(|p| p.id.map(|i| i.to_string()).unwrap_or_default())
        .unwrap_or_default();
    let base: Vec<String> = root
        .scope
        .parent
        .as_ref()
        .map(|p| p.path.clone())
        .unwrap_or_default();
    for g in &root.groups {
        group(&mut out, &scope_parent, &base, g);
    }
    for d in &root.devices {
        device(&mut out, &scope_parent, &base, d);
    }
    out
}

fn diff_values(prefix: &str, old: Option<&Value>, new: Option<&Value>, out: &mut Vec<FieldChange>) {
    match (old, new) {
        (Some(Value::Object(a)), Some(Value::Object(b))) => {
            let mut keys: Vec<&String> = a.keys().chain(b.keys()).collect();
            keys.sort();
            keys.dedup();
            for k in keys {
                diff_values(&format!("{prefix}.{k}"), a.get(k), b.get(k), out);
            }
        }
        // Something that was absent and is an object now (or the reverse) is shown leaf by leaf.
        (None, Some(Value::Object(b))) => {
            for (k, v) in b {
                diff_values(&format!("{prefix}.{k}"), None, Some(v), out);
            }
        }
        (Some(Value::Object(a)), None) => {
            for (k, v) in a {
                diff_values(&format!("{prefix}.{k}"), Some(v), None, out);
            }
        }
        (a, b) if a == b => {}
        (a, b) => out.push(FieldChange {
            field: prefix.to_owned(),
            old: a.cloned(),
            new: b.cloned(),
        }),
    }
}

fn field_changes(old: &Entry, new: &Entry) -> Vec<FieldChange> {
    let mut out = Vec::new();
    let mut keys: Vec<&String> = old.image.keys().chain(new.image.keys()).collect();
    keys.sort();
    keys.dedup();
    for k in keys {
        if k == "name" {
            continue;
        }
        if k == "depends_on" {
            if old.dep_ids != new.dep_ids {
                out.push(FieldChange {
                    field: "depends_on".into(),
                    old: old.image.get(k).cloned(),
                    new: new.image.get(k).cloned(),
                });
            }
            continue;
        }
        diff_values(k, old.image.get(k), new.image.get(k), &mut out);
    }
    if old.image.get("depends_on").is_none()
        && new.image.get("depends_on").is_some()
        && !out.iter().any(|c| c.field == "depends_on")
    {
        out.push(FieldChange {
            field: "depends_on".into(),
            old: None,
            new: new.image.get("depends_on").cloned(),
        });
    }
    out
}

/// Compare the document of the tree as it is with the one of the tree as it would be.
pub fn diff(
    old: &[Entry],
    new: &[Entry],
    touched: &std::collections::HashSet<String>,
    summary: &mut BTreeMap<&'static str, Counts>,
) -> Vec<Item> {
    let by_old: HashMap<(&str, &str), &Entry> =
        old.iter().map(|e| ((e.kind, e.key.as_str()), e)).collect();
    let mut seen: std::collections::HashSet<(&str, &str)> = std::collections::HashSet::new();
    let mut items = Vec::new();
    for n in new {
        let counts = summary.entry(n.kind).or_default();
        seen.insert((n.kind, n.key.as_str()));
        let Some(o) = by_old.get(&(n.kind, n.key.as_str())) else {
            counts.created += 1;
            items.push(Item {
                action: Action::Created,
                kind: n.kind,
                id: None,
                name: n.name.clone(),
                path: n.path.clone(),
                moved_from: None,
                renamed_from: None,
                changes: Vec::new(),
                note: None,
                key: n.key.clone(),
                before: None,
                after: Some(n.image.clone()),
            });
            continue;
        };
        let changes = field_changes(o, n);
        let renamed = o.name != n.name;
        let moved = o.parent != n.parent;
        if changes.is_empty() && !renamed && !moved {
            if touched.contains(&n.key) {
                counts.unchanged += 1;
            }
            continue;
        }
        let action = if moved {
            counts.moved += 1;
            Action::Moved
        } else if renamed {
            counts.renamed += 1;
            Action::Renamed
        } else {
            counts.changed += 1;
            Action::Changed
        };
        items.push(Item {
            action,
            kind: n.kind,
            id: Some(n.key.clone()),
            name: n.name.clone(),
            path: n.path.clone(),
            moved_from: moved.then(|| o.path.clone()),
            renamed_from: renamed.then(|| o.name.clone()),
            changes,
            note: None,
            key: n.key.clone(),
            before: Some(o.image.clone()),
            after: Some(n.image.clone()),
        });
    }
    for o in old {
        if seen.contains(&(o.kind, o.key.as_str())) {
            continue;
        }
        summary.entry(o.kind).or_default().removed += 1;
        items.push(Item {
            action: Action::Removed,
            kind: o.kind,
            id: Some(o.key.clone()),
            name: o.name.clone(),
            path: o.path.clone(),
            moved_from: None,
            renamed_from: None,
            changes: Vec::new(),
            note: None,
            key: o.key.clone(),
            before: Some(o.image.clone()),
            after: None,
        });
    }
    items
}
