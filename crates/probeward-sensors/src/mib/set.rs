//! The modules of one request, name resolution, and the catalogue of scalars and tables.

use super::builtin;
use super::parser::{Def, DefKind, Module, ObjectDef, OidElem, Syntax, parse_modules};
use super::units::{health_of_state, hint_scale, interpret_units};
use super::{Limits, MibError};
use crate::sensors::snmp_custom::StateHealth;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// The well-known roots, for modules that use them without importing them.
fn well_known(name: &str) -> Option<Vec<u32>> {
    Some(match name {
        "ccitt" => vec![0],
        "iso" => vec![1],
        "joint-iso-ccitt" => vec![2],
        "org" => vec![1, 3],
        "dod" => vec![1, 3, 6],
        "internet" => vec![1, 3, 6, 1],
        "directory" => vec![1, 3, 6, 1, 1],
        "mgmt" => vec![1, 3, 6, 1, 2],
        "mib-2" => vec![1, 3, 6, 1, 2, 1],
        "transmission" => vec![1, 3, 6, 1, 2, 1, 10],
        "experimental" => vec![1, 3, 6, 1, 3],
        "private" => vec![1, 3, 6, 1, 4],
        "enterprises" => vec![1, 3, 6, 1, 4, 1],
        "security" => vec![1, 3, 6, 1, 5],
        "snmpV2" => vec![1, 3, 6, 1, 6],
        "snmpModules" => vec![1, 3, 6, 1, 6, 3],
        _ => return None,
    })
}

struct Entry {
    module: Module,
    /// Definition name to its place in `module.defs`.
    index: HashMap<String, usize>,
    builtin: bool,
}

/// The modules of one request: the ones the user gave and the built-in standard ones they
/// import from.
pub struct MibSet {
    modules: BTreeMap<String, Entry>,
    limits: Limits,
    bytes: usize,
}

/// What kind of value an object holds, as far as a sensor cares.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectClass {
    /// A gauge or unsigned value.
    Gauge,
    /// A counter that only ever grows (and wraps).
    Counter,
    /// A plain integer.
    Integer,
    /// An integer with named values.
    State,
    /// Hundredths of a second.
    TimeTicks,
    Text,
    ObjectId,
    Address,
    Bits,
    /// A type the reader could not follow.
    Other,
}

impl ObjectClass {
    pub fn numeric(self) -> bool {
        matches!(
            self,
            ObjectClass::Gauge
                | ObjectClass::Counter
                | ObjectClass::Integer
                | ObjectClass::State
                | ObjectClass::TimeTicks
        )
    }
}

/// A named value of a state object.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StateName {
    pub value: i64,
    pub label: String,
    /// The health the name suggests; none when it says nothing about health.
    pub health: Option<StateHealth>,
}

/// Which object, by module and name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectRef {
    pub module: String,
    pub name: String,
}

/// A scalar object: one value, read at `oid`, which already ends in the instance `.0`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Scalar {
    pub module: String,
    pub name: String,
    pub oid: String,
    pub class: ObjectClass,
    pub description: String,
    pub unit: Option<String>,
    /// Multiply the raw value by this to get `unit`.
    pub scale: f64,
    pub states: Vec<StateName>,
}

/// A column of a table: read at `oid` plus the row index.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Column {
    pub name: String,
    pub oid: String,
    pub class: ObjectClass,
    pub description: String,
    pub unit: Option<String>,
    pub scale: f64,
    pub states: Vec<StateName>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Table {
    pub module: String,
    /// The name of the table object, such as `ifTable`.
    pub name: String,
    /// The name of its row object, such as `ifEntry`.
    pub row: String,
    pub oid: String,
    pub description: String,
    /// The objects that make up a row's index, in order.
    pub index: Vec<String>,
    pub columns: Vec<Column>,
    /// A text column that names the rows, when there is an obvious one.
    pub name_column: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ModuleInfo {
    pub name: String,
    pub builtin: bool,
    /// Modules it imports from.
    pub imports: Vec<String>,
    /// Imported modules that are neither built in nor part of the request.
    pub missing_imports: Vec<String>,
    pub scalars: usize,
    pub tables: usize,
    /// Definitions whose place in the tree could not be worked out, with the reason.
    pub unresolved: Vec<MibError>,
    pub diagnostics: Vec<MibError>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Catalogue {
    pub modules: Vec<ModuleInfo>,
    pub scalars: Vec<Scalar>,
    pub tables: Vec<Table>,
    /// True when the lists were cut to keep the answer small.
    pub truncated: bool,
}

const MAX_SCALARS: usize = 5_000;
const MAX_TABLES: usize = 2_000;
const MAX_COLUMNS: usize = 100;
const MAX_UNRESOLVED: usize = 20;

impl MibSet {
    /// A set holding only the built-in standard modules.
    pub fn new(limits: Limits) -> Self {
        let mut s = MibSet {
            modules: BTreeMap::new(),
            limits,
            bytes: 0,
        };
        for (name, text) in builtin::SOURCES {
            // The built-in texts are checked by a test; a failure here would only leave a
            // module out, which the resolver then reports as missing.
            if let Ok(mods) = parse_modules(text, &s.limits) {
                for m in mods {
                    s.insert(m, true);
                }
            } else {
                debug_assert!(false, "built-in module {name} does not parse");
            }
        }
        s
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// The names of the built-in modules.
    pub fn builtin_names() -> Vec<String> {
        builtin::SOURCES
            .iter()
            .flat_map(|(_, t)| {
                // Every built-in text defines the modules named in its `DEFINITIONS` lines.
                t.lines()
                    .filter(|l| l.contains(" DEFINITIONS "))
                    .filter_map(|l| l.split_whitespace().next().map(str::to_owned))
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    fn insert(&mut self, module: Module, builtin: bool) {
        let index = module
            .defs
            .iter()
            .enumerate()
            .map(|(i, d)| (d.name.clone(), i))
            .collect();
        self.modules.insert(
            module.name.clone(),
            Entry {
                module,
                index,
                builtin,
            },
        );
    }

    /// Read a text and add its modules. A module of the same name as a built-in one replaces
    /// it. Returns the names added.
    pub fn add_text(&mut self, text: &str) -> Result<Vec<String>, MibError> {
        self.bytes = self.bytes.saturating_add(text.len());
        if self.bytes > self.limits.max_total_bytes {
            return Err(MibError {
                line: 0,
                message: format!(
                    "the texts together are more than {} bytes",
                    self.limits.max_total_bytes
                ),
            });
        }
        let mods = parse_modules(text, &self.limits)?;
        let user = self.modules.values().filter(|e| !e.builtin).count();
        if user + mods.len() > self.limits.max_modules {
            return Err(MibError {
                line: 0,
                message: format!("more than {} modules", self.limits.max_modules),
            });
        }
        let names = mods.iter().map(|m| m.name.clone()).collect();
        for m in mods {
            self.insert(m, false);
        }
        Ok(names)
    }

    /// The names of the modules that are not built in.
    pub fn user_modules(&self) -> Vec<String> {
        self.modules
            .iter()
            .filter(|(_, e)| !e.builtin)
            .map(|(n, _)| n.clone())
            .collect()
    }

    // ------------------------------------------------------------------------ resolution

    fn find_type<'a>(
        &'a self,
        module: &str,
        name: &str,
        depth: usize,
    ) -> Option<(&'a super::parser::TypeDef, &'a str)> {
        if depth > 16 {
            return None;
        }
        let e = self.modules.get(module)?;
        if let Some(t) = e.module.types.get(name) {
            return Some((t, e.module.name.as_str()));
        }
        let from = e.module.imports.get(name)?;
        self.find_type(from, name, depth + 1)
    }

    /// Work out what an object's syntax comes to, following type names through the modules.
    fn resolve_syntax(&self, module: &str, s: &Syntax) -> Resolved {
        let mut r = Resolved {
            class: ObjectClass::Other,
            enums: s.enums.clone(),
            hint: None,
            table: false,
            row: false,
        };
        let mut base = s.base.clone();
        let mut at = module.to_owned();
        for _ in 0..16 {
            let class = match base.as_str() {
                "INTEGER" | "Integer32" | "INTEGER32" => Some(ObjectClass::Integer),
                "Unsigned32" | "Gauge32" | "Gauge" | "UInteger32" => Some(ObjectClass::Gauge),
                "Counter32" | "Counter" | "Counter64" => Some(ObjectClass::Counter),
                "TimeTicks" => Some(ObjectClass::TimeTicks),
                "OCTET STRING" | "Opaque" | "NetworkAddress" => Some(ObjectClass::Text),
                "OBJECT IDENTIFIER" | "ObjectName" => Some(ObjectClass::ObjectId),
                "IpAddress" => Some(ObjectClass::Address),
                "BITS" => Some(ObjectClass::Bits),
                "SEQUENCE OF" => {
                    r.table = true;
                    Some(ObjectClass::Other)
                }
                "SEQUENCE" => {
                    r.row = true;
                    Some(ObjectClass::Other)
                }
                _ => None,
            };
            if let Some(c) = class {
                r.class = c;
                break;
            }
            // A user-defined type: look it up and carry on with its definition.
            let Some((t, found_in)) = self.find_type(&at, &base, 0) else {
                break;
            };
            if r.enums.is_empty() {
                r.enums = t.syntax.enums.clone();
            }
            if r.hint.is_none() {
                r.hint = t.display_hint.clone();
            }
            base = t.syntax.base.clone();
            at = found_in.to_owned();
        }
        if matches!(r.class, ObjectClass::Integer | ObjectClass::Gauge) && !r.enums.is_empty() {
            r.class = ObjectClass::State;
        }
        r
    }

    // ------------------------------------------------------------------------ catalogue

    /// List the scalars and tables of the user's modules, plus those of the built-in modules
    /// named in `also`.
    pub fn catalogue(&self, also: &[String]) -> Catalogue {
        let mut listed: Vec<&str> = self
            .modules
            .iter()
            .filter(|(n, e)| !e.builtin || also.iter().any(|a| a == *n))
            .map(|(n, _)| n.as_str())
            .collect();
        listed.sort_unstable();
        let mut res = Resolver {
            set: self,
            memo: HashMap::new(),
            stack: Vec::new(),
        };
        let mut infos: Vec<ModuleInfo> = Vec::new();
        let mut objs: Vec<Obj> = Vec::new();
        for &mname in &listed {
            let Some(e) = self.modules.get(mname) else {
                continue;
            };
            let mut info = ModuleInfo {
                name: mname.to_owned(),
                builtin: e.builtin,
                imports: e.module.imported_modules(),
                missing_imports: e
                    .module
                    .imported_modules()
                    .into_iter()
                    .filter(|m| !self.modules.contains_key(m))
                    .collect(),
                scalars: 0,
                tables: 0,
                unresolved: Vec::new(),
                diagnostics: e.module.diagnostics.clone(),
            };
            for d in &e.module.defs {
                let DefKind::Object(o) = &d.kind else {
                    continue;
                };
                match res.def_oid(mname, d) {
                    Ok(oid) => objs.push(Obj {
                        module: mname.to_owned(),
                        name: d.name.clone(),
                        oid,
                        def: o,
                        resolved: self.resolve_syntax(mname, &o.syntax),
                    }),
                    Err(message) => {
                        if info.unresolved.len() < MAX_UNRESOLVED {
                            info.unresolved.push(MibError {
                                line: d.line,
                                message: format!("{}: {message}", d.name),
                            });
                        }
                    }
                }
            }
            infos.push(info);
        }
        objs.sort_by(|a, b| a.oid.cmp(&b.oid).then_with(|| a.name.cmp(&b.name)));
        let by_oid: HashMap<&[u32], usize> = objs
            .iter()
            .enumerate()
            .rev()
            .map(|(i, o)| (o.oid.as_slice(), i))
            .collect();
        let by_name: HashMap<(&str, &str), usize> = objs
            .iter()
            .enumerate()
            .map(|(i, o)| ((o.module.as_str(), o.name.as_str()), i))
            .collect();
        let parent = |o: &Obj| -> Option<usize> {
            o.oid.split_last().and_then(|(_, p)| by_oid.get(p).copied())
        };
        let is_row =
            |o: &Obj| !o.def.index.is_empty() || o.def.augments.is_some() || o.resolved.row;

        let mut cat = Catalogue::default();
        // Children of each row, in OID order.
        let mut columns_of: HashMap<usize, Vec<usize>> = HashMap::new();
        for (i, o) in objs.iter().enumerate() {
            if is_row(o) || o.resolved.table {
                continue;
            }
            if let Some(p) = parent(o)
                && is_row(&objs[p])
            {
                columns_of.entry(p).or_default().push(i);
            }
        }
        // Rows of each table.
        let mut rows_of: HashMap<usize, Vec<usize>> = HashMap::new();
        for (i, o) in objs.iter().enumerate() {
            if is_row(o)
                && let Some(p) = parent(o)
                && objs[p].resolved.table
            {
                rows_of.entry(p).or_default().push(i);
            }
        }
        let index_of = |row: &Obj| -> Vec<String> {
            let mut r = row;
            for _ in 0..4 {
                let Some(a) = &r.def.augments else { break };
                let target = by_name
                    .get(&(r.module.as_str(), a.as_str()))
                    .copied()
                    .or_else(|| objs.iter().position(|x| &x.name == a));
                match target {
                    Some(t) => r = &objs[t],
                    None => break,
                }
            }
            r.def.index.iter().map(|p| p.name.clone()).collect()
        };

        for (i, o) in objs.iter().enumerate() {
            if o.resolved.table {
                let Some(row_idx) = rows_of.get(&i).and_then(|v| v.first()).copied() else {
                    continue;
                };
                let row = &objs[row_idx];
                let mut columns = Vec::new();
                for &c in columns_of
                    .get(&row_idx)
                    .map(Vec::as_slice)
                    .unwrap_or_default()
                {
                    let co = &objs[c];
                    if !co.def.access.readable() || co.resolved.class == ObjectClass::Other {
                        continue;
                    }
                    if columns.len() >= MAX_COLUMNS {
                        cat.truncated = true;
                        break;
                    }
                    let (unit, scale, states) = value_facts(co);
                    columns.push(Column {
                        name: co.name.clone(),
                        oid: dotted(&co.oid),
                        class: co.resolved.class,
                        description: co.def.description.clone(),
                        unit,
                        scale,
                        states,
                    });
                }
                if columns.is_empty() {
                    continue;
                }
                if cat.tables.len() >= MAX_TABLES {
                    cat.truncated = true;
                    continue;
                }
                let name_column = pick_name_column(&columns);
                cat.tables.push(Table {
                    module: o.module.clone(),
                    name: o.name.clone(),
                    row: row.name.clone(),
                    oid: dotted(&o.oid),
                    description: o.def.description.clone(),
                    index: index_of(row),
                    columns,
                    name_column,
                });
            } else if !is_row(o)
                && o.def.access.readable()
                && o.resolved.class != ObjectClass::Other
                && parent(o).is_none_or(|p| !is_row(&objs[p]))
            {
                if cat.scalars.len() >= MAX_SCALARS {
                    cat.truncated = true;
                    continue;
                }
                let (unit, scale, states) = value_facts(o);
                let mut oid = o.oid.clone();
                oid.push(0);
                cat.scalars.push(Scalar {
                    module: o.module.clone(),
                    name: o.name.clone(),
                    oid: dotted(&oid),
                    class: o.resolved.class,
                    description: o.def.description.clone(),
                    unit,
                    scale,
                    states,
                });
            }
        }
        for info in &mut infos {
            info.scalars = cat.scalars.iter().filter(|s| s.module == info.name).count();
            info.tables = cat.tables.iter().filter(|t| t.module == info.name).count();
        }
        cat.modules = infos;
        cat
    }
}

struct Resolved {
    class: ObjectClass,
    enums: Vec<(i64, String)>,
    hint: Option<String>,
    table: bool,
    row: bool,
}

struct Obj<'a> {
    module: String,
    name: String,
    oid: Vec<u32>,
    def: &'a ObjectDef,
    resolved: Resolved,
}

fn dotted(oid: &[u32]) -> String {
    oid.iter().map(u32::to_string).collect::<Vec<_>>().join(".")
}

/// Unit, scale and state names of an object.
fn value_facts(o: &Obj) -> (Option<String>, f64, Vec<StateName>) {
    let mut unit = None;
    let mut scale = 1.0;
    if o.resolved.class.numeric() && o.resolved.class != ObjectClass::State {
        if let Some(u) = &o.def.units {
            let us = interpret_units(u);
            unit = us.unit;
            scale = us.scale;
        }
        if let Some(h) = o.resolved.hint.as_deref().and_then(hint_scale) {
            scale = h;
        }
        if o.resolved.class == ObjectClass::TimeTicks && unit.is_none() {
            unit = Some("s".into());
            scale = 0.01;
        }
    }
    let states = if o.resolved.class == ObjectClass::State {
        o.resolved
            .enums
            .iter()
            .map(|(value, label)| StateName {
                value: *value,
                label: label.clone(),
                health: health_of_state(label),
            })
            .collect()
    } else {
        Vec::new()
    };
    (unit, scale, states)
}

fn pick_name_column(columns: &[Column]) -> Option<String> {
    let texts = || columns.iter().filter(|c| c.class == ObjectClass::Text);
    for hint in ["descr", "name", "label", "alias", "title"] {
        if let Some(c) = texts().find(|c| c.name.to_lowercase().contains(hint)) {
            return Some(c.name.clone());
        }
    }
    texts().next().map(|c| c.name.clone())
}

// ---------------------------------------------------------------------------- resolver

struct Resolver<'a> {
    set: &'a MibSet,
    memo: HashMap<(String, String), Result<Vec<u32>, String>>,
    stack: Vec<(String, String)>,
}

impl Resolver<'_> {
    fn def_oid(&mut self, module: &str, d: &Def) -> Result<Vec<u32>, String> {
        self.lookup(module, &d.name, 0)
    }

    fn lookup(&mut self, module: &str, name: &str, depth: usize) -> Result<Vec<u32>, String> {
        if depth > self.set.limits.max_chain {
            return Err("the chain of names is too long".into());
        }
        let key = (module.to_owned(), name.to_owned());
        if let Some(r) = self.memo.get(&key) {
            return r.clone();
        }
        if self.stack.contains(&key) {
            return Err(format!("{name} is defined in terms of itself"));
        }
        let Some(entry) = self.set.modules.get(module) else {
            return Err(format!("the module {module} is not available"));
        };
        let result = if let Some(&idx) = entry.index.get(name) {
            self.stack.push(key.clone());
            let elems = entry.module.defs[idx].oid.clone();
            let r = self.eval(module, &elems, depth + 1);
            self.stack.pop();
            r
        } else if let Some(from) = entry.module.imports.get(name) {
            if self.set.modules.contains_key(from) {
                self.lookup(from, name, depth + 1)
            } else {
                Err(format!(
                    "{name} comes from {from}, which is not available; add that module"
                ))
            }
        } else if let Some(oid) = well_known(name) {
            Ok(oid)
        } else {
            Err(format!("{name} is neither defined nor imported"))
        };
        self.memo.insert(key, result.clone());
        result
    }

    fn eval(&mut self, module: &str, elems: &[OidElem], depth: usize) -> Result<Vec<u32>, String> {
        let mut out: Vec<u32> = Vec::new();
        for (i, e) in elems.iter().enumerate() {
            if i == 0 {
                match (&e.name, e.number) {
                    // `iso(1)` and `org(3)`: the number is the whole story.
                    (_, Some(n)) if e.module.is_none() && e.name.is_some() => out.push(n),
                    (None, Some(n)) => out.push(n),
                    (Some(name), _) => {
                        let m = e.module.as_deref().unwrap_or(module);
                        out.extend(self.lookup(m, name, depth + 1)?);
                    }
                    (None, None) => return Err("an arc is out of range".into()),
                }
            } else {
                match e.number {
                    Some(n) => out.push(n),
                    None => {
                        return Err(format!(
                            "{} has no number inside an object identifier value",
                            e.name.as_deref().unwrap_or("an element")
                        ));
                    }
                }
            }
            if out.len() > 128 {
                return Err("the object identifier has more than 128 arcs".into());
            }
        }
        Ok(out)
    }
}
