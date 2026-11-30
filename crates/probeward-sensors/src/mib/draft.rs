//! From a choice in the catalogue to the parameters of a sensor.
//!
//! A scalar becomes an `snmp_custom_oid` sensor and a row of a table becomes an
//! `snmp_custom_table` sensor, each with the names, units, scales and state names the MIB
//! gives. Every draft is checked against the sensor registry, so one that comes out of here is
//! one the server will accept.

use super::set::{Catalogue, Column, ObjectClass, Scalar, StateName, Table};
use super::units::{channel_key, humanise};
use crate::registry::Registry;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// How to find the row of a table.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "snake_case")]
pub enum RowChoice {
    /// The arcs after the column, such as `3` or `1.4`.
    Index { index: String },
    /// The text a name column shows for the row. `name_column` is a column of the table; it
    /// defaults to the one the catalogue suggests.
    Name {
        name: String,
        #[serde(default)]
        name_column: Option<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Selection {
    Scalar {
        name: String,
        #[serde(default)]
        module: Option<String>,
    },
    Table {
        /// The table object or its row object.
        table: String,
        #[serde(default)]
        module: Option<String>,
        columns: Vec<String>,
        row: RowChoice,
    },
}

/// A sensor ready to be created.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Draft {
    pub kind: String,
    pub name: String,
    pub params: Value,
    /// Things worth knowing before creating it, such as that a counter is read raw.
    pub notes: Vec<String>,
}

/// Why one selection gave no sensor.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DraftError {
    /// Position in the list of selections.
    pub index: usize,
    pub message: String,
}

fn one<'a, T>(
    found: Vec<&'a T>,
    what: &str,
    name: &str,
    module_of: impl Fn(&T) -> &str,
) -> Result<&'a T, String> {
    match found.as_slice() {
        [x] => Ok(x),
        [] => Err(format!("there is no {what} named {name} in the catalogue")),
        many => Err(format!(
            "{name} exists in {}; say which module",
            many.iter()
                .map(|x| module_of(x))
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

impl Catalogue {
    pub fn find_scalar(&self, name: &str, module: Option<&str>) -> Result<&Scalar, String> {
        one(
            self.scalars
                .iter()
                .filter(|s| s.name == name && module.is_none_or(|m| s.module == m))
                .collect(),
            "scalar",
            name,
            |s| &s.module,
        )
    }

    pub fn find_table(&self, name: &str, module: Option<&str>) -> Result<&Table, String> {
        one(
            self.tables
                .iter()
                .filter(|t| {
                    (t.name == name || t.row == name) && module.is_none_or(|m| t.module == m)
                })
                .collect(),
            "table",
            name,
            |t| &t.module,
        )
    }
}

fn value_map(states: &[StateName]) -> Value {
    Value::Array(
        states
            .iter()
            .map(|s| {
                let mut m = Map::new();
                m.insert("value".into(), json!(s.value));
                m.insert("label".into(), json!(s.label));
                if let Some(h) = s.health {
                    m.insert(
                        "health".into(),
                        serde_json::to_value(h).unwrap_or(Value::Null),
                    );
                }
                Value::Object(m)
            })
            .collect(),
    )
}

fn class_notes(class: ObjectClass, notes: &mut Vec<String>, what: &str) {
    match class {
        ObjectClass::Counter => notes.push(format!(
            "{what} is a counter. The sensor reports its raw value, which only grows, not a rate."
        )),
        ObjectClass::Text => notes.push(format!(
            "{what} is text. The sensor shows it in its message and has no number to graph."
        )),
        ObjectClass::ObjectId | ObjectClass::Address | ObjectClass::Bits => notes.push(format!(
            "{what} is not a number. The sensor shows it in its message."
        )),
        _ => {}
    }
}

fn scalar_draft(s: &Scalar) -> Draft {
    let mut p = Map::new();
    p.insert("oid".into(), json!(s.oid));
    p.insert("name".into(), json!(humanise(&s.name)));
    if let Some(u) = &s.unit {
        p.insert("unit".into(), json!(u));
    }
    if (s.scale - 1.0).abs() > f64::EPSILON {
        p.insert("scale".into(), json!(s.scale));
    }
    if !s.states.is_empty() {
        p.insert("value_map".into(), value_map(&s.states));
    }
    let mut notes = Vec::new();
    class_notes(s.class, &mut notes, &s.name);
    Draft {
        kind: "snmp_custom_oid".into(),
        name: humanise(&s.name),
        params: Value::Object(p),
        notes,
    }
}

/// A table's name without its `Table` or `Entry` ending.
fn table_title(t: &Table) -> String {
    let base = t
        .name
        .strip_suffix("Table")
        .or_else(|| t.name.strip_suffix("Entry"))
        .filter(|b| !b.is_empty())
        .unwrap_or(&t.name);
    humanise(base)
}

fn column_json(c: &Column, key: &str) -> Value {
    let mut m = Map::new();
    m.insert("key".into(), json!(key));
    m.insert("oid".into(), json!(c.oid));
    m.insert("name".into(), json!(humanise(&c.name)));
    if let Some(u) = &c.unit {
        m.insert("unit".into(), json!(u));
    }
    if (c.scale - 1.0).abs() > f64::EPSILON {
        m.insert("scale".into(), json!(c.scale));
    }
    Value::Object(m)
}

fn table_draft(t: &Table, columns: &[String], row: &RowChoice) -> Result<Draft, String> {
    if columns.is_empty() {
        return Err("choose at least one column".into());
    }
    if columns.len() > 30 {
        return Err("a sensor reads at most 30 columns; make two sensors".into());
    }
    let mut chosen: Vec<&Column> = Vec::new();
    for name in columns {
        let c = t
            .columns
            .iter()
            .find(|c| &c.name == name)
            .ok_or_else(|| format!("{} has no column {name}", t.name))?;
        if chosen.iter().any(|x| x.name == c.name) {
            return Err(format!("column {name} is chosen twice"));
        }
        chosen.push(c);
    }
    let mut keys: Vec<String> = Vec::new();
    for c in &chosen {
        let mut k = channel_key(&c.name);
        if k == "columns_read" {
            k = "columns_read_value".into();
        }
        let base = k.clone();
        let mut n = 2;
        while keys.contains(&k) {
            let suffix = format!("_{n}");
            k = format!("{}{suffix}", &base[..base.len().min(40 - suffix.len())]);
            n += 1;
        }
        keys.push(k);
    }
    let mut p = Map::new();
    let label = match row {
        RowChoice::Index { index } => {
            p.insert("row_index".into(), json!(index.trim()));
            index.trim().to_owned()
        }
        RowChoice::Name { name, name_column } => {
            let col_name = name_column
                .as_deref()
                .or(t.name_column.as_deref())
                .ok_or_else(|| {
                    format!(
                        "{} has no text column to find a row by name; choose the row by index",
                        t.name
                    )
                })?;
            let col = t
                .columns
                .iter()
                .find(|c| c.name == col_name)
                .ok_or_else(|| format!("{} has no column {col_name}", t.name))?;
            p.insert("name_column".into(), json!(col.oid));
            p.insert("row_name".into(), json!(name));
            name.clone()
        }
    };
    p.insert(
        "columns".into(),
        Value::Array(
            chosen
                .iter()
                .zip(&keys)
                .map(|(c, k)| column_json(c, k))
                .collect(),
        ),
    );
    let mut notes = Vec::new();
    for c in &chosen {
        class_notes(c.class, &mut notes, &c.name);
        if !c.class.numeric() && c.class != ObjectClass::Text {
            notes.push(format!(
                "{} cannot be read as a number by a table sensor.",
                c.name
            ));
        }
    }
    notes.dedup();
    let mut name = format!("{}: {label}", table_title(t));
    name.truncate(name.char_indices().nth(120).map_or(name.len(), |(i, _)| i));
    Ok(Draft {
        kind: "snmp_custom_table".into(),
        name,
        params: Value::Object(p),
        notes,
    })
}

/// Make the sensors for a list of selections. The drafts that came out right are returned
/// with the errors of the ones that did not.
pub fn drafts(cat: &Catalogue, selections: &[Selection]) -> (Vec<Draft>, Vec<DraftError>) {
    let registry = Registry::new();
    let mut out = Vec::new();
    let mut errors = Vec::new();
    for (index, sel) in selections.iter().enumerate() {
        let made = match sel {
            Selection::Scalar { name, module } => {
                cat.find_scalar(name, module.as_deref()).map(scalar_draft)
            }
            Selection::Table {
                table,
                module,
                columns,
                row,
            } => cat
                .find_table(table, module.as_deref())
                .and_then(|t| table_draft(t, columns, row)),
        };
        match made {
            Ok(d) => match registry.validate(&d.kind, &d.params) {
                Ok(()) => out.push(d),
                Err(e) => errors.push(DraftError {
                    index,
                    message: e.to_string(),
                }),
            },
            Err(message) => errors.push(DraftError { index, message }),
        }
    }
    (out, errors)
}
