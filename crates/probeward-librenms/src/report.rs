//! What an import converted and what it left out, per operating system.

use serde::{Deserialize, Serialize};

/// How much of one definition made it into the template.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Detection and every sensor, processor and memory entry converted, and LibreNMS has no
    /// PHP discovery code for this system.
    Full,
    /// A template was made, but something was left out.
    Partial,
    /// No template: the detection rules could not be converted.
    None,
}

/// One part of a definition and what became of it.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Item {
    /// Where in the definition, such as `sensors.temperature[2]` or `detection[0]`.
    pub at: String,
    /// The object it reads, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oid: Option<String>,
    /// `None` when it converted; otherwise why not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<String>,
    /// Converted, with a difference worth knowing about.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl Item {
    pub fn converted(at: impl Into<String>, oid: Option<String>, notes: Vec<String>) -> Self {
        Self {
            at: at.into(),
            oid,
            skipped: None,
            notes,
        }
    }
    pub fn skipped(at: impl Into<String>, oid: Option<String>, why: impl Into<String>) -> Self {
        Self {
            at: at.into(),
            oid,
            skipped: Some(why.into()),
            notes: Vec::new(),
        }
    }
    pub fn is_skipped(&self) -> bool {
        self.skipped.is_some()
    }
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct OsReport {
    pub os: String,
    pub name: String,
    pub status: Status,
    pub template_id: Option<String>,
    pub detection: Vec<Item>,
    pub sensors: Vec<Item>,
    /// Parts of the definition that are not imported at all, such as inventory fields.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_imported: Vec<String>,
    /// PHP files in the checkout that discover more for this system; their results cannot be
    /// converted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub php_discovery: Vec<String>,
}

impl OsReport {
    pub fn sensors_converted(&self) -> usize {
        self.sensors.iter().filter(|i| !i.is_skipped()).count()
    }
    pub fn sensors_skipped(&self) -> usize {
        self.sensors.iter().filter(|i| i.is_skipped()).count()
    }
}

/// The whole import.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct ImportReport {
    pub upstream_version: Option<String>,
    pub systems: Vec<OsReport>,
    /// Files that could not be read or parsed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unreadable: Vec<String>,
}

impl ImportReport {
    pub fn count(&self, status: Status) -> usize {
        self.systems.iter().filter(|s| s.status == status).count()
    }

    /// A plain text summary, one line per system and a total.
    pub fn text(&self, detail: bool) -> String {
        let mut out = String::new();
        for s in &self.systems {
            let status = match s.status {
                Status::Full => "full",
                Status::Partial => "partial",
                Status::None => "none",
            };
            out.push_str(&format!(
                "{:<24} {:<8} {} sensors converted, {} skipped{}\n",
                s.os,
                status,
                s.sensors_converted(),
                s.sensors_skipped(),
                if s.php_discovery.is_empty() {
                    String::new()
                } else {
                    format!(", {} PHP discovery files", s.php_discovery.len())
                }
            ));
            if detail {
                for i in s.detection.iter().chain(&s.sensors) {
                    if let Some(why) = &i.skipped {
                        out.push_str(&format!("    skipped {}: {why}\n", i.at));
                    }
                    for n in &i.notes {
                        out.push_str(&format!("    note {}: {n}\n", i.at));
                    }
                }
                for n in &s.not_imported {
                    out.push_str(&format!("    not imported: {n}\n"));
                }
                for p in &s.php_discovery {
                    out.push_str(&format!("    PHP discovery: {p}\n"));
                }
            }
        }
        out.push_str(&format!(
            "{} systems: {} converted fully, {} partly, {} not at all\n",
            self.systems.len(),
            self.count(Status::Full),
            self.count(Status::Partial),
            self.count(Status::None)
        ));
        if !self.unreadable.is_empty() {
            out.push_str(&format!(
                "{} files could not be read:\n",
                self.unreadable.len()
            ));
            for u in &self.unreadable {
                out.push_str(&format!("    {u}\n"));
            }
        }
        out
    }
}
