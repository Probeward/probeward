//! Turning conversions into files: a preview first, written only when asked.
//!
//! A converted template is compared with the file already in the output directory. Nothing
//! changes on disk until [`apply`] runs, so a re-import against a newer LibreNMS release can
//! be read before it replaces what discovery uses.

use crate::convert::{Checkout, Conversion, convert_all};
use crate::report::ImportReport;
use probeward_sensors::templates::{DeviceTemplate, Templates};
use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};

/// The report written next to the templates.
pub const REPORT_FILE: &str = "import-report.json";

pub struct ImportOptions {
    pub out_dir: PathBuf,
    /// Systems to convert; all when empty.
    pub only: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    New,
    Changed,
    Unchanged,
    /// The converted template failed validation; nothing is written for it.
    Invalid,
}

pub struct PlannedFile {
    pub os: String,
    pub path: PathBuf,
    pub action: Action,
    /// What differs from the file on disk, for changed files; the validation error for
    /// invalid ones.
    pub changes: Vec<String>,
    pub yaml: String,
}

pub struct ImportPlan {
    pub out_dir: PathBuf,
    pub files: Vec<PlannedFile>,
    /// Files in the output directory that this import no longer produces. They are left in
    /// place; the administrator removes them.
    pub stale: Vec<PathBuf>,
    pub report: ImportReport,
}

impl ImportPlan {
    pub fn count(&self, action: Action) -> usize {
        self.files.iter().filter(|f| f.action == action).count()
    }

    /// The preview, one line per file that would change, and the totals.
    pub fn text(&self) -> String {
        let mut out = String::new();
        for f in &self.files {
            let what = match f.action {
                Action::New => "new",
                Action::Changed => "changed",
                Action::Unchanged => continue,
                Action::Invalid => "invalid",
            };
            out.push_str(&format!("{what:<8} {}\n", f.path.display()));
            for c in &f.changes {
                out.push_str(&format!("    {c}\n"));
            }
        }
        for s in &self.stale {
            out.push_str(&format!(
                "stale    {} (no longer produced; left in place)\n",
                s.display()
            ));
        }
        out.push_str(&format!(
            "{} new, {} changed, {} unchanged, {} invalid, {} stale, in {}\n",
            self.count(Action::New),
            self.count(Action::Changed),
            self.count(Action::Unchanged),
            self.count(Action::Invalid),
            self.stale.len(),
            self.out_dir.display()
        ));
        out
    }
}

/// Convert and compare with the output directory, without writing anything.
pub fn plan(co: &Checkout, opts: &ImportOptions) -> Result<ImportPlan, String> {
    let shipped = Templates::load_embedded().map_err(|e| e.to_string())?;
    let (conversions, report) = convert_all(co, &opts.only);
    let mut files = Vec::new();
    let mut produced = BTreeSet::new();
    for c in conversions {
        let Conversion { os, template, .. } = c;
        let Some(mut t) = template else { continue };
        let path = opts.out_dir.join(format!("{os}.yaml"));
        produced.insert(path.clone());
        let existing = read_existing(&path);
        let (action, changes) = match &existing {
            None => (Action::New, Vec::new()),
            Some(old) => {
                let mut same = old.clone();
                same.version = t.version;
                if same == t {
                    t.version = old.version;
                    (Action::Unchanged, Vec::new())
                } else {
                    t.version = old.version.saturating_add(1);
                    (Action::Changed, differences(old, &t))
                }
            }
        };
        let yaml = render(&t, co)?;
        let checked = shipped.clone().with_device_template_yaml(&yaml);
        let (action, changes) = match checked {
            Ok(_) => (action, changes),
            Err(e) => (Action::Invalid, vec![e.to_string()]),
        };
        files.push(PlannedFile {
            os,
            path,
            action,
            changes,
            yaml,
        });
    }
    let stale = if opts.only.is_empty() {
        existing_files(&opts.out_dir)
            .into_iter()
            .filter(|p| !produced.contains(p))
            .collect()
    } else {
        Vec::new()
    };
    Ok(ImportPlan {
        out_dir: opts.out_dir.clone(),
        files,
        stale,
        report,
    })
}

/// Write the new and changed files and the report. Each file is written in full to a
/// temporary name and renamed into place, so discovery never reads half a template.
pub fn apply(plan: &ImportPlan) -> Result<Vec<PathBuf>, String> {
    std::fs::create_dir_all(&plan.out_dir)
        .map_err(|e| format!("{}: {e}", plan.out_dir.display()))?;
    let mut written = Vec::new();
    for f in &plan.files {
        if matches!(f.action, Action::New | Action::Changed) {
            write_atomic(&f.path, f.yaml.as_bytes())?;
            written.push(f.path.clone());
        }
    }
    let report = serde_json::to_vec_pretty(&plan.report).map_err(|e| e.to_string())?;
    let path = plan.out_dir.join(REPORT_FILE);
    write_atomic(&path, &report)?;
    written.push(path);
    Ok(written)
}

fn write_atomic(path: &Path, body: &[u8]) -> Result<(), String> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| format!("{} has no file name", path.display()))?;
    let tmp = path.with_file_name(format!(".{name}.tmp"));
    let res = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(body)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("{}: {e}", path.display()));
    }
    Ok(())
}

fn read_existing(path: &Path) -> Option<DeviceTemplate> {
    let body = std::fs::read_to_string(path).ok()?;
    serde_norway::from_str(&body).ok()
}

fn existing_files(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().is_some_and(|x| x == "yaml") && p.is_file())
                .filter(|p| {
                    read_existing(p)
                        .is_some_and(|t| t.source.is_some_and(|s| s.origin == "librenms"))
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

/// The file as written: a header saying where it came from, then the template.
fn render(t: &DeviceTemplate, co: &Checkout) -> Result<String, String> {
    let body = serde_norway::to_string(t).map_err(|e| e.to_string())?;
    let version = co.version.as_deref().unwrap_or("an unknown version");
    let licence = co.licence.as_deref().unwrap_or("its own licence");
    let files = t
        .source
        .as_ref()
        .map(|s| s.files.join(", "))
        .unwrap_or_default();
    Ok(format!(
        "# Generated on this machine by `probeward admin import-librenms` from LibreNMS \
         {version}\n# ({files}), which is distributed under {licence}.\n# This file is not part \
         of Probeward. A re-import replaces it; edit a copy under another id instead.\n{body}"
    ))
}

/// What a re-import changes, in terms an administrator can check.
fn differences(old: &DeviceTemplate, new: &DeviceTemplate) -> Vec<String> {
    let mut out = Vec::new();
    if old.rules != new.rules {
        out.push("detection rules changed".to_owned());
    }
    if old.priority != new.priority {
        out.push(format!("priority {} -> {}", old.priority, new.priority));
    }
    if old.name != new.name {
        out.push(format!("name {:?} -> {:?}", old.name, new.name));
    }
    let key = |s: &probeward_sensors::templates::TemplateSensor| {
        format!(
            "{} {:?} {}",
            s.kind,
            s.name,
            s.params
                .get("class")
                .and_then(|c| c.as_str())
                .unwrap_or_default()
        )
    };
    let old_keys: Vec<String> = old.sensors.iter().map(key).collect();
    let new_keys: Vec<String> = new.sensors.iter().map(key).collect();
    for (i, s) in new.sensors.iter().enumerate() {
        match old_keys.iter().position(|k| *k == new_keys[i]) {
            None => out.push(format!("sensor added: {}", new_keys[i])),
            Some(j) if old.sensors[j] != *s => {
                let what = if old.sensors[j].channel_limits != s.channel_limits {
                    "limits"
                } else if old.sensors[j].expand != s.expand {
                    "objects, rows or limits read from the device"
                } else {
                    "parameters"
                };
                out.push(format!("sensor changed ({what}): {}", new_keys[i]));
            }
            Some(_) => {}
        }
    }
    for k in &old_keys {
        if !new_keys.contains(k) {
            out.push(format!("sensor removed: {k}"));
        }
    }
    if old
        .source
        .as_ref()
        .and_then(|s| s.upstream_version.as_ref())
        != new
            .source
            .as_ref()
            .and_then(|s| s.upstream_version.as_ref())
    {
        out.push(format!(
            "made from LibreNMS {} (was {})",
            new.source
                .as_ref()
                .and_then(|s| s.upstream_version.as_deref())
                .unwrap_or("unknown"),
            old.source
                .as_ref()
                .and_then(|s| s.upstream_version.as_deref())
                .unwrap_or("unknown")
        ));
    }
    if out.is_empty() {
        out.push("details changed".to_owned());
    }
    out
}
