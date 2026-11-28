//! One LibreNMS operating system definition to one Probeward device template.
//!
//! The meaning follows LibreNMS 26.x: `LibreNMS/Modules/Core.php` for detection,
//! `includes/discovery/functions.inc.php` and `LibreNMS/Device/YamlDiscovery.php` for sensors,
//! processors and memory. Each part is either converted with the same meaning or skipped
//! with the reason.

use crate::mib::MibIndex;
use crate::pcre;
use crate::report::{ImportReport, Item, OsReport, Status};
use probeward_model::Limits;
use probeward_sensors::templates::{
    CompareOp, Condition, DeviceTemplate, Expansion, MatchRules, Protocol, Role, RowLimits,
    RowSkip, RowValue, SnmpGetCheck, SnmpTable, TemplateSensor, TemplateSource,
};
use regex::Regex;
use serde_json::{Map, Value as Json, json};
use serde_norway::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// Definition files larger than this are not read.
const MAX_DEFINITION_BYTES: u64 = 4 * 1024 * 1024;
/// Rows a converted table may turn into sensors.
const ROWS_PER_TABLE: u32 = 128;

/// Priorities of converted templates. LibreNMS takes the first definition that matches, in
/// file name order, trying those that need no further request first, then those that read
/// objects (`snmpget`, `snmpwalk`), and the catch-all ones for AirOS, FreeBSD and Linux last.
/// Each converted template gets its own priority so that the highest-priority match is the
/// one LibreNMS would pick: the first band counts down from `PRIORITY_FAST`, the second from
/// `PRIORITY_SLOW`. Both bands rank above every shipped template, so that an appliance built
/// on Linux is named for what it is. Of the catch-all ones, AirOS and FreeBSD rank just above
/// the shipped Linux template (80), which matches neither; LibreNMS's own Linux definition
/// ranks below it, so a plain Linux host keeps the shipped template.
pub const PRIORITY_FAST: u32 = 2999;
pub const PRIORITY_SLOW: u32 = 1999;
/// Systems in one band beyond this share the band's lowest priority.
const BAND: u32 = 999;
const GENERIC_OSES: &[(&str, u32)] = &[("airos", 82), ("freebsd", 81), ("linux", 60)];

/// A LibreNMS checkout opened for reading.
pub struct Checkout {
    pub root: PathBuf,
    /// The release (`26.10.2`), with the commit when the checkout is a git clone.
    pub version: Option<String>,
    pub licence: Option<String>,
    mibs: Option<MibIndex>,
    order: std::sync::OnceLock<BTreeMap<String, u32>>,
}

impl Checkout {
    pub fn open(root: &Path) -> Result<Checkout, String> {
        let det = root.join("resources/definitions/os_detection");
        if !det.is_dir() {
            return Err(format!(
                "{} is not a LibreNMS checkout: resources/definitions/os_detection is missing",
                root.display()
            ));
        }
        let mibs = MibIndex::open(&root.join("mibs")).ok();
        Ok(Checkout {
            root: root.to_path_buf(),
            version: detect_version(root),
            licence: detect_licence(root),
            mibs,
            order: std::sync::OnceLock::new(),
        })
    }

    /// The priority each system's template gets, from the order LibreNMS tries them in. It
    /// is worked out over the whole checkout, so converting a few systems gives them the
    /// same priorities as converting all of them.
    pub fn priority(&self, os: &str) -> u32 {
        let order = self.order.get_or_init(|| {
            let mut fast = PRIORITY_FAST;
            let mut slow = PRIORITY_SLOW;
            let mut out = BTreeMap::new();
            for name in self.os_names() {
                if let Some(&(_, p)) = GENERIC_OSES.iter().find(|(g, _)| *g == name) {
                    out.insert(name, p);
                    continue;
                }
                let det = self
                    .root
                    .join(format!("resources/definitions/os_detection/{name}.yaml"));
                let deferred = read_yaml(&det).ok().flatten().is_some_and(|(v, _)| {
                    get(&v, "discovery")
                        .map(list)
                        .unwrap_or_default()
                        .iter()
                        .any(|g| {
                            g.as_mapping().is_some_and(|m| {
                                m.keys()
                                    .any(|k| matches!(k.as_str(), Some("snmpget" | "snmpwalk")))
                            })
                        })
                });
                let slot = if deferred { &mut slow } else { &mut fast };
                out.insert(name, *slot);
                let floor = if deferred {
                    PRIORITY_SLOW - BAND
                } else {
                    PRIORITY_FAST - BAND
                };
                *slot = slot.saturating_sub(1).max(floor);
            }
            out
        });
        order.get(os).copied().unwrap_or(PRIORITY_SLOW - BAND)
    }

    /// The systems with a detection file, in the order LibreNMS reads them: by file name,
    /// byte by byte (`allied-tq.yaml` before `allied.yaml`).
    pub fn os_names(&self) -> Vec<String> {
        let mut out: Vec<String> =
            std::fs::read_dir(self.root.join("resources/definitions/os_detection"))
                .map(|rd| {
                    rd.filter_map(|e| e.ok())
                        .filter_map(|e| {
                            let p = e.path();
                            (p.extension().is_some_and(|x| x == "yaml"))
                                .then(|| p.file_stem().map(|s| s.to_string_lossy().into_owned()))
                                .flatten()
                        })
                        .filter(|n| valid_os_name(n))
                        .collect()
                })
                .unwrap_or_default();
        out.sort_by(|a, b| format!("{a}.yaml").cmp(&format!("{b}.yaml")));
        out
    }

    pub fn mib_modules(&self) -> usize {
        self.mibs.as_ref().map_or(0, MibIndex::module_count)
    }
}

fn valid_os_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn detect_version(root: &Path) -> Option<String> {
    let release = std::fs::read_to_string(root.join("LibreNMS/Util/Version.php"))
        .ok()
        .and_then(|t| {
            regex::Regex::new(r"VERSION\s*=\s*'([^']{1,40})'")
                .ok()?
                .captures(&t)
                .map(|c| c[1].to_owned())
        });
    let commit = git_commit(root);
    match (release, commit) {
        (Some(r), Some(c)) => Some(format!("{r} (git {c})")),
        (Some(r), None) => Some(r),
        (None, Some(c)) => Some(format!("git {c}")),
        (None, None) => None,
    }
}

fn git_commit(root: &Path) -> Option<String> {
    let git = root.join(".git");
    let head = std::fs::read_to_string(git.join("HEAD")).ok()?;
    let head = head.trim();
    let sha = if let Some(r) = head.strip_prefix("ref: ") {
        if r.contains("..") {
            return None;
        }
        std::fs::read_to_string(git.join(r))
            .ok()
            .map(|s| s.trim().to_owned())
            .or_else(|| {
                std::fs::read_to_string(git.join("packed-refs"))
                    .ok()?
                    .lines()
                    .find(|l| l.ends_with(r))
                    .and_then(|l| l.split_whitespace().next().map(str::to_owned))
            })?
    } else {
        head.to_owned()
    };
    (sha.len() >= 12 && sha.chars().all(|c| c.is_ascii_hexdigit())).then(|| sha[..12].to_owned())
}

fn detect_licence(root: &Path) -> Option<String> {
    let text = std::fs::read_to_string(root.join("composer.json")).ok()?;
    let v: Json = serde_json::from_str(&text).ok()?;
    v.get("license")
        .and_then(Json::as_str)
        .filter(|l| l.len() < 64)
        .map(str::to_owned)
}

/// The result for one system.
pub struct Conversion {
    pub os: String,
    pub template: Option<DeviceTemplate>,
    pub report: OsReport,
}

/// Convert every system, or those named in `only`.
pub fn convert_all(co: &Checkout, only: &[String]) -> (Vec<Conversion>, ImportReport) {
    let mut out = Vec::new();
    let mut unreadable = Vec::new();
    for os in co.os_names() {
        if !only.is_empty() && !only.contains(&os) {
            continue;
        }
        match convert_os(co, &os) {
            Ok(c) => out.push(c),
            Err(e) => unreadable.push(e),
        }
    }
    for wanted in only {
        if !out.iter().any(|c| &c.os == wanted)
            && !unreadable.iter().any(|u| u.contains(wanted.as_str()))
        {
            unreadable.push(format!("{wanted}: no such system in the checkout"));
        }
    }
    let report = ImportReport {
        upstream_version: co.version.clone(),
        systems: out.iter().map(|c| c.report.clone()).collect(),
        unreadable,
    };
    (out, report)
}

fn read_yaml(path: &Path) -> Result<Option<(Value, Vec<u8>)>, String> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    if meta.len() > MAX_DEFINITION_BYTES {
        return Err(format!(
            "{}: larger than {MAX_DEFINITION_BYTES} bytes",
            path.display()
        ));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let v: Value =
        serde_norway::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Some((v, bytes)))
}

/// Text of a scalar the way PHP turns it into a string.
fn text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(true) => Some("1".to_owned()),
        Value::Bool(false) => Some(String::new()),
        Value::Tagged(t) => text(&t.value),
        _ => None,
    }
}

fn number(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => probeward_sensors::discovery::compare::number(s),
        _ => None,
    }
}

fn list(v: &Value) -> Vec<&Value> {
    match v {
        Value::Sequence(s) => s.iter().collect(),
        other => vec![other],
    }
}

fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_mapping().and_then(|m| m.get(key))
}

struct Ctx<'a> {
    os: &'a str,
    prefer: Vec<String>,
    mibs: Option<&'a MibIndex>,
}

/// A resolved name: the dotted OID, and whether the name already named an instance (`.0`).
struct Resolved {
    oid: String,
    instance: bool,
}

impl Ctx<'_> {
    /// `MIB::name`, `name` (looked up in `module`), `MIB::name.0` or a dotted number.
    fn resolve(&self, raw: &str, module: Option<&str>) -> Result<Resolved, String> {
        let raw = raw.trim();
        let numeric = raw.trim_start_matches('.');
        if !numeric.is_empty() && numeric.chars().all(|c| c.is_ascii_digit() || c == '.') {
            if probeward_sensors::proto::snmp::Oid::parse(numeric).is_none() {
                return Err(format!("{raw} is not a valid OID"));
            }
            return Ok(Resolved {
                oid: numeric.to_owned(),
                instance: false,
            });
        }
        let (m, rest) = match raw.split_once("::") {
            Some((m, r)) => (m, r),
            None => match module {
                Some(m) => (m, raw),
                None => return Err(format!("{raw} names no MIB module to look it up in")),
            },
        };
        let (name, suffix) = match rest.split_once('.') {
            Some((n, s)) if !s.is_empty() && s.chars().all(|c| c.is_ascii_digit() || c == '.') => {
                (n, Some(s))
            }
            Some(_) => return Err(format!("{raw} has an index this importer cannot read")),
            None => (rest, None),
        };
        let Some(mibs) = self.mibs else {
            return Err(format!("{raw}: the checkout has no MIB directory"));
        };
        let base = mibs
            .resolve(m, name, &self.prefer)
            .map_err(|e| format!("{raw} does not resolve: {e}"))?;
        Ok(match suffix {
            Some(s) => Resolved {
                oid: format!("{base}.{}", s.trim_matches('.')),
                instance: true,
            },
            None => Resolved {
                oid: base,
                instance: false,
            },
        })
    }
}

fn module_of(name: &str) -> Option<&str> {
    name.split_once("::").map(|(m, _)| m)
}

/// Convert one system.
pub fn convert_os(co: &Checkout, os: &str) -> Result<Conversion, String> {
    let det_rel = format!("resources/definitions/os_detection/{os}.yaml");
    let disc_rel = format!("resources/definitions/os_discovery/{os}.yaml");
    let Some((det, det_bytes)) = read_yaml(&co.root.join(&det_rel))? else {
        return Err(format!("{det_rel}: missing"));
    };
    let disc = read_yaml(&co.root.join(&disc_rel))?;

    let name = get(&det, "text")
        .and_then(text)
        .filter(|t| !t.trim().is_empty())
        .unwrap_or_else(|| os.to_owned());
    // LibreNMS searches the definition's mib_dir, the directory named after the system and the
    // one named after its group, besides the root.
    let mut prefer: Vec<String> = get(&det, "mib_dir")
        .map(|v| list(v).into_iter().filter_map(text).collect())
        .unwrap_or_default();
    prefer.push(os.to_owned());
    prefer.extend(get(&det, "group").and_then(text));
    prefer.retain(|d| !d.is_empty() && !d.contains("..") && !d.starts_with('/'));
    prefer.dedup();
    let ctx = Ctx {
        os,
        prefer,
        mibs: co.mibs.as_ref(),
    };

    let (any, detection) = convert_detection(&ctx, &det);
    let mut sensors_report = Vec::new();
    let mut not_imported = Vec::new();
    let mut converted: Vec<TemplateSensor> = Vec::new();
    if let Some((disc, _)) = &disc {
        convert_discovery(
            &ctx,
            disc,
            &mut converted,
            &mut sensors_report,
            &mut not_imported,
        );
    }
    let group = get(&det, "group").and_then(text);
    let php_discovery = php_files(&co.root, os, group.as_deref());

    let template = (!any.is_empty()).then(|| {
        let mut files = vec![det_rel.clone()];
        let mut hasher = Sha256::new();
        hasher.update(&det_bytes);
        if let Some((_, b)) = &disc {
            files.push(disc_rel.clone());
            hasher.update(b);
        }
        let mut sensors = baseline();
        sensors.extend(converted);
        DeviceTemplate {
            id: crate::template_id(os),
            version: 1,
            name: name.clone(),
            description: format!(
                "Converted from the LibreNMS definition of {os} ({name}). Baseline SNMP sensors \
                 are added to what the definition discovers."
            ),
            role: Role::Primary,
            priority: co.priority(os),
            rules: MatchRules {
                all: Vec::new(),
                any,
            },
            protocol_chain: vec![Protocol::Snmp, Protocol::Icmp],
            sensors,
            source: Some(TemplateSource {
                origin: "librenms".to_owned(),
                files,
                upstream_version: co.version.clone(),
                sha256: Some(data_encoding::HEXLOWER.encode(&hasher.finalize())),
                licence: co.licence.clone(),
            }),
        }
    });

    let status = if template.is_none() {
        Status::None
    } else if detection
        .iter()
        .chain(&sensors_report)
        .any(|i| i.is_skipped() || !i.notes.is_empty())
        || !php_discovery.is_empty()
    {
        Status::Partial
    } else {
        Status::Full
    };
    Ok(Conversion {
        os: os.to_owned(),
        report: OsReport {
            os: os.to_owned(),
            name,
            status,
            template_id: template.as_ref().map(|t| t.id.clone()),
            detection,
            sensors: sensors_report,
            not_imported,
            php_discovery,
        },
        template,
    })
}

/// The sensors every converted template starts with, as the generic SNMP template has them.
fn baseline() -> Vec<TemplateSensor> {
    const BASE: &str = r#"
- kind: ping
  name: Ping
  when:
    - icmp_reachable: true
- kind: snmp_uptime
  name: Uptime
  when:
    - snmp_supports: uptime
- kind: snmp_cpu
  name: CPU load
  when:
    - snmp_supports: cpu
- kind: snmp_memory
  name: Memory
  when:
    - snmp_supports: memory
- kind: snmp_interface
  name: "Interface {if_name}"
  expand: snmp_interfaces
"#;
    serde_norway::from_str(BASE).unwrap_or_default()
}

fn studly(os: &str) -> String {
    os.split(['_', '-', ' '])
        .map(|p| {
            let mut c = p.chars();
            match c.next() {
                Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
                None => String::new(),
            }
        })
        .collect()
}

/// PHP files that discover more for this system than its YAML says.
fn php_files(root: &Path, os: &str, group: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    let names: Vec<&str> = std::iter::once(os).chain(group).collect();
    let sensors = root.join("includes/discovery/sensors");
    if let Ok(rd) = std::fs::read_dir(&sensors) {
        let mut dirs: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
        dirs.sort();
        for d in dirs.into_iter().filter(|d| d.is_dir()) {
            for n in &names {
                let f = d.join(format!("{n}.inc.php"));
                if f.is_file() {
                    out.push(rel(root, &f));
                }
            }
        }
    }
    for module in ["processors", "mempools", "storage"] {
        for n in &names {
            let f = root.join(format!("includes/discovery/{module}/{n}.inc.php"));
            if f.is_file() {
                out.push(rel(root, &f));
            }
        }
    }
    let class = root.join(format!("LibreNMS/OS/{}.php", studly(os)));
    if let Ok(code) = std::fs::read_to_string(&class) {
        // Only classes that discover something matter; many just adjust the polled
        // inventory.
        let discovers =
            regex::Regex::new(r"function\s+discover[A-Z]\w*\s*\(").is_ok_and(|r| r.is_match(&code));
        if discovers {
            out.push(rel(root, &class));
        }
    }
    out
}

fn rel(root: &Path, p: &Path) -> String {
    p.strip_prefix(root).unwrap_or(p).display().to_string()
}

// ------------------------------------------------------------------------------ detection

/// The detection groups as `any` conditions, and their report.
fn convert_detection(ctx: &Ctx, det: &Value) -> (Vec<Condition>, Vec<Item>) {
    let mut any = Vec::new();
    let mut items = Vec::new();
    let groups = get(det, "discovery").map(list).unwrap_or_default();
    if groups.is_empty() {
        items.push(Item::skipped(
            "detection",
            None,
            "the definition has no detection rules",
        ));
    }
    for (gi, g) in groups.into_iter().enumerate() {
        let at = format!("detection[{gi}]");
        let Some(map) = g.as_mapping() else {
            items.push(Item::skipped(at, None, "a detection group is not a map"));
            continue;
        };
        let mut all = Vec::new();
        let mut failed = None;
        for (k, v) in map {
            let Some(key) = k.as_str() else {
                failed = Some("a detection key is not text".to_owned());
                break;
            };
            match detection_key(ctx, key, v) {
                Ok(Some(c)) => all.push(c),
                Ok(None) => {}
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            }
        }
        match failed {
            // A group that cannot be converted whole is dropped whole, so a converted
            // template never matches more than the definition does.
            Some(why) => items.push(Item::skipped(at, None, why)),
            None if all.is_empty() => items.push(Item::skipped(at, None, "the group is empty")),
            None => {
                items.push(Item::converted(at, None, Vec::new()));
                any.push(if all.len() == 1 {
                    all.remove(0)
                } else {
                    Condition::AllOf(all)
                });
            }
        }
    }
    (any, items)
}

fn one_or_any(mut list: Vec<Condition>) -> Option<Condition> {
    match list.len() {
        0 => None,
        1 => Some(list.remove(0)),
        _ => Some(Condition::AnyOf(list)),
    }
}

fn detection_key(ctx: &Ctx, key: &str, v: &Value) -> Result<Option<Condition>, String> {
    let (base, except) = match key.strip_suffix("_except") {
        Some(b) => (b, true),
        None => (key, false),
    };
    let texts = || -> Result<Vec<String>, String> {
        list(v)
            .into_iter()
            .map(|x| text(x).ok_or_else(|| format!("{key} has a value that is not text")))
            .collect()
    };
    let cond = match base {
        "sysObjectID" => {
            let mut out = Vec::new();
            for t in texts()?.into_iter().filter(|t| !t.is_empty()) {
                let dotted = format!(".{}", t.trim().trim_start_matches('.'));
                if !dotted[1..].chars().all(|c| c.is_ascii_digit() || c == '.') {
                    return Err(format!("sysObjectID {t:?} is not a dotted number"));
                }
                out.push(Condition::SysObjectIdStartsWith(dotted));
            }
            // LibreNMS treats a list without usable entries as never matching.
            one_or_any(out).unwrap_or(Condition::AnyOf(vec![Condition::SnmpReachable(false)]))
        }
        "sysDescr" => one_or_any(
            texts()?
                .into_iter()
                .filter(|t| !t.is_empty())
                .map(Condition::SysDescrContains)
                .collect(),
        )
        .unwrap_or(Condition::AnyOf(vec![Condition::SnmpReachable(false)])),
        "sysDescr_regex" | "sysObjectID_regex" => {
            let mut out = Vec::new();
            for p in texts()? {
                let r = pcre::translate(&p)?;
                out.push(if base == "sysDescr_regex" {
                    Condition::SysDescrRegex(r)
                } else {
                    Condition::SysObjectIdRegex(r)
                });
            }
            one_or_any(out).ok_or_else(|| format!("{key} lists no pattern"))?
        }
        "snmpget" => snmpget(ctx, v)?,
        "snmpwalk" => {
            return Err("snmpwalk checks are not converted: they walk a whole subtree".into());
        }
        other => {
            return Err(format!(
                "the detection key {other} is not known to the importer"
            ));
        }
    };
    Ok(Some(if except {
        Condition::Not(Box::new(cond))
    } else {
        cond
    }))
}

fn snmpget(ctx: &Ctx, v: &Value) -> Result<Condition, String> {
    let Some(map) = v.as_mapping() else {
        return Err("snmpget is not a map".into());
    };
    for k in map.keys() {
        match k.as_str() {
            Some("oid" | "op" | "value" | "mib_dir" | "mib") => {}
            Some("options") => {
                return Err("snmpget with net-snmp options changes how the value reads".into());
            }
            _ => return Err("snmpget has a key the importer does not know".into()),
        }
    }
    let oid_text = get(v, "oid").and_then(text).ok_or("snmpget has no oid")?;
    let mut sub = Ctx {
        os: ctx.os,
        prefer: ctx.prefer.clone(),
        mibs: ctx.mibs,
    };
    if let Some(d) = get(v, "mib_dir").and_then(text) {
        sub.prefer.insert(0, d);
    }
    let oid = sub.resolve(&oid_text, get(v, "mib").and_then(text).as_deref())?;
    let op = get(v, "op")
        .and_then(text)
        .unwrap_or_else(|| "contains".into());
    let value = get(v, "value").ok_or("snmpget has no value")?;
    let (op, values) = comparison(&op, value)?;
    Ok(Condition::SnmpGet(SnmpGetCheck {
        oid: oid.oid,
        op,
        value: values,
    }))
}

/// A LibreNMS comparison (`Compare::values`) as an operator and values. A boolean compared with
/// `=` or `!=` is PHP truthiness: empty, `0` and a missing object are false.
fn comparison(op: &str, value: &Value) -> Result<(CompareOp, Vec<String>), String> {
    let falsy = || vec![String::new(), "0".to_owned()];
    if let Value::Bool(b) = value {
        return match (op, *b) {
            ("exists", b) => Ok((CompareOp::Exists, vec![b.to_string()])),
            ("=" | "==", true) | ("!=" | "!==", false) => Ok((CompareOp::NotIn, falsy())),
            ("=" | "==", false) | ("!=" | "!==", true) => Ok((CompareOp::In, falsy())),
            _ => Err(format!("comparing with a boolean by {op} is not converted")),
        };
    }
    let values: Vec<String> = match value {
        Value::Sequence(s) => s
            .iter()
            .map(|x| text(x).ok_or_else(|| "a compared value is not text".to_owned()))
            .collect::<Result<_, _>>()?,
        other => vec![text(other).ok_or("a compared value is not text")?],
    };
    let single = |op: CompareOp| -> Result<(CompareOp, Vec<String>), String> {
        if values.len() == 1 {
            Ok((op, values.clone()))
        } else {
            Err("a list compared by an equality or ordering operator is not converted".into())
        }
    };
    match op {
        "=" => single(CompareOp::Eq),
        "!=" => single(CompareOp::Ne),
        // Strict after both sides are cast to numbers: it differs from `=` only when one side
        // is written as a whole number and the other with a decimal point.
        "==" => single(CompareOp::Eq),
        "!==" => single(CompareOp::Ne),
        ">=" => single(CompareOp::Ge),
        "<=" => single(CompareOp::Le),
        ">" => single(CompareOp::Gt),
        "<" => single(CompareOp::Lt),
        "contains" => Ok((CompareOp::Contains, values)),
        "not_contains" => Ok((CompareOp::NotContains, values)),
        "starts" => Ok((CompareOp::Starts, values)),
        "not_starts" => Ok((CompareOp::NotStarts, values)),
        "ends" => Ok((CompareOp::Ends, values)),
        "not_ends" => Ok((CompareOp::NotEnds, values)),
        "regex" | "not_regex" => {
            let translated = values
                .iter()
                .map(|p| pcre::translate(p))
                .collect::<Result<Vec<_>, _>>()?;
            Ok((
                if op == "regex" {
                    CompareOp::Regex
                } else {
                    CompareOp::NotRegex
                },
                translated,
            ))
        }
        "in_array" => Ok((CompareOp::In, values)),
        "not_in_array" => Ok((CompareOp::NotIn, values)),
        "exists" => Ok((
            CompareOp::Exists,
            vec![if values.first().is_some_and(|v| v == "1" || v == "true") {
                "true".into()
            } else {
                "false".into()
            }],
        )),
        other => Err(format!("the comparison {other:?} is not known")),
    }
}

// ------------------------------------------------------------------------------ discovery

/// LibreNMS sensor classes and the unit Probeward shows for each.
fn unit_of(class: &str) -> Option<&'static str> {
    Some(match class {
        "airflow" => "cfm",
        "ber" | "count" | "eer" | "power_factor" | "quality_factor" | "state" => "",
        "charge" | "humidity" | "load" | "loss" | "percent" => "%",
        "chromatic_dispersion" => "ps/nm",
        "cooling" | "power" => "W",
        "current" => "A",
        "dbm" | "signal" => "dBm",
        "delay" => "s",
        "fanspeed" => "rpm",
        "frequency" => "Hz",
        "power_consumed" => "kWh",
        "pressure" => "kPa",
        "runtime" => "min",
        "tv_signal" => "dBmV",
        "bitrate" => "bit/s",
        "snr" | "signal_loss" => "dB",
        "temperature" => "°C",
        "voltage" => "V",
        "waterflow" => "l/m",
        _ => return None,
    })
}

fn label_of(class: &str) -> String {
    let t = class.replace('_', " ");
    let mut c = t.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => t,
    }
}

fn convert_discovery(
    ctx: &Ctx,
    disc: &Value,
    out: &mut Vec<TemplateSensor>,
    report: &mut Vec<Item>,
    not_imported: &mut Vec<String>,
) {
    let Some(modules) = get(disc, "modules").and_then(Value::as_mapping) else {
        return;
    };
    for (m, body) in modules {
        let Some(m) = m.as_str() else { continue };
        match m {
            "sensors" => {
                let Some(classes) = body.as_mapping() else {
                    continue;
                };
                for (class, def) in classes {
                    let Some(class) = class.as_str() else {
                        continue;
                    };
                    if matches!(class, "additional_oids" | "pre-cache") {
                        // Pre-fetched objects: the importer resolves names directly.
                        continue;
                    }
                    let entries = get(def, "data").map(list).unwrap_or_default();
                    let options = get(def, "options");
                    for (i, e) in entries.into_iter().enumerate() {
                        let at = format!("sensors.{class}[{i}]");
                        match sensor(ctx, class, e, options) {
                            Ok((ts, oid, notes)) => {
                                out.push(ts);
                                report.push(Item::converted(at, Some(oid), notes));
                            }
                            Err((oid, why)) => report.push(Item::skipped(at, oid, why)),
                        }
                    }
                }
            }
            "processors" => {
                for (i, e) in get(body, "data")
                    .map(list)
                    .unwrap_or_default()
                    .into_iter()
                    .enumerate()
                {
                    let at = format!("processors[{i}]");
                    match processor(ctx, e) {
                        Ok((ts, oid, notes)) => {
                            out.push(ts);
                            report.push(Item::converted(at, Some(oid), notes));
                        }
                        Err((oid, why)) => report.push(Item::skipped(at, oid, why)),
                    }
                }
            }
            "mempools" => {
                for (i, e) in get(body, "data")
                    .map(list)
                    .unwrap_or_default()
                    .into_iter()
                    .enumerate()
                {
                    let at = format!("mempools[{i}]");
                    match mempool(ctx, e) {
                        Ok((ts, oid, notes)) => {
                            out.push(ts);
                            report.push(Item::converted(at, Some(oid), notes));
                        }
                        Err((oid, why)) => report.push(Item::skipped(at, oid, why)),
                    }
                }
            }
            "storage" => {
                let n = get(body, "data").map(|d| list(d).len()).unwrap_or(0);
                for i in 0..n {
                    report.push(Item::skipped(
                        format!("storage[{i}]"),
                        None,
                        "storage definitions are not converted; the host resources disk \
                         sensors cover what an agent offers there",
                    ));
                }
            }
            "os" => not_imported.push(
                "inventory fields (hardware, version, serial, features, location): Probeward \
                 does not keep them"
                    .into(),
            ),
            other => not_imported.push(format!(
                "the module {other}, which the importer does not know"
            )),
        }
    }
}

type Converted = Result<(TemplateSensor, String, Vec<String>), (Option<String>, String)>;

/// Columns a table expansion reads, by the names its placeholders use.
#[derive(Default)]
struct Columns {
    by_name: BTreeMap<String, String>,
}

impl Columns {
    fn name_for(&mut self, oid: &str) -> String {
        if let Some((n, _)) = self.by_name.iter().find(|(_, o)| *o == oid) {
            return n.clone();
        }
        let n = format!("c{}", self.by_name.len() + 1);
        self.by_name.insert(n.clone(), oid.to_owned());
        n
    }
}

/// Translate a LibreNMS text field (a literal, a bare column name, or a `{{ $name }}`
/// template) to a template name with `{placeholders}`.
fn translate_text(
    ctx: &Ctx,
    raw: &str,
    module: Option<&str>,
    cols: &mut Columns,
) -> Result<String, String> {
    if raw.contains("{{") {
        let (Some(re), Some(sub_index)) = (&*TEXT_VAR, &*SUB_INDEX) else {
            return Err("internal pattern failed to compile".into());
        };
        let mut out = String::new();
        let mut last = 0;
        for cap in re.captures_iter(raw) {
            let whole = cap.get(0).map_or(0..0, |m| m.range());
            out.push_str(&escape_braces(&raw[last..whole.start]));
            last = whole.end;
            if cap.get(2).is_some() {
                return Err(format!("{raw:?} uses a template filter"));
            }
            let var = &cap[1];
            let is_sub = var.starts_with("subindex")
                && var[8..].chars().all(|c| c.is_ascii_digit())
                && var.len() > 8;
            if var == "index" || var == "count" || is_sub {
                out.push_str(&format!("{{{var}}}"));
            } else if var.starts_with("index_string") || var.starts_with("InetAddress_") {
                return Err(format!("{raw:?} decodes the index or an address"));
            } else if sub_index.is_match(var) {
                return Err(format!("{raw:?} reads a column at part of the index"));
            } else {
                let r = ctx.resolve(var, module)?;
                if r.instance {
                    return Err(format!("{raw:?} reads a fixed instance"));
                }
                out.push_str(&format!("{{{}}}", cols.name_for(&r.oid)));
            }
        }
        out.push_str(&escape_braces(&raw[last..]));
        if out.contains("{{") {
            return Err(format!("{raw:?} has a template the importer cannot read"));
        }
        return Ok(out);
    }
    if !raw.contains(' ')
        && !raw.is_empty()
        && let Ok(r) = ctx.resolve(raw, module)
        && !r.instance
    {
        return Ok(format!("{{{}}}", cols.name_for(&r.oid)));
    }
    Ok(escape_braces(raw))
}

/// Literal braces would read as placeholders.
fn escape_braces(t: &str) -> String {
    t.replace(['{', '}'], "")
}

static TEXT_VAR: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\{\{ \$?([a-zA-Z0-9\-_.:]+)(\|[^}]+)? \}\}").ok());
static SUB_INDEX: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^(.+[^:]):(\d+)(-\d+)?$").ok());
static OID_VAR: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\{\{ \$?([a-zA-Z0-9_:.-]+) \}\}").ok());
static SUBINDEX_PLACEHOLDER: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\{subindex\d+\}").ok());

/// `{{ $index }}` and friends in a numeric OID template, as placeholders. A name LibreNMS
/// has no value for (such as `{{ $noindex }}`) is replaced by nothing, as LibreNMS does.
fn translate_num_oid(ctx: &Ctx, raw: &str, module: Option<&str>) -> Result<String, String> {
    let Some(re) = &*OID_VAR else {
        return Err("internal pattern failed to compile".into());
    };
    let mut bad = None;
    let out = re.replace_all(raw.trim(), |c: &regex::Captures| {
        let v = &c[1];
        if v == "index"
            || (v.starts_with("subindex")
                && v.len() > 8
                && v[8..].chars().all(|c| c.is_ascii_digit()))
        {
            format!("{{{v}}}")
        } else if v == "count" || ctx.resolve(v, module).is_ok() {
            bad = Some(v.to_owned());
            String::new()
        } else {
            String::new()
        }
    });
    if let Some(v) = bad {
        return Err(format!(
            "num_oid uses {{{{ ${v} }}}}, which the importer cannot fill"
        ));
    }
    let out = out.trim_start_matches('.').to_owned();
    if out.contains("{{") || out.contains(' ') {
        return Err(format!("num_oid {raw:?} is not a numeric OID template"));
    }
    let check = out.replace("{index}", "1");
    let check = match &*SUBINDEX_PLACEHOLDER {
        Some(r) => r.replace_all(&check, "1").into_owned(),
        None => check,
    };
    if probeward_sensors::proto::snmp::Oid::parse(&check).is_none() {
        return Err(format!("num_oid {raw:?} is not a numeric OID"));
    }
    Ok(out)
}

/// PHP's `(int)` of a definition number.
fn php_int(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f.trunc() as i64)),
        Value::String(s) => {
            let t = s.trim();
            let end = t
                .char_indices()
                .find(|&(i, c)| !(c.is_ascii_digit() || (i == 0 && (c == '-' || c == '+'))))
                .map_or(t.len(), |(i, _)| i);
            t[..end].parse().ok().or(Some(0))
        }
        _ => None,
    }
}

const SENSOR_KEYS: &[&str] = &[
    "oid",
    "value",
    "num_oid",
    "descr",
    "index",
    "divisor",
    "multiplier",
    "low_limit",
    "low_warn_limit",
    "warn_limit",
    "high_limit",
    "skip_values",
    "skip_value_lt",
    "skip_value_gt",
    "skip_limits_calc",
    "states",
    "state_name",
    "group",
    "entPhysicalIndex",
    "entPhysicalIndex_measured",
    "user_func",
    "rrd_type",
    "snmp_flags",
    "snmp_no_Ih_flag",
    "snmp_bulk",
];

fn sensor(ctx: &Ctx, class: &str, e: &Value, options: Option<&Value>) -> Converted {
    let Some(map) = e.as_mapping() else {
        return Err((None, "the entry is not a map".into()));
    };
    let oid_raw = match get(e, "oid") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Sequence(_)) => return Err((None, "the entry walks a list of objects".into())),
        _ => return Err((None, "the entry has no oid".into())),
    };
    let fail = |why: String| (Some(oid_raw.clone()), why);
    for k in map.keys() {
        let Some(k) = k.as_str() else {
            return Err(fail("a key is not text".into()));
        };
        if !SENSOR_KEYS.contains(&k) {
            return Err(fail(format!("the key {k} is not known to the importer")));
        }
    }
    let Some(unit) = unit_of(class) else {
        return Err(fail(format!("the sensor class {class} is not known")));
    };
    if get(e, "snmp_flags").is_some() {
        return Err(fail("snmp_flags change how values are read".into()));
    }
    if let Some(rrd) = get(e, "rrd_type").and_then(text)
        && rrd != "GAUGE"
    {
        return Err(fail(format!("rrd_type {rrd} turns the value into a rate")));
    }
    let module = module_of(&oid_raw).map(str::to_owned);
    let module = module.as_deref();
    let mut notes = Vec::new();

    // The object that gives each row its value.
    let value_raw = get(e, "value")
        .and_then(text)
        .unwrap_or_else(|| oid_raw.clone());
    if value_raw.contains("{{") || value_raw.contains(' ') {
        return Err(fail("the value is a template".into()));
    }
    let num_oid = match get(e, "num_oid").and_then(text) {
        Some(n) => Some(translate_num_oid(ctx, &n, module).map_err(fail)?),
        None => None,
    };
    let resolved_value = ctx.resolve(&value_raw, module);
    let (value_column, poll_oid) = match (&resolved_value, &num_oid) {
        (Ok(r), Some(n)) => (r.oid.clone(), n.clone()),
        (Ok(r), None) if r.instance => (r.oid.clone(), r.oid.clone()),
        (Ok(r), None) => (r.oid.clone(), format!("{}.{{index}}", r.oid)),
        // The numeric OID names the column when the MIB name does not resolve.
        (Err(_), Some(n)) if n.ends_with(".{index}") && !n[..n.len() - 8].contains('{') => {
            let col = n[..n.len() - 8].to_owned();
            (col, n.clone())
        }
        (Err(e), _) => return Err(fail(e.clone())),
    };

    // Divisor and multiplier, as LibreNMS reads them.
    let divisor = match get(e, "divisor").or_else(|| options.and_then(|o| get(o, "divisor"))) {
        None => 1,
        Some(v)
            if text(v)
                .is_some_and(|t| t.contains("{{") || (!t.is_empty() && number(v).is_none())) =>
        {
            return Err(fail("the divisor is read from the device".into()));
        }
        Some(v) => php_int(v).filter(|d| *d != 0).unwrap_or(1),
    };
    let multiplier =
        match get(e, "multiplier").or_else(|| options.and_then(|o| get(o, "multiplier"))) {
            None => 1.0,
            Some(v) => match number(v) {
                Some(m) => {
                    if m.fract() != 0.0 {
                        notes.push(format!(
                            "multiplier {m} is used as written; LibreNMS truncates it to {}",
                            m.trunc()
                        ));
                    }
                    m
                }
                None => return Err(fail("the multiplier is read from the device".into())),
            },
        };
    let mut scale = multiplier / divisor as f64;
    let mut offset = 0.0;
    let state = class == "state";
    if let Some(f) = get(e, "user_func").and_then(text) {
        match f.as_str() {
            "fahrenheit_to_celsius" => {
                scale *= 5.0 / 9.0;
                offset = -160.0 / 9.0;
            }
            other => return Err(fail(format!("user_func {other} is not converted"))),
        }
    }

    let mut cols = Columns::default();
    let descr_raw = get(e, "descr").and_then(text).unwrap_or_default();
    let name = match translate_text(ctx, descr_raw.trim(), module, &mut cols) {
        Ok(n) => n,
        Err(why) => {
            notes.push(format!("the name falls back to the class and index: {why}"));
            String::new()
        }
    };

    // Skip rules, with the class options' rules replaced position by position, as PHP's
    // array_replace does.
    let merged = |key: &str| -> Vec<Value> {
        let mut base: Vec<Value> = options
            .and_then(|o| get(o, key))
            .map(|v| list(v).into_iter().cloned().collect())
            .unwrap_or_default();
        if let Some(v) = get(e, key) {
            for (i, x) in list(v).into_iter().enumerate() {
                if i < base.len() {
                    base[i] = x.clone();
                } else {
                    base.push(x.clone());
                }
            }
        }
        base
    };
    let mut skip = Vec::new();
    for s in merged("skip_values") {
        skip.push(skip_rule(ctx, &s, module, &mut cols).map_err(fail)?);
    }
    for (key, op) in [
        ("skip_value_lt", CompareOp::Lt),
        ("skip_value_gt", CompareOp::Gt),
    ] {
        for s in merged(key) {
            let v = text(&s).filter(|t| number(&s).is_some() || !t.is_empty());
            let Some(v) = v else {
                return Err(fail(format!("{key} is not a number")));
            };
            skip.push(RowSkip {
                column: None,
                index: false,
                op,
                value: vec![v],
            });
        }
    }

    // Limits: numbers are fixed; names are read per row and scaled like the value.
    let mut fixed = Limits::default();
    let mut row_limits = RowLimits {
        scale: if get(e, "skip_limits_calc")
            .is_some_and(|v| text(v).is_some_and(|t| !t.is_empty() && t != "0"))
        {
            1.0
        } else {
            scale
        },
        offset: if get(e, "skip_limits_calc").is_some() {
            0.0
        } else {
            offset
        },
        channel: "value".into(),
        ..RowLimits::default()
    };
    let mut any_row_limit = false;
    if !state {
        for (key, slot) in [
            ("low_limit", 0usize),
            ("low_warn_limit", 1),
            ("warn_limit", 2),
            ("high_limit", 3),
        ] {
            let Some(v) = get(e, key) else { continue };
            if let Some(n) = number(v) {
                match slot {
                    0 => fixed.error_min = Some(n),
                    1 => fixed.warn_min = Some(n),
                    2 => fixed.warn_max = Some(n),
                    _ => fixed.error_max = Some(n),
                }
                continue;
            }
            let Some(t) = text(v) else { continue };
            match translate_text(ctx, t.trim(), module, &mut cols) {
                Ok(p) if p.starts_with('{') && p.ends_with('}') && p.matches('{').count() == 1 => {
                    let col = p[1..p.len() - 1].to_owned();
                    if cols.by_name.contains_key(&col) {
                        any_row_limit = true;
                        let field = Some(col);
                        match slot {
                            0 => row_limits.error_min = field,
                            1 => row_limits.warn_min = field,
                            2 => row_limits.warn_max = field,
                            _ => row_limits.error_max = field,
                        }
                    } else {
                        notes.push(format!("{key} {t:?} is not a column and is left out"));
                    }
                }
                _ => notes.push(format!("{key} {t:?} is not converted")),
            }
        }
    }
    let ordered = [
        fixed.error_min,
        fixed.warn_min,
        fixed.warn_max,
        fixed.error_max,
    ];
    let present: Vec<f64> = ordered.iter().flatten().copied().collect();
    if present.windows(2).any(|w| w[0] > w[1]) {
        notes.push("the fixed limits do not nest and are left out".into());
        fixed = Limits::default();
    }

    let mut params = Map::new();
    params.insert("class".into(), json!(class));
    if !unit.is_empty() {
        params.insert("unit".into(), json!(unit));
    }
    if (scale - 1.0).abs() > f64::EPSILON {
        params.insert("scale".into(), json!(scale));
    }
    if offset != 0.0 {
        params.insert("offset".into(), json!(offset));
    }
    let value_kind = if state {
        let mut map = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for s in get(e, "states").map(list).unwrap_or_default() {
            let (Some(v), Some(label)) = (
                get(s, "value").and_then(php_int),
                get(s, "descr").and_then(text),
            ) else {
                return Err(fail("a state has no numeric value or no name".into()));
            };
            if !seen.insert(v) {
                // LibreNMS shows the first name for a value it lists twice.
                notes.push(format!(
                    "the state value {v} is listed twice; the first name is kept"
                ));
                continue;
            }
            let health = match get(s, "generic").and_then(php_int) {
                Some(0) => Some("up"),
                Some(1) => Some("warning"),
                Some(2) => Some("down"),
                _ => None,
            };
            let label: String = label.trim().chars().take(64).collect();
            let mut entry =
                json!({"value": v, "label": if label.is_empty() { v.to_string() } else { label }});
            if let Some(h) = health {
                entry["health"] = json!(h);
            }
            map.push(entry);
        }
        if map.is_empty() {
            return Err(fail("a state sensor without states".into()));
        }
        if map.len() > 100 {
            return Err(fail("more than 100 states".into()));
        }
        params.insert("value_map".into(), Json::Array(map));
        RowValue::State
    } else {
        params.insert("number_in_text".into(), json!(true));
        RowValue::Number
    };

    let mut row_params = BTreeMap::new();
    row_params.insert("oid".to_owned(), poll_oid);
    let table = SnmpTable {
        value_column: value_column.clone(),
        columns: cols.by_name,
        row_params,
        value: value_kind,
        skip,
        limits: any_row_limit.then_some(row_limits),
        fallback_name: Some(format!("{} {{index}}", label_of(class))),
        max_rows: ROWS_PER_TABLE,
    };
    let mut channel_limits = BTreeMap::new();
    if !fixed.is_empty() {
        channel_limits.insert("value".to_owned(), fixed);
    }
    Ok((
        TemplateSensor {
            kind: "snmp_custom_oid".into(),
            name,
            params,
            when: Vec::new(),
            expand: Some(Expansion::SnmpTable(Box::new(table))),
            channel_limits,
        },
        value_column,
        notes,
    ))
}

fn skip_rule(
    ctx: &Ctx,
    s: &Value,
    module: Option<&str>,
    cols: &mut Columns,
) -> Result<RowSkip, String> {
    if s.as_mapping().is_none() {
        let v = text(s).ok_or("a skip value is not text")?;
        // A plain `==` in PHP, without the numeric cast `Compare::values` applies.
        return Ok(RowSkip {
            column: None,
            index: false,
            op: CompareOp::In,
            value: vec![v],
        });
    }
    if get(s, "device").is_some() {
        return Err("a skip rule reads the device's own fields".into());
    }
    let target = get(s, "oid")
        .and_then(text)
        .ok_or("a skip rule names no oid")?;
    let op = get(s, "op").and_then(text).unwrap_or_else(|| "!=".into());
    let value = get(s, "value").ok_or("a skip rule has no value")?;
    let (op, values) = comparison(&op, value)?;
    if target == "index" {
        return Ok(RowSkip {
            column: None,
            index: true,
            op,
            value: values,
        });
    }
    let r = ctx.resolve(&target, module)?;
    if r.instance {
        return Err(format!("the skip rule reads {target} at a fixed row"));
    }
    Ok(RowSkip {
        column: Some(cols.name_for(&r.oid)),
        index: false,
        op,
        value: values,
    })
}

fn processor(ctx: &Ctx, e: &Value) -> Converted {
    let oid_raw = get(e, "oid")
        .and_then(text)
        .ok_or((None, "the entry has no oid".to_owned()))?;
    let fail = |why: String| (Some(oid_raw.clone()), why);
    if get(e, "snmp_flags").is_some() {
        return Err(fail("snmp_flags change how values are read".into()));
    }
    let module = module_of(&oid_raw).map(str::to_owned);
    let module = module.as_deref();
    let value_raw = get(e, "value")
        .and_then(text)
        .unwrap_or_else(|| oid_raw.clone());
    if value_raw.contains("{{") || value_raw.contains(' ') {
        return Err(fail("the value is a template".into()));
    }
    let num_oid = match get(e, "num_oid").and_then(text) {
        Some(n) => Some(translate_num_oid(ctx, &n, module).map_err(fail)?),
        None => None,
    };
    let (value_column, poll_oid) = match (ctx.resolve(&value_raw, module), &num_oid) {
        (Ok(r), Some(n)) => (r.oid, n.clone()),
        (Ok(r), None) if r.instance => (r.oid.clone(), r.oid),
        (Ok(r), None) => (r.oid.clone(), format!("{}.{{index}}", r.oid)),
        (Err(_), Some(n)) if n.ends_with(".{index}") && !n[..n.len() - 8].contains('{') => {
            (n[..n.len() - 8].to_owned(), n.clone())
        }
        (Err(e), _) => return Err(fail(e)),
    };
    let precision = get(e, "precision")
        .and_then(php_int)
        .filter(|p| *p != 0)
        .unwrap_or(1);
    let (scale, offset) = if precision < 0 {
        (-1.0 / (-precision) as f64, 100.0)
    } else {
        (1.0 / precision as f64, 0.0)
    };
    let mut cols = Columns::default();
    let mut notes = Vec::new();
    let descr = get(e, "descr").and_then(text).unwrap_or_default();
    let name = match translate_text(ctx, descr.trim(), module, &mut cols) {
        Ok(n) if n.is_empty() => "Processor".to_owned(),
        Ok(n) => n,
        Err(why) => {
            notes.push(format!("the name falls back to Processor: {why}"));
            String::new()
        }
    };
    let mut skip = Vec::new();
    for s in get(e, "skip_values").map(list).unwrap_or_default() {
        skip.push(skip_rule(ctx, s, module, &mut cols).map_err(fail)?);
    }
    let warn = get(e, "warn_percent").and_then(number).unwrap_or(75.0);
    let mut params = Map::new();
    params.insert("class".into(), json!("processor"));
    params.insert("unit".into(), json!("%"));
    params.insert("number_in_text".into(), json!(true));
    if scale != 1.0 {
        params.insert("scale".into(), json!(scale));
    }
    if offset != 0.0 {
        params.insert("offset".into(), json!(offset));
    }
    let mut row_params = BTreeMap::new();
    row_params.insert("oid".to_owned(), poll_oid);
    Ok((
        TemplateSensor {
            kind: "snmp_custom_oid".into(),
            name,
            params,
            when: Vec::new(),
            expand: Some(Expansion::SnmpTable(Box::new(SnmpTable {
                value_column: value_column.clone(),
                columns: cols.by_name,
                row_params,
                value: RowValue::Number,
                skip,
                limits: None,
                fallback_name: Some("Processor".into()),
                max_rows: ROWS_PER_TABLE,
            }))),
            channel_limits: BTreeMap::from([(
                "value".to_owned(),
                Limits {
                    warn_max: Some(warn),
                    ..Limits::default()
                },
            )]),
        },
        value_column,
        notes,
    ))
}

fn mempool(ctx: &Ctx, e: &Value) -> Converted {
    let Some(pct) = get(e, "percent_used").and_then(text) else {
        let has = |k: &str| get(e, k).is_some();
        let why = if has("used") || has("free") || has("total") {
            "memory given as used, free and total sizes: Probeward has no sensor that turns two \
             objects into a percentage"
        } else {
            "the entry names no memory object"
        };
        return Err((get(e, "oid").and_then(text), why.into()));
    };
    let fail = |why: String| (Some(pct.clone()), why);
    if get(e, "snmp_flags").is_some() {
        return Err(fail("snmp_flags change how values are read".into()));
    }
    let module =
        module_of(&pct).or_else(|| get(e, "oid").and_then(Value::as_str).and_then(module_of));
    let r = ctx.resolve(&pct, module).map_err(fail)?;
    let poll_oid = if r.instance {
        r.oid.clone()
    } else {
        format!("{}.{{index}}", r.oid)
    };
    let mut notes = Vec::new();
    if get(e, "used").is_some() || get(e, "total").is_some() || get(e, "free").is_some() {
        notes.push("only the percentage is read; the sizes are left out".into());
    }
    let mut cols = Columns::default();
    let descr = get(e, "descr").and_then(text).unwrap_or_default();
    let name = match translate_text(ctx, descr.trim(), module, &mut cols) {
        Ok(n) if n.is_empty() => "Memory".to_owned(),
        Ok(n) => ucwords(&n),
        Err(why) => {
            notes.push(format!("the name falls back to Memory: {why}"));
            String::new()
        }
    };
    let mut skip = Vec::new();
    for s in get(e, "skip_values").map(list).unwrap_or_default() {
        skip.push(skip_rule(ctx, s, module, &mut cols).map_err(fail)?);
    }
    let warn = get(e, "warn_percent").and_then(number).unwrap_or(90.0);
    let mut row_params = BTreeMap::new();
    row_params.insert("oid".to_owned(), poll_oid);
    Ok((
        TemplateSensor {
            kind: "snmp_custom_oid".into(),
            name,
            params: {
                let mut p = Map::new();
                p.insert("class".into(), json!("memory"));
                p.insert("unit".into(), json!("%"));
                p.insert("number_in_text".into(), json!(true));
                p
            },
            when: Vec::new(),
            expand: Some(Expansion::SnmpTable(Box::new(SnmpTable {
                value_column: r.oid.clone(),
                columns: cols.by_name,
                row_params,
                value: RowValue::Number,
                skip,
                limits: None,
                fallback_name: Some("Memory".into()),
                max_rows: ROWS_PER_TABLE,
            }))),
            channel_limits: BTreeMap::from([(
                "value".to_owned(),
                Limits {
                    warn_max: Some(warn),
                    ..Limits::default()
                },
            )]),
        },
        r.oid,
        notes,
    ))
}

/// PHP's `ucwords` on the literal parts: placeholders are left alone.
fn ucwords(t: &str) -> String {
    let mut out = String::with_capacity(t.len());
    let mut start = true;
    for c in t.chars() {
        if start && c.is_ascii_lowercase() {
            out.push(c.to_ascii_uppercase());
        } else {
            out.push(c);
        }
        start = matches!(c, ' ' | '\t' | '\n');
    }
    out
}
