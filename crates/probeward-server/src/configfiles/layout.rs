//! Between the document model and files: the single-file and the directory layout, reading with
//! errors that name file, line and path, and the tar archive that carries a directory export.
//!
//! The directory layout is
//!
//! ```text
//! probeward.yaml                       format, scope, credentials, destinations, schedules
//! sites/<site>/site.yaml               one site (a probe) with its settings and windows
//! sites/<site>/<group>/group.yaml      a group, nested as deeply as the tree is
//! sites/<site>/<group>/<name>.device.yaml   a device with its sensors
//! groups/<group>/group.yaml, devices/<name>.device.yaml   the root of a group or device export
//! ```
//!
//! The directory and file names are a readable courtesy and are not identity: a node is its
//! `id`, and its place in the tree is the directory it sits in. Moving a file to another
//! directory moves the device.

use super::doc::{
    DeviceDoc, FORMAT, FORMAT_VERSION, GroupDoc, Layout, ROOT_FILE, Root, ScopeKind, SiteDoc,
};
use super::yaml::{self, Parsed, Pos, Step, YamlLimits};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Relative path (always with `/`) to file contents.
pub type FileSet = BTreeMap<String, String>;

/// How much one import may ask of the server.
#[derive(Clone, Copy, Debug)]
pub struct InputLimits {
    pub max_files: usize,
    pub max_total_bytes: usize,
    pub max_path_depth: usize,
    pub yaml: YamlLimits,
}

impl Default for InputLimits {
    fn default() -> Self {
        InputLimits {
            max_files: 50_000,
            max_total_bytes: 64 * 1024 * 1024,
            max_path_depth: 40,
            yaml: YamlLimits::default(),
        }
    }
}

/// One thing wrong with the input, where it is, and what to do about it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Problem {
    pub file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
    /// Where in the file, as `devices[0].sensors[2].params.port`; empty for the whole file.
    pub path: String,
    pub message: String,
}

impl Problem {
    pub fn new(file: impl Into<String>, message: impl Into<String>) -> Self {
        Problem {
            file: file.into(),
            line: None,
            column: None,
            path: String::new(),
            message: message.into(),
        }
    }

    pub fn at(file: impl Into<String>, pos: Pos, path: String, message: impl Into<String>) -> Self {
        Problem {
            file: file.into(),
            line: Some(pos.line),
            column: Some(pos.column),
            path,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.file)?;
        if let (Some(l), Some(c)) = (self.line, self.column) {
            write!(f, ":{l}:{c}")?;
        }
        if !self.path.is_empty() {
            write!(f, ": {}", self.path)?;
        }
        write!(f, ": {}", self.message)
    }
}

const HEADER: &str = "# Probeward configuration, format 1. See docs/export-import.md.\n";

// Names --------------------------------------------------------------------------------------

/// A readable, filesystem-safe name for a directory or file: lower case letters and digits of
/// any script, everything else as single hyphens, at most 60 characters.
pub fn slug(name: &str) -> String {
    let mut out = String::new();
    let mut pending = false;
    for c in name.chars() {
        if c.is_alphanumeric() {
            if pending && !out.is_empty() {
                out.push('-');
            }
            pending = false;
            for l in c.to_lowercase() {
                out.push(l);
            }
        } else {
            pending = true;
        }
    }
    let mut out: String = out.chars().take(60).collect();
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        out.push_str("unnamed");
    }
    // Names Windows will not create as files.
    const RESERVED: &[&str] = &[
        "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
        "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
    ];
    if RESERVED.contains(&out.as_str()) {
        out.push('_');
    }
    out
}

/// Slugs for a set of siblings. Two siblings that slug alike both get a short id so that the
/// names do not depend on which of them was written first.
fn sibling_slugs<'a>(
    items: impl Iterator<Item = (&'a str, Option<uuid::Uuid>, bool)>,
) -> Vec<String> {
    let items: Vec<(String, Option<uuid::Uuid>)> = items
        .map(|(name, id, local)| {
            let s = if local {
                "local".to_owned()
            } else {
                slug(name)
            };
            (s, id)
        })
        .collect();
    let mut count: BTreeMap<&str, usize> = BTreeMap::new();
    for (s, _) in &items {
        *count.entry(s.as_str()).or_default() += 1;
    }
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    items
        .iter()
        .map(|(s, id)| {
            if count[s.as_str()] == 1 {
                return s.clone();
            }
            match id {
                Some(id) => format!("{s}-{}", &id.simple().to_string()[24..]),
                None => {
                    let n = seen.entry(s.clone()).or_default();
                    *n += 1;
                    format!("{s}-{n}")
                }
            }
        })
        .collect()
}

// Writing ------------------------------------------------------------------------------------

fn put(files: &mut FileSet, path: String, value: &impl Serialize) {
    let v = serde_json::to_value(value).unwrap_or(Value::Null);
    files.insert(path, format!("{HEADER}{}", yaml::emit(&v)));
}

/// The files of an export, ready to write to a directory or to put in an archive.
pub fn write_files(root: &Root) -> FileSet {
    let mut files = FileSet::new();
    if root.layout == Layout::Single {
        put(&mut files, ROOT_FILE.into(), root);
        return files;
    }
    let mut top = root.clone();
    top.sites.clear();
    top.groups.clear();
    top.devices.clear();
    put(&mut files, ROOT_FILE.into(), &top);
    let slugs = sibling_slugs(root.sites.iter().map(|s| (s.name.as_str(), s.id, s.local)));
    for (site, slug) in root.sites.iter().zip(slugs) {
        let dir = format!("sites/{slug}");
        let mut flat = site.clone();
        flat.groups.clear();
        flat.devices.clear();
        put(&mut files, format!("{dir}/site.yaml"), &flat);
        write_children(&mut files, &dir, &site.groups, &site.devices);
    }
    let slugs = sibling_slugs(root.groups.iter().map(|g| (g.name.as_str(), g.id, false)));
    for (group, slug) in root.groups.iter().zip(slugs) {
        write_group(&mut files, &format!("groups/{slug}"), group);
    }
    write_devices(&mut files, "devices", &root.devices);
    files
}

fn write_group(files: &mut FileSet, dir: &str, group: &GroupDoc) {
    let mut flat = group.clone();
    flat.groups.clear();
    flat.devices.clear();
    put(files, format!("{dir}/group.yaml"), &flat);
    write_children(files, dir, &group.groups, &group.devices);
}

fn write_children(files: &mut FileSet, dir: &str, groups: &[GroupDoc], devices: &[DeviceDoc]) {
    let slugs = sibling_slugs(groups.iter().map(|g| (g.name.as_str(), g.id, false)));
    for (g, slug) in groups.iter().zip(slugs) {
        write_group(files, &format!("{dir}/{slug}"), g);
    }
    write_devices(files, dir, devices);
}

fn write_devices(files: &mut FileSet, dir: &str, devices: &[DeviceDoc]) {
    let slugs = sibling_slugs(devices.iter().map(|d| (d.name.as_str(), d.id, false)));
    for (d, slug) in devices.iter().zip(slugs) {
        put(files, format!("{dir}/{slug}.device.yaml"), d);
    }
}

// Reading ------------------------------------------------------------------------------------

/// Turn a serde error into a sentence that does not repeat the input: a configuration file may
/// sit next to a pasted secret, and the default messages quote values.
fn clean(raw: &str) -> String {
    let raw = raw.split(" at line ").next().unwrap_or(raw);
    if let Some(rest) = raw.strip_prefix("missing field ") {
        return format!("{rest} is required");
    }
    if let Some(rest) = raw.strip_prefix("unknown field ") {
        return match rest.split_once(", expected ") {
            Some((f, exp)) => format!("{f} is not a recognised field; expected {exp}"),
            None => format!("{rest} is not a recognised field"),
        };
    }
    if raw.starts_with("invalid type") || raw.starts_with("invalid value") {
        return match raw.rsplit_once(", expected ") {
            Some((_, exp)) => format!("has the wrong type or value; expected {exp}"),
            None => "has the wrong type or value".into(),
        };
    }
    if let Some(rest) = raw.strip_prefix("unknown variant ") {
        return match rest.split_once(", expected ") {
            Some((_, exp)) => format!("is not one of {exp}"),
            None => "is not one of the allowed values".into(),
        };
    }
    raw.to_owned()
}

fn path_text(path: &serde_path_to_error::Path) -> (String, Vec<Step>) {
    use serde_path_to_error::Segment;
    let mut text = String::new();
    let mut steps = Vec::new();
    for seg in path.iter() {
        match seg {
            Segment::Map { key } => {
                if !text.is_empty() {
                    text.push('.');
                }
                text.push_str(key);
                steps.push(Step::Key(key.clone()));
            }
            Segment::Seq { index } => {
                text.push_str(&format!("[{index}]"));
                steps.push(Step::Index(*index));
            }
            Segment::Enum { .. } | Segment::Unknown => {}
        }
    }
    (text, steps)
}

/// Parse YAML text into `T`, collecting problems with file, line and path.
fn parse_typed<T: DeserializeOwned>(
    file: &str,
    text: &str,
    limits: &InputLimits,
    problems: &mut Vec<Problem>,
) -> Option<(T, Parsed)> {
    let parsed = match yaml::parse(text, &limits.yaml) {
        Ok(p) => p,
        Err(e) => {
            problems.push(Problem::at(file, e.pos, String::new(), e.message));
            return None;
        }
    };
    match serde_path_to_error::deserialize::<_, T>(&parsed.value) {
        Ok(v) => Some((v, parsed)),
        Err(e) => {
            let (path, steps) = path_text(e.path());
            let pos = parsed.locate(&steps);
            problems.push(Problem::at(file, pos, path, clean(&e.inner().to_string())));
            None
        }
    }
}

fn check_paths(files: &FileSet, limits: &InputLimits, problems: &mut Vec<Problem>) {
    if files.len() > limits.max_files {
        problems.push(Problem::new(
            "",
            format!("more than {} files", limits.max_files),
        ));
    }
    let total: usize = files.values().map(String::len).sum();
    if total > limits.max_total_bytes {
        problems.push(Problem::new(
            "",
            format!(
                "the files add up to more than {} bytes",
                limits.max_total_bytes
            ),
        ));
    }
    for path in files.keys() {
        let bad = path.is_empty()
            || path.len() > 1024
            || path.starts_with('/')
            || path.contains('\\')
            || path.contains('\0')
            || path
                .split('/')
                .any(|s| s.is_empty() || s == "." || s == "..");
        if bad {
            problems.push(Problem::new(
                path.clone(),
                "this is not a safe relative path",
            ));
        } else if path.split('/').count() > limits.max_path_depth {
            problems.push(Problem::new(
                path.clone(),
                format!(
                    "nested more than {} directories deep",
                    limits.max_path_depth
                ),
            ));
        }
    }
}

enum Node {
    Site(SiteDoc),
    Group(GroupDoc),
}

fn is_hidden(path: &str) -> bool {
    path.split('/').any(|s| s.starts_with('.'))
}

/// Read a set of files, in either layout, into one document. Every problem found is reported,
/// not only the first.
pub fn read_files(files: &FileSet, limits: &InputLimits) -> Result<Root, Vec<Problem>> {
    let mut problems = Vec::new();
    check_paths(files, limits, &mut problems);
    if !problems.is_empty() {
        return Err(problems);
    }
    let Some(top_text) = files.get(ROOT_FILE) else {
        return Err(vec![Problem::new(
            ROOT_FILE,
            "this file is missing: it names the format and the layout, so the files are not a \
             Probeward export without it",
        )]);
    };
    let Some((mut root, _)) = parse_typed::<Root>(ROOT_FILE, top_text, limits, &mut problems)
    else {
        return Err(problems);
    };
    if root.format != FORMAT {
        problems.push(Problem::at(
            ROOT_FILE,
            Pos { line: 1, column: 1 },
            "format".into(),
            format!("must be `{FORMAT}`"),
        ));
    }
    if root.format_version != FORMAT_VERSION {
        problems.push(Problem::at(
            ROOT_FILE,
            Pos { line: 1, column: 1 },
            "format_version".into(),
            if root.format_version > FORMAT_VERSION {
                format!(
                    "format version {} is newer than this Probeward understands ({FORMAT_VERSION}); upgrade first",
                    root.format_version
                )
            } else {
                format!("format version {} is not supported", root.format_version)
            },
        ));
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    let others: Vec<&String> = files
        .keys()
        .filter(|p| p.as_str() != ROOT_FILE && !is_hidden(p))
        .collect();
    match root.layout {
        Layout::Single => {
            for p in others {
                if p.ends_with(".yaml") || p.ends_with(".yml") {
                    problems.push(Problem::new(
                        p.clone(),
                        "this file is not read: the layout in probeward.yaml is `single`, which holds everything in that one file",
                    ));
                }
            }
        }
        Layout::Directory => {
            if !(root.sites.is_empty() && root.groups.is_empty() && root.devices.is_empty()) {
                problems.push(Problem::new(
                    ROOT_FILE,
                    "the layout is `directory`, so sites, groups and devices are separate files and must not be listed here",
                ));
            }
            assemble(&mut root, &others, files, limits, &mut problems);
        }
    }
    check_scope(&root, &mut problems);
    if problems.is_empty() {
        Ok(root)
    } else {
        Err(problems)
    }
}

fn check_scope(root: &Root, problems: &mut Vec<Problem>) {
    let (sites, groups, devices) = (root.sites.len(), root.groups.len(), root.devices.len());
    let ok = match root.scope.kind {
        ScopeKind::Tree => groups == 0 && devices == 0,
        ScopeKind::Site => sites == 1 && groups == 0 && devices == 0,
        ScopeKind::Group => sites == 0 && groups == 1 && devices == 0,
        ScopeKind::Device => sites == 0 && groups == 0 && devices == 1,
    };
    if !ok {
        problems.push(Problem::new(
            ROOT_FILE,
            format!(
                "the scope is `{}`, which does not match what the files hold ({sites} sites, {groups} groups, {devices} devices)",
                match root.scope.kind {
                    ScopeKind::Tree => "tree",
                    ScopeKind::Site => "site",
                    ScopeKind::Group => "group",
                    ScopeKind::Device => "device",
                }
            ),
        ));
    }
}

fn assemble(
    root: &mut Root,
    paths: &[&String],
    files: &FileSet,
    limits: &InputLimits,
    problems: &mut Vec<Problem>,
) {
    let mut dirs: BTreeMap<String, Node> = BTreeMap::new();
    let mut devices: Vec<(String, DeviceDoc)> = Vec::new();
    for path in paths {
        let path = path.as_str();
        let text = &files[path];
        if path.ends_with(".yml") {
            problems.push(Problem::new(path, "rename this file to end in .yaml"));
            continue;
        }
        if !path.ends_with(".yaml") {
            continue;
        }
        let segs: Vec<&str> = path.split('/').collect();
        let (name, parent) = (segs[segs.len() - 1], segs[..segs.len() - 1].join("/"));
        if name == "site.yaml" && segs.len() == 3 && segs[0] == "sites" {
            if let Some((mut s, _)) = parse_typed::<SiteDoc>(path, text, limits, problems) {
                s.file = path.to_owned();
                nested_check(path, &s.groups, &s.devices, problems);
                dirs.insert(parent, Node::Site(s));
            }
        } else if name == "group.yaml"
            && ((segs[0] == "sites" && segs.len() >= 4) || (segs[0] == "groups" && segs.len() >= 3))
        {
            if let Some((mut g, _)) = parse_typed::<GroupDoc>(path, text, limits, problems) {
                g.file = path.to_owned();
                nested_check(path, &g.groups, &g.devices, problems);
                dirs.insert(parent, Node::Group(g));
            }
        } else if let Some(stem) = name.strip_suffix(".device.yaml")
            && !stem.is_empty()
            && segs.len() >= 2
        {
            if let Some((mut d, _)) = parse_typed::<DeviceDoc>(path, text, limits, problems) {
                d.file = path.to_owned();
                devices.push((parent, d));
            }
        } else {
            problems.push(Problem::new(
                path,
                "this file is not part of the layout; expected probeward.yaml, sites/<name>/site.yaml, <dir>/group.yaml or <name>.device.yaml",
            ));
        }
    }
    for (dir, d) in devices {
        if dir == "devices" {
            root.devices.push(d);
            continue;
        }
        match dirs.get_mut(&dir) {
            Some(Node::Site(s)) => s.devices.push(d),
            Some(Node::Group(g)) => g.devices.push(d),
            None => {
                problems.push(Problem::new(
                    format!("{dir}/*.device.yaml"),
                    "the directory has no site.yaml or group.yaml, so the device has no parent; put them in the directory or move the device file",
                ));
            }
        }
    }
    // Deepest directories first, so that a group is complete before it is attached.
    let mut keys: Vec<String> = dirs.keys().cloned().collect();
    keys.sort_by_key(|k| std::cmp::Reverse(k.matches('/').count()));
    for key in keys {
        let Some(node) = dirs.remove(&key) else {
            continue;
        };
        let parent = key.rsplit_once('/').map_or("", |(p, _)| p).to_owned();
        match node {
            Node::Site(s) => root.sites.push(s),
            Node::Group(g) if parent == "groups" => root.groups.push(g),
            Node::Group(g) => match dirs.get_mut(&parent) {
                Some(Node::Site(s)) => s.groups.push(g),
                Some(Node::Group(p)) => p.groups.push(g),
                None => problems.push(Problem::new(
                    format!("{key}/group.yaml"),
                    "the directory above has no site.yaml or group.yaml to attach this group to",
                )),
            },
        }
    }
    // Attached children arrive in file-name order; the import must not depend on it.
    let key = |n: &str, id: &Option<uuid::Uuid>| (n.to_owned(), id.map(|i| i.to_string()));
    root.sites.sort_by_key(|s| key(&s.name, &s.id));
    root.groups.sort_by_key(|g| key(&g.name, &g.id));
    root.devices.sort_by_key(|d| key(&d.name, &d.id));
    fn sort_group(g: &mut GroupDoc) {
        g.groups.sort_by_key(|c| (c.name.clone(), c.id));
        g.devices.sort_by_key(|d| (d.name.clone(), d.id));
        g.groups.iter_mut().for_each(sort_group);
    }
    for s in &mut root.sites {
        s.groups.sort_by_key(|c| (c.name.clone(), c.id));
        s.devices.sort_by_key(|d| (d.name.clone(), d.id));
        s.groups.iter_mut().for_each(sort_group);
    }
    root.groups.iter_mut().for_each(sort_group);
}

fn nested_check(file: &str, groups: &[GroupDoc], devices: &[DeviceDoc], p: &mut Vec<Problem>) {
    if !groups.is_empty() || !devices.is_empty() {
        p.push(Problem::new(
            file,
            "groups and devices are separate files in the directory layout and must not be nested here",
        ));
    }
}

/// Files that an import found but did not use, for the plan to mention.
pub fn unused_files(files: &FileSet) -> BTreeSet<String> {
    files
        .keys()
        .filter(|p| !is_hidden(p) && !p.ends_with(".yaml") && !p.ends_with(".yml"))
        .cloned()
        .collect()
}

// Archive ------------------------------------------------------------------------------------

fn octal(field: &mut [u8], v: u64) {
    let s = format!("{:0width$o}", v, width = field.len() - 1);
    field[..s.len()].copy_from_slice(s.as_bytes());
}

fn header(name: &str, size: usize, typeflag: u8) -> [u8; 512] {
    let mut h = [0u8; 512];
    let n = name.as_bytes();
    let n = &n[..n.len().min(100)];
    h[..n.len()].copy_from_slice(n);
    octal(&mut h[100..108], 0o644);
    octal(&mut h[108..116], 0);
    octal(&mut h[116..124], 0);
    octal(&mut h[124..136], size as u64);
    octal(&mut h[136..148], 0);
    h[156] = typeflag;
    h[257..265].copy_from_slice(b"ustar  \0");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
    let s = format!("{sum:06o}\0 ");
    h[148..156].copy_from_slice(s.as_bytes());
    h
}

fn pad(out: &mut Vec<u8>) {
    while !out.len().is_multiple_of(512) {
        out.push(0);
    }
}

/// A tar archive of the files, the same bytes for the same files (no times, owners or order
/// that depends on the machine). Names longer than 100 bytes use the GNU long-name record.
pub fn tar(files: &FileSet) -> Vec<u8> {
    let mut out = Vec::new();
    for (path, text) in files {
        if path.len() > 100 {
            let mut name = path.clone().into_bytes();
            name.push(0);
            out.extend_from_slice(&header("././@LongLink", name.len(), b'L'));
            out.extend_from_slice(&name);
            pad(&mut out);
        }
        out.extend_from_slice(&header(path, text.len(), b'0'));
        out.extend_from_slice(text.as_bytes());
        pad(&mut out);
    }
    out.extend_from_slice(&[0u8; 1024]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs_are_safe_and_readable() {
        assert_eq!(slug("Core switch #1"), "core-switch-1");
        assert_eq!(slug("  --  "), "unnamed");
        assert_eq!(slug("../../etc/passwd"), "etc-passwd");
        assert_eq!(slug("Büro Zürich"), "büro-zürich");
        assert_eq!(slug("日本 サイト"), "日本-サイト");
        assert_eq!(slug("CON"), "con_");
        assert_eq!(slug(&"x".repeat(200)).chars().count(), 60);
    }

    #[test]
    fn colliding_slugs_get_ids() {
        let a = uuid::Uuid::from_u128(0x1234);
        let b = uuid::Uuid::from_u128(0x5678);
        let s = sibling_slugs(
            [
                ("Core", Some(a), false),
                ("core", Some(b), false),
                ("Edge", None, false),
            ]
            .into_iter(),
        );
        assert_eq!(s, vec!["core-00001234", "core-00005678", "edge"]);
    }

    #[test]
    fn unsafe_paths_are_refused() {
        let limits = InputLimits::default();
        for bad in [
            "../x.yaml",
            "/abs.yaml",
            "a//b.yaml",
            "a\\b.yaml",
            "./x.yaml",
        ] {
            let mut files = FileSet::new();
            files.insert(bad.into(), "a: 1\n".into());
            let e = read_files(&files, &limits).unwrap_err();
            assert!(
                e.iter().any(|p| p.message.contains("safe relative path")),
                "{bad}"
            );
        }
    }

    #[test]
    fn the_archive_is_valid_and_deterministic() {
        let mut files = FileSet::new();
        files.insert("probeward.yaml".into(), "format: x\n".into());
        let long = format!("sites/{}/site.yaml", "a".repeat(120));
        files.insert(long.clone(), "name: y\n".into());
        let t = tar(&files);
        assert_eq!(t, tar(&files));
        assert_eq!(t.len() % 512, 0);
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("a.tar");
        std::fs::write(&file, &t).expect("write");
        if let Ok(out) = std::process::Command::new("tar")
            .arg("-tf")
            .arg(&file)
            .output()
        {
            let listing = String::from_utf8_lossy(&out.stdout).into_owned();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                listing.contains("probeward.yaml") && listing.contains(&long),
                "{listing}"
            );
        }
    }
}
