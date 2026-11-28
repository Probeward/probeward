//! A small reader for SMI MIB modules: enough to turn `MODULE::name` into a dotted OID.
//!
//! LibreNMS definitions name almost every object by its MIB name, and Probeward polls by
//! number, so every name has to be resolved against the MIB files of the checkout being
//! imported. Only object identifier assignments are read (`name OBJECT-TYPE ... ::= { parent 3 }`
//! and the like), with each module's imports; syntax, descriptions and everything else are
//! skipped. A name that cannot be resolved with certainty is reported, never guessed.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// MIB files larger than this are not read.
pub const MAX_MIB_BYTES: u64 = 16 * 1024 * 1024;
/// Directory levels searched below the MIB root.
const MAX_DEPTH: usize = 4;
/// Assignments followed while resolving one name.
const MAX_CHAIN: usize = 128;
/// Files indexed at most.
const MAX_FILES: usize = 50_000;

/// Assignment keywords after which `::= { ... }` gives an object identifier.
const MACROS: &[&str] = &[
    "OBJECT-TYPE",
    "MODULE-IDENTITY",
    "OBJECT-IDENTITY",
    "NOTIFICATION-TYPE",
    "OBJECT-GROUP",
    "NOTIFICATION-GROUP",
    "MODULE-COMPLIANCE",
    "AGENT-CAPABILITIES",
];

/// The roots of the SMI tree, for agents and modules that refer to them without importing,
/// and for checkouts without the base modules.
const WELL_KNOWN: &[(&str, &str)] = &[
    ("ccitt", "0"),
    ("iso", "1"),
    ("joint-iso-ccitt", "2"),
    ("org", "1.3"),
    ("dod", "1.3.6"),
    ("internet", "1.3.6.1"),
    ("directory", "1.3.6.1.1"),
    ("mgmt", "1.3.6.1.2"),
    ("mib-2", "1.3.6.1.2.1"),
    ("transmission", "1.3.6.1.2.1.10"),
    ("experimental", "1.3.6.1.3"),
    ("private", "1.3.6.1.4"),
    ("enterprises", "1.3.6.1.4.1"),
    ("security", "1.3.6.1.5"),
    ("snmpV2", "1.3.6.1.6"),
    ("snmpDomains", "1.3.6.1.6.1"),
    ("snmpProxys", "1.3.6.1.6.2"),
    ("snmpModules", "1.3.6.1.6.3"),
    ("zeroDotZero", "0.0"),
];

#[derive(Clone, Debug, PartialEq)]
enum Part {
    Name(String),
    Num(u32),
}

#[derive(Debug, Default)]
struct Module {
    imports: BTreeMap<String, String>,
    defs: BTreeMap<String, Vec<Part>>,
}

/// Resolved names by defining file and name: the OID, or why it does not resolve.
type Resolutions = BTreeMap<(PathBuf, String), Result<Vec<u32>, String>>;

/// The MIB modules under one directory, read on demand.
pub struct MibIndex {
    root: PathBuf,
    /// Module name to the files (relative to the root) that define it.
    modules: BTreeMap<String, Vec<PathBuf>>,
    parsed: RefCell<BTreeMap<PathBuf, BTreeMap<String, Module>>>,
    resolved: RefCell<Resolutions>,
}

/// Module names from `Name DEFINITIONS` lines. Plain string search: a regular expression over
/// every MIB in a checkout costs seconds.
fn headers(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(at) = text[from..].find("DEFINITIONS") {
        let pos = from + at;
        from = pos + "DEFINITIONS".len();
        let after = text[from..].chars().next();
        if after.is_some_and(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            continue;
        }
        let line_start = text[..pos].rfind('\n').map_or(0, |i| i + 1);
        let mut words = text[line_start..pos].split_whitespace();
        let (Some(name), None) = (words.next(), words.next()) else {
            continue;
        };
        if name.starts_with(|c: char| c.is_ascii_alphabetic())
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            && text[line_start..pos].ends_with(char::is_whitespace)
        {
            out.push(name.to_owned());
        }
    }
    out
}

impl MibIndex {
    /// Index the modules under `root` and its subdirectories. Unreadable files are skipped.
    pub fn open(root: &Path) -> std::io::Result<MibIndex> {
        let mut modules: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
        let mut stack = vec![(root.to_path_buf(), 0usize)];
        let mut files = 0usize;
        while let Some((dir, depth)) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            let mut entries: Vec<PathBuf> =
                entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
            entries.sort();
            for path in entries {
                let Ok(meta) = std::fs::symlink_metadata(&path) else {
                    continue;
                };
                let hidden = path
                    .file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with('.'));
                if hidden || meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_dir() {
                    if depth < MAX_DEPTH {
                        stack.push((path, depth + 1));
                    }
                    continue;
                }
                files += 1;
                if files > MAX_FILES || meta.len() > MAX_MIB_BYTES {
                    continue;
                }
                let Ok(bytes) = std::fs::read(&path) else {
                    continue;
                };
                let text = String::from_utf8_lossy(&bytes);
                let rel = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
                for name in headers(&text) {
                    let list = modules.entry(name).or_default();
                    if !list.contains(&rel) {
                        list.push(rel.clone());
                    }
                }
            }
        }
        Ok(MibIndex {
            root: root.to_path_buf(),
            modules,
            parsed: RefCell::default(),
            resolved: RefCell::default(),
        })
    }

    pub fn module_count(&self) -> usize {
        self.modules.len()
    }

    /// The file that defines `module`, as LibreNMS would pick it: one in a preferred
    /// subdirectory first, then one at the root, then the only one anywhere.
    fn file_for(&self, module: &str, prefer: &[String]) -> Result<PathBuf, String> {
        let Some(files) = self.modules.get(module) else {
            return Err(format!("no MIB file defines module {module}"));
        };
        for dir in prefer {
            if let Some(f) = files
                .iter()
                .find(|f| f.parent().is_some_and(|p| p == Path::new(dir)))
            {
                return Ok(f.clone());
            }
        }
        if let Some(f) = files
            .iter()
            .find(|f| f.parent().is_none_or(|p| p.as_os_str().is_empty()))
        {
            return Ok(f.clone());
        }
        match files.as_slice() {
            [only] => Ok(only.clone()),
            _ => Err(format!(
                "module {module} is defined in {} files and none is in the definition's MIB \
                 directory or at the root: {}",
                files.len(),
                files
                    .iter()
                    .map(|f| f.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
    }

    fn ensure_parsed(&self, file: &Path) -> Result<(), String> {
        if self.parsed.borrow().contains_key(file) {
            return Ok(());
        }
        let full = self.root.join(file);
        let meta = std::fs::metadata(&full).map_err(|e| format!("{}: {e}", file.display()))?;
        if meta.len() > MAX_MIB_BYTES {
            return Err(format!(
                "{} is larger than {MAX_MIB_BYTES} bytes",
                file.display()
            ));
        }
        let bytes = std::fs::read(&full).map_err(|e| format!("{}: {e}", file.display()))?;
        let modules = parse_modules(&String::from_utf8_lossy(&bytes));
        self.parsed.borrow_mut().insert(file.to_path_buf(), modules);
        Ok(())
    }

    /// Resolve `name` as seen from `module`, searching the preferred MIB subdirectories first.
    pub fn resolve(&self, module: &str, name: &str, prefer: &[String]) -> Result<String, String> {
        self.resolve_in(module, name, prefer, 0).map(|arcs| {
            arcs.iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(".")
        })
    }

    fn resolve_in(
        &self,
        module: &str,
        name: &str,
        prefer: &[String],
        depth: usize,
    ) -> Result<Vec<u32>, String> {
        if depth > MAX_CHAIN {
            return Err(format!(
                "{module}::{name}: the definitions loop or nest too deeply"
            ));
        }
        let file = match self.file_for(module, prefer) {
            Ok(f) => f,
            Err(e) => {
                // The base modules are known without their files.
                return well_known(name).ok_or(e);
            }
        };
        let key = (file.clone(), format!("{module}::{name}"));
        if let Some(r) = self.resolved.borrow().get(&key) {
            return r.clone();
        }
        self.ensure_parsed(&file)?;
        let (def, import) = {
            let parsed = self.parsed.borrow();
            let m = parsed.get(&file).and_then(|mods| mods.get(module));
            (
                m.and_then(|m| m.defs.get(name).cloned()),
                m.and_then(|m| m.imports.get(name).cloned()),
            )
        };
        let result = if let Some(parts) = def {
            let mut arcs: Vec<u32> = Vec::new();
            for (i, p) in parts.iter().enumerate() {
                match p {
                    Part::Num(n) => arcs.push(*n),
                    Part::Name(parent) if i == 0 => {
                        arcs = if parent == name {
                            return Err(format!("{module}::{name} is defined in terms of itself"));
                        } else {
                            self.resolve_in(module, parent, prefer, depth + 1)?
                        };
                    }
                    Part::Name(other) => {
                        return Err(format!(
                            "{module}::{name}: cannot read the component {other} of its value"
                        ));
                    }
                }
            }
            if arcs.is_empty() {
                Err(format!("{module}::{name} has an empty value"))
            } else {
                Ok(arcs)
            }
        } else if let Some(from) = import {
            if from == module {
                Err(format!("{module} imports {name} from itself"))
            } else {
                self.resolve_in(&from, name, prefer, depth + 1)
            }
        } else {
            well_known(name).ok_or_else(|| format!("{module} does not define {name}"))
        };
        self.resolved.borrow_mut().insert(key, result.clone());
        result
    }
}

fn well_known(name: &str) -> Option<Vec<u32>> {
    WELL_KNOWN
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, o)| o.split('.').filter_map(|a| a.parse().ok()).collect())
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Ident(String),
    Num(String),
    Sym(&'static str),
    Other,
}

fn tokens(text: &str) -> Vec<Tok> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
        } else if c == b'-' && b.get(i + 1) == Some(&b'-') {
            // A comment runs to the end of the line or to the next `--`.
            i += 2;
            while i < b.len() && b[i] != b'\n' {
                if b[i] == b'-' && b.get(i + 1) == Some(&b'-') {
                    i += 2;
                    break;
                }
                i += 1;
            }
        } else if c == b'"' {
            i += 1;
            while i < b.len() && b[i] != b'"' {
                i += 1;
            }
            i += 1;
        } else if c.is_ascii_alphabetic() {
            let start = i;
            while i < b.len()
                && (b[i].is_ascii_alphanumeric()
                    || b[i] == b'_'
                    || (b[i] == b'-' && b.get(i + 1) != Some(&b'-')))
            {
                i += 1;
            }
            out.push(Tok::Ident(text[start..i].trim_end_matches('-').to_owned()));
        } else if c.is_ascii_digit() {
            let start = i;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            out.push(Tok::Num(text[start..i].to_owned()));
        } else if b[i..].starts_with(b"::=") {
            out.push(Tok::Sym("::="));
            i += 3;
        } else {
            out.push(match c {
                b'{' => Tok::Sym("{"),
                b'}' => Tok::Sym("}"),
                b'(' => Tok::Sym("("),
                b')' => Tok::Sym(")"),
                b',' => Tok::Sym(","),
                b';' => Tok::Sym(";"),
                _ => Tok::Other,
            });
            i += 1;
        }
    }
    out
}

fn parse_modules(text: &str) -> BTreeMap<String, Module> {
    let t = tokens(text);
    let ident = |i: usize| match t.get(i) {
        Some(Tok::Ident(s)) => Some(s.as_str()),
        _ => None,
    };
    let mut out = BTreeMap::new();
    let mut i = 0;
    while i < t.len() {
        // `Name DEFINITIONS [tags] ::= BEGIN`
        if ident(i + 1) == Some("DEFINITIONS")
            && let Some(name) = ident(i)
        {
            let name = name.to_owned();
            let mut j = i + 2;
            while j < t.len() && t[j] != Tok::Sym("::=") && j < i + 8 {
                j += 1;
            }
            if ident(j + 1) != Some("BEGIN") {
                i += 1;
                continue;
            }
            let (module, end) = parse_body(&t, j + 2);
            out.insert(name, module);
            i = end;
        } else {
            i += 1;
        }
    }
    out
}

fn parse_body(t: &[Tok], start: usize) -> (Module, usize) {
    let ident = |i: usize| match t.get(i) {
        Some(Tok::Ident(s)) => Some(s.as_str()),
        _ => None,
    };
    let mut m = Module::default();
    let mut current: Option<String> = None;
    let mut i = start;
    while i < t.len() {
        match &t[i] {
            Tok::Ident(s) if s == "END" => return (m, i + 1),
            Tok::Ident(s) if s == "IMPORTS" => {
                let mut pending: Vec<String> = Vec::new();
                i += 1;
                while i < t.len() && t[i] != Tok::Sym(";") {
                    match &t[i] {
                        Tok::Ident(f) if f == "FROM" => {
                            if let Some(from) = ident(i + 1) {
                                for p in pending.drain(..) {
                                    m.imports.insert(p, from.to_owned());
                                }
                            }
                            i += 2;
                            continue;
                        }
                        Tok::Ident(s) => pending.push(s.clone()),
                        _ => {}
                    }
                    i += 1;
                }
            }
            // Descriptors start in lower case by the SMI rules, but some MIBs that LibreNMS
            // patched for net-snmp use upper case. `SYNTAX OBJECT IDENTIFIER` inside an
            // object is not an assignment: an assignment is followed by `::=`.
            Tok::Ident(s) if s.starts_with(|c: char| c.is_ascii_alphabetic()) => {
                let next = ident(i + 1);
                if next.is_some_and(|n| MACROS.contains(&n))
                    || (next == Some("OBJECT")
                        && ident(i + 2) == Some("IDENTIFIER")
                        && t.get(i + 3) == Some(&Tok::Sym("::=")))
                {
                    current = Some(s.clone());
                }
            }
            Tok::Sym("::=") if t.get(i + 1) == Some(&Tok::Sym("{")) => {
                let mut parts = Vec::new();
                let mut j = i + 2;
                let mut ok = true;
                while j < t.len() && t[j] != Tok::Sym("}") {
                    match &t[j] {
                        Tok::Ident(n) => {
                            if t.get(j + 1) == Some(&Tok::Sym("("))
                                && let Some(Tok::Num(v)) = t.get(j + 2)
                            {
                                match v.parse() {
                                    Ok(v) => parts.push(Part::Num(v)),
                                    Err(_) => ok = false,
                                }
                                j += 4;
                                continue;
                            }
                            parts.push(Part::Name(n.clone()));
                        }
                        Tok::Num(v) => match v.parse() {
                            Ok(v) => parts.push(Part::Num(v)),
                            Err(_) => ok = false,
                        },
                        _ => ok = false,
                    }
                    j += 1;
                    if parts.len() > 128 {
                        ok = false;
                        break;
                    }
                }
                if let Some(name) = current.take()
                    && ok
                    && !parts.is_empty()
                {
                    m.defs.insert(name, parts);
                }
                i = j;
            }
            _ => {}
        }
        i += 1;
    }
    (m, i)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"
EXAMPLE-SMI DEFINITIONS ::= BEGIN
IMPORTS enterprises FROM SNMPv2-SMI;
-- An invented module under the documentation enterprise number.
example MODULE-IDENTITY
    LAST-UPDATED "202611010000Z"
    ORGANIZATION "Example"
    DESCRIPTION "Some text with ::= { braces 1 } inside"
    ::= { enterprises 32473 }
exampleProducts OBJECT IDENTIFIER ::= { example 1 }
END
"#;

    const ENV: &str = r#"
EXAMPLE-ENV-MIB DEFINITIONS ::= BEGIN
IMPORTS
    OBJECT-TYPE, Integer32 FROM SNMPv2-SMI
    example FROM EXAMPLE-SMI;
envMIB OBJECT IDENTIFIER ::= { example 2 }
envTable OBJECT-TYPE
    SYNTAX SEQUENCE OF EnvEntry
    MAX-ACCESS not-accessible
    STATUS current
    DESCRIPTION "--not a comment--"
    ::= { envMIB 3 }
envEntry OBJECT-TYPE
    SYNTAX EnvEntry
    INDEX { envIndex }
    ::= { envTable 1 }
EnvEntry ::= SEQUENCE { envIndex Integer32, envOid OBJECT IDENTIFIER, envTemp Integer32 }
envTemp OBJECT-TYPE -- tenths of a degree
    SYNTAX Integer32
    ::= { envEntry 3 }
envLoop OBJECT IDENTIFIER ::= { envLoop 1 }
envOld OBJECT IDENTIFIER ::= { iso org(3) dod(6) 1 4 1 32473 9 }
END
"#;

    fn index() -> (tempfile::TempDir, MibIndex) {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("EXAMPLE-SMI"), BASE).expect("write");
        std::fs::create_dir(dir.path().join("example")).expect("mkdir");
        std::fs::write(dir.path().join("example/EXAMPLE-ENV-MIB"), ENV).expect("write");
        // A second, different copy elsewhere: ambiguous unless a directory is preferred.
        std::fs::create_dir(dir.path().join("other")).expect("mkdir");
        std::fs::write(
            dir.path().join("other/EXAMPLE-ENV-MIB"),
            ENV.replace("{ envMIB 3 }", "{ envMIB 4 }"),
        )
        .expect("write");
        let idx = MibIndex::open(dir.path()).expect("index");
        (dir, idx)
    }

    #[test]
    fn names_resolve_through_imports_and_parents() {
        let (_d, idx) = index();
        let prefer = vec!["example".to_owned()];
        assert_eq!(
            idx.resolve("EXAMPLE-ENV-MIB", "envTemp", &prefer)
                .as_deref(),
            Ok("1.3.6.1.4.1.32473.2.3.1.3")
        );
        assert_eq!(
            idx.resolve("EXAMPLE-ENV-MIB", "example", &prefer)
                .as_deref(),
            Ok("1.3.6.1.4.1.32473")
        );
        assert_eq!(
            idx.resolve("EXAMPLE-ENV-MIB", "envOld", &prefer).as_deref(),
            Ok("1.3.6.1.4.1.32473.9")
        );
        let other = vec!["other".to_owned()];
        assert_eq!(
            idx.resolve("EXAMPLE-ENV-MIB", "envTemp", &other).as_deref(),
            Ok("1.3.6.1.4.1.32473.2.4.1.3")
        );
    }

    #[test]
    fn what_cannot_be_resolved_is_reported() {
        let (_d, idx) = index();
        let prefer = vec!["example".to_owned()];
        let ambiguous = idx.resolve("EXAMPLE-ENV-MIB", "envTemp", &[]).unwrap_err();
        assert!(ambiguous.contains("2 files"), "{ambiguous}");
        assert!(idx.resolve("EXAMPLE-ENV-MIB", "envNone", &prefer).is_err());
        assert!(idx.resolve("NO-SUCH-MIB", "x", &prefer).is_err());
        assert!(idx.resolve("EXAMPLE-ENV-MIB", "envLoop", &prefer).is_err());
        // Columns named only in a SEQUENCE are not objects.
        assert!(idx.resolve("EXAMPLE-ENV-MIB", "envOid", &prefer).is_err());
    }

    #[test]
    fn upper_case_names_and_text_outside_ascii_are_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("EXAMPLE-SMI"), BASE).expect("write");
        std::fs::write(
            dir.path().join("EXAMPLE-BMC-MIB"),
            "-- Notes in another script: \u{4f8b}\u{ff0c}\u{5b50}\n\
             EXAMPLE-BMC-MIB DEFINITIONS ::= BEGIN\n\
             IMPORTS OBJECT-TYPE FROM SNMPv2-SMI example FROM EXAMPLE-SMI;\n\
             PlatformInfo OBJECT IDENTIFIER ::= { example 7 }\n\
             \u{ff0c} stray text a parser has to step over\n\
             Reading-16 OBJECT-TYPE\n\
                 SYNTAX OBJECT IDENTIFIER\n\
                 DESCRIPTION \"\u{ff0c} ::= { nothing 9 }\"\n\
                 ::= { PlatformInfo 5 }\n\
             END\n",
        )
        .expect("write");
        let idx = MibIndex::open(dir.path()).expect("index");
        assert_eq!(
            idx.resolve("EXAMPLE-BMC-MIB", "Reading-16", &[]).as_deref(),
            Ok("1.3.6.1.4.1.32473.7.5")
        );
        // `SYNTAX OBJECT IDENTIFIER` inside an object is not an assignment.
        assert!(idx.resolve("EXAMPLE-BMC-MIB", "SYNTAX", &[]).is_err());
    }
}
