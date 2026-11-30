//! Whether a file or a folder exists on a Windows machine, how big it is and how old, and for a
//! folder how many files it holds and how old the newest is. This is the "did the backup run"
//! check.
//!
//! The cost is kept down by the queries, not by the sensor: every query names the drive and the
//! directory, so WMI reads one directory and never walks a volume. A folder is read without its
//! sub-folders. The file-name filter is applied here; only a plain `*.ext` filter also goes into
//! the WQL, as a validated extension, to spare a folder of many files from being listed whole.

use super::win_common::{self as common, Conn};
use crate::proto::winrm::{MAX_OBJECTS, WmiObject, WqlQuery};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use probeward_model::{ChannelValue, FailureKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Item {
    /// One file: its existence, size and age.
    File,
    /// The files directly in a folder, not those in its sub-folders.
    Folder,
}

/// Parameters of the `win_file` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WinFileParams {
    /// TCP port of the WinRM listener. Defaults to 5985, or 5986 with `https`.
    #[serde(default)]
    pub port: Option<u16>,
    /// Use the HTTPS listener instead of HTTP with message encryption.
    #[serde(default)]
    pub https: bool,
    /// Accept a certificate that cannot be verified (self-signed) on the HTTPS listener.
    #[serde(default)]
    pub accept_self_signed: bool,
    /// Whether `path` is a file or a folder.
    pub item: Item,
    /// The absolute path on a local drive, such as `D:\Backups\nightly.bak` or `D:\Backups`.
    /// No environment variables, no UNC paths, no `..`.
    pub path: String,
    /// For a folder: count only the files whose name matches, with `*` for any run of
    /// characters and `?` for one, without regard to case (`*.bak`). Not allowed for a file.
    #[serde(default)]
    pub filter: Option<String>,
}

pub struct WinFile;

/// A validated path: the drive letter and the folders and name below the root.
#[derive(Debug, PartialEq, Eq)]
struct WinPath {
    drive: char,
    parts: Vec<String>,
}

/// Characters Windows does not allow in a name, and `%`, which a user may type expecting an
/// environment variable that WMI would never expand.
const FORBIDDEN: &[char] = &['<', '>', '"', '|', '?', '*', ':', '%'];

const MAX_PATH: usize = 260;

fn parse_path(raw: &str) -> Result<WinPath, String> {
    let path = raw.trim();
    if path.is_empty() {
        return Err("must not be empty".into());
    }
    if path.chars().count() > MAX_PATH || path.chars().any(char::is_control) {
        return Err(format!(
            "must be at most {MAX_PATH} characters with no control characters"
        ));
    }
    let mut chars = path.chars();
    let (Some(letter), Some(':'), Some(sep)) = (chars.next(), chars.next(), chars.next()) else {
        return Err(
            "must be an absolute path on a local drive, such as `D:\\Backups` (UNC paths and \
             relative paths are not supported)"
                .into(),
        );
    };
    if !letter.is_ascii_alphabetic() || !matches!(sep, '\\' | '/') {
        return Err(
            "must be an absolute path on a local drive, such as `D:\\Backups` (UNC paths and \
             relative paths are not supported)"
                .into(),
        );
    }
    let rest = &path[3..];
    let mut parts = Vec::new();
    // A trailing separator is allowed; an empty part anywhere else is a doubled separator.
    let trimmed = rest.strip_suffix(['\\', '/']).unwrap_or(rest);
    if !trimmed.is_empty() {
        for part in trimmed.split(['\\', '/']) {
            if part.is_empty() {
                return Err("must not contain an empty folder name (a doubled separator)".into());
            }
            if part == "." || part == ".." {
                return Err("must not contain `.` or `..`".into());
            }
            if let Some(c) = part.chars().find(|c| FORBIDDEN.contains(c)) {
                return Err(if c == '%' {
                    "must not contain `%`: environment variables are not expanded".into()
                } else {
                    format!("must not contain `{c}`, which Windows does not allow in a name")
                });
            }
            if part.ends_with(' ') || part.ends_with('.') {
                return Err(
                    "a name must not end in a space or a dot, which Windows silently removes"
                        .into(),
                );
            }
            parts.push(part.to_owned());
        }
    }
    Ok(WinPath {
        drive: letter.to_ascii_uppercase(),
        parts,
    })
}

impl WinPath {
    fn drive(&self) -> String {
        format!("{}:", self.drive)
    }

    /// `C:\a\b`; `C:\` for the root.
    fn full(&self) -> String {
        if self.parts.is_empty() {
            format!("{}:\\", self.drive)
        } else {
            format!("{}:\\{}", self.drive, self.parts.join("\\"))
        }
    }

    /// The `Path` property WMI uses for the contents of this folder: `\a\b\`, `\` at the root.
    fn as_wmi_folder(&self) -> String {
        if self.parts.is_empty() {
            "\\".into()
        } else {
            format!("\\{}\\", self.parts.join("\\"))
        }
    }

    /// The `Path` property of this item, which is that of the folder it is in.
    fn wmi_parent(&self) -> String {
        match self.parts.split_last() {
            None | Some((_, [])) => "\\".into(),
            Some((_, up)) => format!("\\{}\\", up.join("\\")),
        }
    }
}

const MAX_FILTER: usize = 128;

pub(crate) fn validate_filter(f: &str) -> Result<(), String> {
    if f.trim().is_empty() || f.chars().count() > MAX_FILTER || f.chars().any(char::is_control) {
        return Err(format!(
            "must be 1 to {MAX_FILTER} characters with no control characters"
        ));
    }
    if f.contains(['\\', '/', ':']) {
        return Err(
            "is a file name pattern, not a path: it must not contain `\\`, `/` or `:`".into(),
        );
    }
    if f.chars().any(|c| matches!(c, '<' | '>' | '"' | '|')) {
        return Err("must not contain `<`, `>`, `\"` or `|`".into());
    }
    Ok(())
}

fn fold(c: char) -> char {
    c.to_lowercase().next().unwrap_or(c)
}

/// `*` and `?` matching without regard to case. Linear in the product of the lengths at worst,
/// with no recursion, so a hostile pattern costs nothing.
pub(crate) fn glob(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().map(fold).collect();
    let n: Vec<char> = name.chars().map(fold).collect();
    let (mut pi, mut ni) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) && p[pi] != '*' {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ni));
            pi += 1;
        } else if let Some((sp, sn)) = star {
            pi = sp + 1;
            ni = sn + 1;
            star = Some((sp, sn + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

/// The extension of a plain `*.ext` filter, which WMI can apply itself. Anything else, and any
/// extension with a character beyond letters, digits and underscore, is left to [`glob`].
fn simple_extension(filter: &str) -> Option<&str> {
    let ext = filter.strip_prefix("*.")?;
    (!ext.is_empty()
        && ext.len() <= 16
        && ext.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
    .then_some(ext)
}

impl KindSpec for WinFile {
    const KIND: &'static str = "win_file";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Windows;
    type Params = WinFileParams;

    fn validate(p: &WinFileParams) -> Result<(), ParamError> {
        common::validate_conn(p.port)?;
        let path = parse_path(&p.path).map_err(|m| ParamError::field("path", m))?;
        if p.item == Item::File && path.parts.is_empty() {
            return Err(ParamError::field(
                "path",
                "is a drive, not a file; name a file, or set item to folder",
            ));
        }
        if let Some(f) = &p.filter {
            if p.item == Item::File {
                return Err(ParamError::field(
                    "filter",
                    "applies to a folder only; a file is named by its path",
                ));
            }
            validate_filter(f).map_err(|m| ParamError::field("filter", m))?;
        }
        Ok(())
    }

    fn identity(p: &WinFileParams) -> String {
        let path = parse_path(&p.path).map_or_else(|_| p.path.clone(), |w| w.full());
        format!(
            "win_file:{:?}:{}:{}",
            p.item,
            path.to_lowercase(),
            p.filter.as_deref().unwrap_or("").to_lowercase()
        )
    }

    fn build(p: WinFileParams) -> Box<dyn Sensor> {
        Box::new(FileSensor(p))
    }
}

struct FileSensor(WinFileParams);

pub(crate) fn bytes_text(b: f64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = b;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{v:.0} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// The target's own clock, so a skewed clock on either side does not turn a fresh file into an
/// old one. The poll's time stands in only when the target sends none.
const CLOCK_WQL: &str = "SELECT LocalDateTime FROM Win32_OperatingSystem";

fn target_now(objects: &[WmiObject], ctx: &PollContext) -> DateTime<Utc> {
    objects
        .first()
        .and_then(|o| o.text("LocalDateTime"))
        .and_then(common::parse_datetime)
        .unwrap_or(ctx.now)
}

fn age_seconds(now: DateTime<Utc>, modified: DateTime<Utc>) -> f64 {
    // A file stamped in the future (a clock that runs ahead of ours) is as new as can be.
    (now - modified).num_seconds().max(0) as f64
}

/// The last component of a WMI file name (`C:\a\b.txt` is `b.txt`).
fn base_name(full: &str) -> &str {
    full.rsplit('\\').next().unwrap_or(full)
}

#[async_trait]
impl Sensor for FileSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let conn = Conn {
            port: p.port,
            https: p.https,
            accept_self_signed: p.accept_self_signed,
        };
        // Validated when the sensor was created; a stored sensor that no longer passes is a
        // configuration problem, not a crash.
        let path = match parse_path(&p.path) {
            Ok(w) => w,
            Err(m) => {
                return PollOutput::failed(
                    FailureKind::Config,
                    format!("the path is not usable: {m}"),
                    previous,
                );
            }
        };
        match p.item {
            Item::File => self.file(ctx, &conn, &path, previous).await,
            Item::Folder => self.folder(ctx, &conn, &path, previous).await,
        }
    }
}

impl FileSensor {
    async fn file(
        &self,
        ctx: &PollContext,
        conn: &Conn,
        path: &WinPath,
        previous: Option<Value>,
    ) -> PollOutput {
        let full = path.full();
        if path.parts.is_empty() {
            return PollOutput::failed(
                FailureKind::Config,
                format!("{full} is a drive, not a file"),
                previous,
            );
        }
        let wql = format!(
            "SELECT Name,FileSize,LastModified FROM CIM_DataFile \
             WHERE Drive='{}' AND Path='{}' AND Name='{}'",
            common::wql_string(&path.drive()),
            common::wql_string(&path.wmi_parent()),
            common::wql_string(&full)
        );
        let results = match common::run(
            ctx,
            conn,
            &[WqlQuery::cimv2(wql), WqlQuery::cimv2(CLOCK_WQL)],
            &previous,
        )
        .await
        {
            Ok(r) => r,
            Err(out) => return out,
        };
        let Some(file) = results[0].first() else {
            return PollOutput::ok(
                vec![
                    ChannelValue::new("exists", 0.0),
                    ChannelValue::unknown("size_bytes"),
                    ChannelValue::unknown("age_s"),
                ],
                None,
                Some(format!(
                    "the file {full} does not exist, or the account cannot see it"
                )),
                previous,
            );
        };
        let size = file.u64("FileSize");
        let modified = file.text("LastModified").and_then(common::parse_datetime);
        let now = target_now(&results[1], ctx);
        let age = modified.map(|m| age_seconds(now, m));
        let mut message = format!(
            "{full}: {}",
            size.map_or("size unknown".into(), |s| bytes_text(s as f64))
        );
        match age {
            Some(a) => {
                message.push_str(&format!(", last written {} ago", common::duration_text(a)))
            }
            None => message.push_str(", last write time unknown"),
        }
        PollOutput::ok(
            vec![
                ChannelValue::new("exists", 1.0),
                size.map_or_else(
                    || ChannelValue::unknown("size_bytes"),
                    |s| ChannelValue::new("size_bytes", s as f64),
                ),
                age.map_or_else(
                    || ChannelValue::unknown("age_s"),
                    |a| ChannelValue::new("age_s", a),
                ),
            ],
            None,
            Some(message),
            previous,
        )
    }

    async fn folder(
        &self,
        ctx: &PollContext,
        conn: &Conn,
        path: &WinPath,
        previous: Option<Value>,
    ) -> PollOutput {
        let full = path.full();
        let filter = self.0.filter.as_deref().map(str::trim);
        let mut list = format!(
            "SELECT Name,FileSize,LastModified FROM CIM_DataFile WHERE Drive='{}' AND Path='{}'",
            common::wql_string(&path.drive()),
            common::wql_string(&path.as_wmi_folder())
        );
        if let Some(ext) = filter.and_then(simple_extension) {
            list.push_str(&format!(" AND Extension='{}'", common::wql_string(ext)));
        }
        // The root of a drive is not a Win32_Directory instance; the drive itself says it is
        // there.
        let exists = if path.parts.is_empty() {
            format!(
                "SELECT DeviceID FROM Win32_LogicalDisk WHERE DeviceID='{}'",
                common::wql_string(&path.drive())
            )
        } else {
            format!(
                "SELECT Name FROM Win32_Directory WHERE Drive='{}' AND Path='{}' AND Name='{}'",
                common::wql_string(&path.drive()),
                common::wql_string(&path.wmi_parent()),
                common::wql_string(&full)
            )
        };
        let results = match common::run(
            ctx,
            conn,
            &[
                WqlQuery::cimv2(list),
                WqlQuery::cimv2(exists),
                WqlQuery::cimv2(CLOCK_WQL),
            ],
            &previous,
        )
        .await
        {
            Ok(r) => r,
            Err(out) => return out,
        };
        let (listed, dir) = (&results[0], &results[1]);
        if listed.len() >= MAX_OBJECTS {
            return PollOutput::failed(
                FailureKind::Config,
                format!(
                    "{full} holds {MAX_OBJECTS} or more files to look at; narrow it with a \
                     filter such as *.bak, or point the sensor at a smaller folder"
                ),
                previous,
            );
        }
        if dir.is_empty() && listed.is_empty() {
            return PollOutput::ok(
                vec![
                    ChannelValue::new("exists", 0.0),
                    ChannelValue::new("file_count", 0.0),
                    ChannelValue::unknown("size_bytes"),
                    ChannelValue::unknown("age_s"),
                ],
                None,
                Some(format!(
                    "the folder {full} does not exist, or the account cannot see it"
                )),
                previous,
            );
        }
        let kept: Vec<&WmiObject> = listed
            .iter()
            .filter(|o| match (filter, o.text("Name")) {
                (Some(f), Some(n)) => glob(f, base_name(n)),
                (_, None) => false,
                (None, Some(_)) => true,
            })
            .collect();
        let size: u64 = kept.iter().filter_map(|o| o.u64("FileSize")).sum();
        let newest = kept
            .iter()
            .filter_map(|o| {
                let at = common::parse_datetime(o.text("LastModified")?)?;
                Some((at, base_name(o.text("Name")?)))
            })
            .max_by_key(|(at, _)| *at);
        let now = target_now(&results[2], ctx);
        let age = newest.map(|(at, _)| age_seconds(now, at));
        let what = filter.map_or_else(String::new, |f| format!(" matching {f}"));
        let message = match (kept.len(), newest) {
            (0, _) if !listed.is_empty() => {
                format!("{full} holds {} file(s) but none{what}", listed.len())
            }
            (0, _) => format!("{full} holds no files{what}"),
            (n, Some((_, name))) => format!(
                "{full}: {n} file(s){what}, {}; newest is {name}, written {} ago",
                bytes_text(size as f64),
                common::duration_text(age.unwrap_or(0.0))
            ),
            (n, None) => format!(
                "{full}: {n} file(s){what}, {}; no write time could be read",
                bytes_text(size as f64)
            ),
        };
        PollOutput::ok(
            vec![
                ChannelValue::new("exists", 1.0),
                ChannelValue::new("file_count", kept.len() as f64),
                ChannelValue::new("size_bytes", size as f64),
                age.map_or_else(
                    || ChannelValue::unknown("age_s"),
                    |a| ChannelValue::new("age_s", a),
                ),
            ],
            None,
            Some(message),
            previous,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_split_for_wmi() {
        let p = parse_path(r"d:\Backups\nightly\db.bak").unwrap();
        assert_eq!(p.full(), r"D:\Backups\nightly\db.bak");
        assert_eq!(p.wmi_parent(), r"\Backups\nightly\");
        assert_eq!(p.as_wmi_folder(), r"\Backups\nightly\db.bak\");
        let top = parse_path(r"C:\file.txt").unwrap();
        assert_eq!(top.wmi_parent(), r"\");
        let root = parse_path(r"C:\").unwrap();
        assert!(root.parts.is_empty());
        assert_eq!(root.as_wmi_folder(), r"\");
        // Forward slashes and a trailing separator are normalised.
        assert_eq!(
            parse_path("C:/a/b/").unwrap(),
            parse_path(r"C:\a\b").unwrap()
        );
        assert_eq!(parse_path(r"C:\it's here").unwrap().parts, ["it's here"]);
    }

    #[test]
    fn hostile_paths_are_refused() {
        for bad in [
            "",
            "   ",
            "C:",
            "C",
            "a.txt",
            r"\\server\share\x",
            r"\\?\C:\x",
            r"\Windows",
            r"C:\a\..\b",
            r"C:\..",
            r"C:\.\a",
            r"C:\a\\b",
            r"C:\a\b*",
            r"C:\a\?.txt",
            r"C:\a|b",
            "C:\\a\"b",
            r"C:\a<b",
            r"C:\a:stream",
            r"C:\%TEMP%\x",
            "C:\\a\nb",
            r"C:\a\b \c",
            r"C:\a\b.\c",
            r"1:\a",
        ] {
            assert!(parse_path(bad).is_err(), "{bad:?}");
        }
        assert!(parse_path(&format!("C:\\{}", "a".repeat(300))).is_err());
    }

    #[test]
    fn globs_match_names_like_a_directory_listing() {
        assert!(glob("*.bak", "Nightly.BAK"));
        assert!(glob("*.bak", ".bak"));
        assert!(!glob("*.bak", "nightly.bak.tmp"));
        assert!(glob("db-????.bak", "db-2026.bak"));
        assert!(!glob("db-????.bak", "db-26.bak"));
        assert!(glob("*", "anything"));
        assert!(glob("*", ""));
        assert!(glob("a*b*c", "aXXbYYc"));
        assert!(!glob("a*b*c", "aXXbYY"));
        assert!(glob("Ünï*", "ünïcode.txt"));
        // Many wildcards on a name that almost matches do not blow up.
        let hostile = "*a".repeat(40) + "b";
        assert!(!glob(&hostile, &"a".repeat(2000)));
    }

    #[test]
    fn only_a_plain_extension_goes_into_the_query() {
        assert_eq!(simple_extension("*.bak"), Some("bak"));
        assert_eq!(simple_extension("*.7z"), Some("7z"));
        for no in [
            "*.b*", "*.b?k", "*.", "x*.bak", "*.ba'k", "*.tar.gz", "*.bak ", "bak",
        ] {
            assert_eq!(simple_extension(no), None, "{no:?}");
        }
    }
}
