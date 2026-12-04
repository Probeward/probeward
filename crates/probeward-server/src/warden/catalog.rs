//! The fixed catalogue of read-only checks the broker runs over SSH, and the command of each
//! playbook action.
//!
//! The harness names a check and gives a few constrained arguments; it never supplies a command
//! line. Every argument is validated with the model's validators before a command is composed,
//! and is single-quoted on top of that, so a value that slipped past a validator would still be
//! one word to the shell. The commands are composed here and nowhere else, so a test can compare
//! what an SSH client was asked to run with this catalogue exactly.

use probeward_model::{ActionKind, is_plain_path, is_unit_name};
use serde_json::{Map, Value};

/// Most lines a journal or log check returns.
pub const MAX_LINES: u64 = 200;
pub const DEFAULT_LINES: u64 = 50;
/// Longest path `http_local` accepts.
pub const MAX_HTTP_PATH: usize = 200;
/// Longest filter `units` accepts.
pub const MAX_UNIT_MATCH: usize = 64;

/// The checks and what each says, as the `incident` tool lists them.
pub const CHECKS: &[(&str, &str)] = &[
    ("unit_status", "{unit}: systemctl status of one unit"),
    (
        "unit_journal",
        "{unit, lines<=200}: the newest journal lines of one unit",
    ),
    ("failed_units", "the units systemd lists as failed"),
    (
        "units",
        "{match?}: every service unit with its state, running or stopped; match keeps the lines holding that text",
    ),
    (
        "log_tail",
        "{path, lines<=200}: the newest lines of a file inside the playbook's log paths",
    ),
    ("disk", "free space per file system"),
    ("memory", "memory and swap use"),
    ("load", "load average, uptime and processor count"),
    (
        "processes",
        "the top processes by processor and by memory, names only",
    ),
    (
        "listeners",
        "listening TCP and UDP sockets, with the owning program's name where the account may see it",
    ),
    (
        "http_local",
        "{port, path}: GET http://127.0.0.1:port/path on the host; status code and time only",
    ),
];

/// A check the harness asked for, with its arguments validated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Check {
    UnitStatus {
        unit: String,
    },
    UnitJournal {
        unit: String,
        lines: u64,
    },
    FailedUnits,
    /// Every service unit, loaded or not, running or stopped: a unit stopped on purpose is
    /// not failed, and `failed_units` does not list it.
    Units {
        filter: Option<String>,
    },
    LogTail {
        path: String,
        lines: u64,
        /// The playbook's log paths that contain `path`; the command checks again on the host,
        /// after symbolic links are resolved.
        roots: Vec<String>,
    },
    Disk,
    Memory,
    Load,
    Processes,
    Listeners,
    HttpLocal {
        port: u16,
        path: String,
    },
}

/// Why an argument was refused. The message is meant for the harness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArgError(pub String);

impl std::fmt::Display for ArgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn refuse(msg: impl Into<String>) -> ArgError {
    ArgError(msg.into())
}

/// Wrap in single quotes for a POSIX shell. Validated values never hold a quote; this is the
/// second line of defence, not the first.
pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

fn only(args: &Map<String, Value>, allowed: &[&str]) -> Result<(), ArgError> {
    for k in args.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(refuse(format!(
                "unknown argument `{}` for this check",
                printable(k)
            )));
        }
    }
    Ok(())
}

/// A name from the harness, cut and stripped of control characters for a message.
pub fn printable(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect::<String>()
}

fn unit(args: &Map<String, Value>) -> Result<String, ArgError> {
    match args.get("unit") {
        Some(Value::String(u)) if is_unit_name(u) => Ok(u.clone()),
        Some(Value::String(_)) => Err(refuse(
            "`unit` must be a systemd unit name: letters, digits and @ . _ -, not starting with - or .",
        )),
        Some(_) => Err(refuse("`unit` must be a string")),
        None => Err(refuse("`unit` is required")),
    }
}

/// A filter for `units`: a piece of a unit name or description, of letters, digits and
/// `@ . _ -`, not starting with `-`.
pub fn is_unit_match(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_UNIT_MATCH
        && !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '-'))
}

fn unit_match(args: &Map<String, Value>) -> Result<Option<String>, ArgError> {
    match args.get("match") {
        None => Ok(None),
        Some(Value::String(m)) if is_unit_match(m) => Ok(Some(m.clone())),
        Some(_) => Err(refuse(format!(
            "`match` must be a piece of a unit name: letters, digits and @ . _ -, not starting \
             with -, at most {MAX_UNIT_MATCH} characters; no wildcards"
        ))),
    }
}

fn lines(args: &Map<String, Value>) -> Result<u64, ArgError> {
    match args.get("lines") {
        None => Ok(DEFAULT_LINES),
        Some(Value::Number(n)) => match n.as_u64() {
            Some(l) if (1..=MAX_LINES).contains(&l) => Ok(l),
            _ => Err(refuse(format!(
                "`lines` must be a whole number from 1 to {MAX_LINES}"
            ))),
        },
        Some(_) => Err(refuse(format!(
            "`lines` must be a whole number from 1 to {MAX_LINES}"
        ))),
    }
}

/// The playbook's log paths that hold `path`: the path itself, or a directory above it.
pub fn log_roots(path: &str, log_paths: &[String]) -> Vec<String> {
    log_paths
        .iter()
        .filter(|root| is_plain_path(root))
        .filter(|root| {
            // `/` alone would open every file on the host; it is not taken as a log path.
            let r = root.trim_end_matches('/');
            !r.is_empty()
                && (path == r
                    || path
                        .strip_prefix(r)
                        .is_some_and(|rest| rest.starts_with('/')))
        })
        .cloned()
        .collect()
}

/// A path for `http_local`: `/` and then letters, digits and `/ . _ - ~`, without `..` and
/// without a part that starts with `-`.
pub fn is_http_path(p: &str) -> bool {
    p.starts_with('/')
        && p.len() <= MAX_HTTP_PATH
        && p.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '~'))
        && !p
            .split('/')
            .any(|part| part == ".." || part.starts_with('-'))
}

/// A file for `log_tail`: a plain path (the model's rule) none of whose parts starts with `-`.
/// The path is absolute and follows `--`, so such a part could not be read as an option; it is
/// refused all the same, since no log file needs one.
pub fn is_log_path(p: &str) -> bool {
    is_plain_path(p) && !p.split('/').any(|part| part.starts_with('-'))
}

impl Check {
    /// Validate the harness's choice. `args` are the arguments besides `role` and `check`.
    pub fn parse(
        check: &str,
        args: &Map<String, Value>,
        log_paths: &[String],
    ) -> Result<Check, ArgError> {
        let c = match check {
            "unit_status" => {
                only(args, &["unit"])?;
                Check::UnitStatus { unit: unit(args)? }
            }
            "unit_journal" => {
                only(args, &["unit", "lines"])?;
                Check::UnitJournal {
                    unit: unit(args)?,
                    lines: lines(args)?,
                }
            }
            "failed_units" => {
                only(args, &[])?;
                Check::FailedUnits
            }
            "units" => {
                only(args, &["match"])?;
                Check::Units {
                    filter: unit_match(args)?,
                }
            }
            "log_tail" => {
                only(args, &["path", "lines"])?;
                let path = match args.get("path") {
                    Some(Value::String(p)) if is_log_path(p) => p.clone(),
                    Some(Value::String(_)) => {
                        return Err(refuse(
                            "`path` must be an absolute path of letters, digits and / . _ - +, without .. \
                             and without a part that starts with -",
                        ));
                    }
                    Some(_) => return Err(refuse("`path` must be a string")),
                    None => return Err(refuse("`path` is required")),
                };
                let roots = log_roots(&path, log_paths);
                if roots.is_empty() {
                    return Err(refuse(
                        "`path` is not inside the playbook's log paths; the incident tool lists them",
                    ));
                }
                Check::LogTail {
                    path,
                    lines: lines(args)?,
                    roots,
                }
            }
            "disk" => {
                only(args, &[])?;
                Check::Disk
            }
            "memory" => {
                only(args, &[])?;
                Check::Memory
            }
            "load" => {
                only(args, &[])?;
                Check::Load
            }
            "processes" => {
                only(args, &[])?;
                Check::Processes
            }
            "listeners" => {
                only(args, &[])?;
                Check::Listeners
            }
            "http_local" => {
                only(args, &["port", "path"])?;
                let port = match args.get("port") {
                    Some(Value::Number(n)) => n
                        .as_u64()
                        .filter(|p| (1..=65535).contains(p))
                        .and_then(|p| u16::try_from(p).ok())
                        .ok_or_else(|| refuse("`port` must be a whole number from 1 to 65535"))?,
                    Some(_) => return Err(refuse("`port` must be a whole number from 1 to 65535")),
                    None => return Err(refuse("`port` is required")),
                };
                let path = match args.get("path") {
                    None => "/".to_owned(),
                    Some(Value::String(p)) if is_http_path(p) => p.clone(),
                    Some(_) => {
                        return Err(refuse(format!(
                            "`path` must start with / and hold only letters, digits and / . _ - ~, \
                             without .., at most {MAX_HTTP_PATH} characters"
                        )));
                    }
                };
                Check::HttpLocal { port, path }
            }
            other => {
                return Err(refuse(format!(
                    "there is no check `{}`; the incident tool lists them",
                    printable(other)
                )));
            }
        };
        Ok(c)
    }

    pub fn name(&self) -> &'static str {
        match self {
            Check::UnitStatus { .. } => "unit_status",
            Check::UnitJournal { .. } => "unit_journal",
            Check::FailedUnits => "failed_units",
            Check::Units { .. } => "units",
            Check::LogTail { .. } => "log_tail",
            Check::Disk => "disk",
            Check::Memory => "memory",
            Check::Load => "load",
            Check::Processes => "processes",
            Check::Listeners => "listeners",
            Check::HttpLocal { .. } => "http_local",
        }
    }

    /// One line for the trail: the check and its validated arguments.
    pub fn summary(&self) -> String {
        match self {
            Check::UnitStatus { unit } => format!("unit_status unit={unit}"),
            Check::UnitJournal { unit, lines } => {
                format!("unit_journal unit={unit} lines={lines}")
            }
            Check::LogTail { path, lines, .. } => format!("log_tail path={path} lines={lines}"),
            Check::Units { filter: Some(m) } => format!("units match={m}"),
            Check::HttpLocal { port, path } => format!("http_local port={port} path={path}"),
            other => other.name().to_owned(),
        }
    }

    /// Whether the newest output matters most, so that a cut keeps the end.
    pub fn keeps_tail(&self) -> bool {
        matches!(self, Check::UnitJournal { .. } | Check::LogTail { .. })
    }

    /// The command line sent over SSH.
    pub fn command(&self) -> String {
        match self {
            Check::UnitStatus { unit } => format!(
                "systemctl status --no-pager --full --lines=0 -- {}",
                sh_quote(unit)
            ),
            Check::UnitJournal { unit, lines } => format!(
                "journalctl --no-pager --output=short-iso --lines={lines} --unit={}",
                sh_quote(unit)
            ),
            Check::FailedUnits => {
                "systemctl list-units --failed --no-pager --plain --no-legend".to_owned()
            }
            Check::Units { filter } => {
                let list =
                    "systemctl list-units --type=service --all --no-pager --plain --no-legend";
                match filter {
                    // grep's own status is dropped: no matching line is an answer, not an error.
                    Some(m) => format!("{list} | {{ grep -i -F -e {} || true; }}", sh_quote(m)),
                    None => list.to_owned(),
                }
            }
            // The file is resolved on the host and must still lie inside an allowed directory,
            // so a symbolic link in a log directory cannot lead elsewhere.
            Check::LogTail { path, lines, roots } => {
                let roots = roots
                    .iter()
                    .map(|r| sh_quote(r))
                    .collect::<Vec<_>>()
                    .join(" ");
                format!(
                    "p=$(readlink -e -- {}) || {{ echo 'no such file' >&2; exit 3; }}; \
                     for r in {roots}; do r=$(readlink -e -- \"$r\") || continue; \
                     case \"$p\" in \"$r\"|\"$r\"/*) exec tail -n {lines} -- \"$p\";; esac; done; \
                     echo 'the file resolves outside the allowed log paths' >&2; exit 4",
                    sh_quote(path)
                )
            }
            Check::Disk => "df -P -h".to_owned(),
            Check::Memory => "free -m".to_owned(),
            Check::Load => "uptime; nproc".to_owned(),
            // `comm` is the program name without its arguments, which can hold secrets.
            Check::Processes => {
                "ps -eo pid,user,pcpu,pmem,rss,etime,comm --sort=-pcpu | head -n 16; echo; \
                 ps -eo pid,user,pcpu,pmem,rss,etime,comm --sort=-pmem | head -n 16"
                    .to_owned()
            }
            // With -p the program's name shows, which ties a port to its service. ss prints the
            // name only, never the arguments; an account that may not see a process just gets
            // the socket without it.
            Check::Listeners => "ss -H -l -t -u -n -p".to_owned(),
            Check::HttpLocal { port, path } => format!(
                "curl -q -sS -o /dev/null --max-time 10 --noproxy '*' --proto =http \
                 -w '%{{http_code}} %{{time_total}}s\\n' -- {}",
                sh_quote(&format!("http://127.0.0.1:{port}{path}"))
            ),
        }
    }
}

/// The command of a playbook action. Unit actions run `systemctl`, through `sudo -n` unless the
/// account is root; a command action runs as the administrator wrote it.
pub fn action_command(kind: &ActionKind) -> Result<String, ArgError> {
    let unit_cmd = |verb: &str, unit: &str| -> Result<String, ArgError> {
        if !is_unit_name(unit) {
            return Err(refuse("the playbook's unit name is not valid"));
        }
        let u = sh_quote(unit);
        Ok(format!(
            "if [ \"$(id -u)\" -eq 0 ]; then systemctl {verb} -- {u}; else sudo -n systemctl {verb} -- {u}; fi"
        ))
    };
    match kind {
        ActionKind::RestartUnit { unit } => unit_cmd("restart", unit),
        ActionKind::ReloadUnit { unit } => unit_cmd("reload", unit),
        ActionKind::StartUnit { unit } => unit_cmd("start", unit),
        ActionKind::Command { command } => {
            if command.trim().is_empty() || command.chars().any(char::is_control) {
                return Err(refuse("the playbook's command is not one line"));
            }
            Ok(command.clone())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn args(v: Value) -> Map<String, Value> {
        match v {
            Value::Object(m) => m,
            _ => panic!("not an object"),
        }
    }

    fn logs() -> Vec<String> {
        vec!["/var/log/nginx".into(), "/var/log/app.log".into()]
    }

    const HOSTILE: &[&str] = &[
        "a;b",
        "a && b",
        "a|b",
        "$(id)",
        "`id`",
        "a'b",
        "a\"b",
        "a\nb",
        "a b",
        "-H",
        "--help",
        "../../etc/shadow",
        "a>b",
        "a<b",
        "${HOME}",
        "a\\b",
        "*",
        "a\u{0}b",
        "",
    ];

    #[test]
    fn unit_arguments_refuse_shell_options_and_traversal() {
        for check in ["unit_status", "unit_journal"] {
            for bad in HOSTILE {
                let r = Check::parse(check, &args(json!({ "unit": bad })), &logs());
                assert!(r.is_err(), "{check} {bad:?}");
            }
            assert!(Check::parse(check, &args(json!({ "unit": 5 })), &logs()).is_err());
            assert!(Check::parse(check, &args(json!({})), &logs()).is_err());
        }
        assert_eq!(
            Check::parse(
                "unit_status",
                &args(json!({"unit": "nginx.service"})),
                &logs()
            ),
            Ok(Check::UnitStatus {
                unit: "nginx.service".into()
            })
        );
    }

    #[test]
    fn line_counts_are_bounded_numbers() {
        for bad in [
            json!(0),
            json!(201),
            json!(-5),
            json!("50"),
            json!("-n 5"),
            json!(1.5),
        ] {
            let r = Check::parse(
                "unit_journal",
                &args(json!({"unit": "nginx.service", "lines": bad})),
                &logs(),
            );
            assert!(r.is_err(), "{bad}");
            let r = Check::parse(
                "log_tail",
                &args(json!({"path": "/var/log/app.log", "lines": bad})),
                &logs(),
            );
            assert!(r.is_err(), "{bad}");
        }
    }

    #[test]
    fn log_paths_refuse_shell_traversal_and_places_outside_the_playbook() {
        for bad in HOSTILE {
            let r = Check::parse("log_tail", &args(json!({ "path": bad })), &logs());
            assert!(r.is_err(), "{bad:?}");
            // Inside an allowed directory too; an empty name there is the directory itself.
            if !bad.is_empty() {
                let r = Check::parse(
                    "log_tail",
                    &args(json!({ "path": format!("/var/log/nginx/{bad}") })),
                    &logs(),
                );
                assert!(r.is_err(), "{bad:?}");
            }
        }
        for outside in [
            "/etc/shadow",
            "/var/log/nginx/../../../etc/shadow",
            "/var/log/nginxx/error.log",
            "/var/log/app.log.1",
            "/var/log",
            "var/log/nginx/error.log",
        ] {
            let r = Check::parse("log_tail", &args(json!({ "path": outside })), &logs());
            assert!(r.is_err(), "{outside}");
        }
        let ok = Check::parse(
            "log_tail",
            &args(json!({"path": "/var/log/nginx/error.log", "lines": 20})),
            &logs(),
        )
        .expect("inside");
        assert_eq!(
            ok,
            Check::LogTail {
                path: "/var/log/nginx/error.log".into(),
                lines: 20,
                roots: vec!["/var/log/nginx".into()]
            }
        );
        assert!(
            Check::parse(
                "log_tail",
                &args(json!({"path": "/var/log/app.log"})),
                &logs()
            )
            .is_ok()
        );
    }

    #[test]
    fn http_local_refuses_anything_but_a_port_and_a_plain_path() {
        for bad in HOSTILE {
            let r = Check::parse(
                "http_local",
                &args(json!({"port": 80, "path": bad})),
                &logs(),
            );
            assert!(r.is_err(), "{bad:?}");
            // After a leading `/` too; an empty one leaves `/`, the root, which is fine.
            if !bad.is_empty() {
                let r = Check::parse(
                    "http_local",
                    &args(json!({"port": 80, "path": format!("/{bad}")})),
                    &logs(),
                );
                assert!(r.is_err(), "{bad:?}");
            }
            let r = Check::parse("http_local", &args(json!({"port": bad})), &logs());
            assert!(r.is_err(), "{bad:?}");
        }
        for bad in [
            json!(0),
            json!(65536),
            json!(-1),
            json!("80"),
            json!("80; id"),
        ] {
            let r = Check::parse("http_local", &args(json!({ "port": bad })), &logs());
            assert!(r.is_err(), "{bad}");
        }
        for bad in [
            "/a?b=1",
            "/a#b",
            "/a%2e%2e",
            "/a/../b",
            "//evil.example.org@x",
        ] {
            let r = Check::parse(
                "http_local",
                &args(json!({"port": 80, "path": bad})),
                &logs(),
            );
            assert!(r.is_err(), "{bad}");
        }
        let ok = Check::parse(
            "http_local",
            &args(json!({"port": 8080, "path": "/health"})),
            &logs(),
        )
        .expect("ok");
        assert!(ok.command().contains("'http://127.0.0.1:8080/health'"));
    }

    #[test]
    fn checks_without_arguments_take_none_and_unknown_checks_are_refused() {
        for check in [
            "failed_units",
            "units",
            "disk",
            "memory",
            "load",
            "processes",
            "listeners",
        ] {
            assert!(Check::parse(check, &Map::new(), &logs()).is_ok());
            for bad in HOSTILE {
                let r = Check::parse(check, &args(json!({ "extra": bad })), &logs());
                assert!(r.is_err(), "{check} {bad:?}");
            }
        }
        for bad in HOSTILE.iter().chain(["shell", "unit_status;id"].iter()) {
            assert!(Check::parse(bad, &Map::new(), &logs()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn units_lists_every_service_and_its_filter_is_one_plain_word() {
        for bad in HOSTILE.iter().chain(["*dog*", "kestrel-*", "-a"].iter()) {
            let r = Check::parse("units", &args(json!({ "match": bad })), &logs());
            assert!(r.is_err(), "{bad:?}");
        }
        assert!(Check::parse("units", &args(json!({ "match": 5 })), &logs()).is_err());
        assert!(
            Check::parse(
                "units",
                &args(json!({ "match": "a".repeat(MAX_UNIT_MATCH + 1) })),
                &logs()
            )
            .is_err()
        );
        let all = Check::parse("units", &Map::new(), &logs()).expect("no filter");
        assert_eq!(
            all.command(),
            "systemctl list-units --type=service --all --no-pager --plain --no-legend"
        );
        let some = Check::parse("units", &args(json!({"match": "dogshow"})), &logs())
            .expect("a plain filter");
        assert_eq!(some.summary(), "units match=dogshow");
        assert_eq!(
            some.command(),
            "systemctl list-units --type=service --all --no-pager --plain --no-legend | \
             { grep -i -F -e 'dogshow' || true; }"
        );
    }

    #[test]
    fn every_command_quotes_what_came_from_outside() {
        let c = Check::UnitJournal {
            unit: "nginx.service".into(),
            lines: 20,
        };
        assert_eq!(
            c.command(),
            "journalctl --no-pager --output=short-iso --lines=20 --unit='nginx.service'"
        );
        let c = Check::LogTail {
            path: "/var/log/nginx/error.log".into(),
            lines: 5,
            roots: vec!["/var/log/nginx".into()],
        };
        let cmd = c.command();
        assert!(
            cmd.starts_with("p=$(readlink -e -- '/var/log/nginx/error.log')"),
            "{cmd}"
        );
        assert!(cmd.contains("for r in '/var/log/nginx'; do"), "{cmd}");
        assert_eq!(sh_quote("a'b"), r"'a'\''b'");
    }

    #[test]
    fn action_commands_come_from_the_playbook_only() {
        let cmd = action_command(&ActionKind::RestartUnit {
            unit: "shop.service".into(),
        })
        .expect("valid");
        assert!(cmd.contains("systemctl restart -- 'shop.service'"), "{cmd}");
        assert!(action_command(&ActionKind::RestartUnit { unit: "a;b".into() }).is_err());
        assert_eq!(
            action_command(&ActionKind::Command {
                command: "/usr/local/bin/rotate-cache".into()
            }),
            Ok("/usr/local/bin/rotate-cache".into())
        );
        assert!(
            action_command(&ActionKind::Command {
                command: "a\nb".into()
            })
            .is_err()
        );
    }
}
