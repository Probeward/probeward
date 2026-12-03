//! The Warden's settings, from `PROBEWARD_WARDEN_*` environment variables, and the checks made
//! before it starts: a token file only its owner can read, a private state directory, harness
//! binaries that exist, and a harness account that is not root.

use probeward_model::HarnessKind;
use std::path::{Path, PathBuf};
use std::time::Duration;
use url::Url;
use zeroize::Zeroizing;

/// One harness this Warden can start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarnessBin {
    pub kind: HarnessKind,
    /// Absolute path of the program.
    pub path: PathBuf,
}

#[derive(Clone, Debug)]
pub struct WardenConfig {
    /// The core's base URL; the API is under `api/v1/warden/`.
    pub core_url: Url,
    pub token_file: PathBuf,
    /// The only authority trusted for the core's certificate, when given.
    pub ca_file: Option<PathBuf>,
    /// Mode 0700: pinned host keys, and the harness directory unless it is set elsewhere.
    pub state_dir: PathBuf,
    /// In order of preference.
    pub harnesses: Vec<HarnessBin>,
    /// Names of the environment variables handed to the harness; everything else is removed.
    pub harness_env: Vec<String>,
    /// `PATH` of the harness.
    pub harness_path: String,
    /// `LANG` of the harness.
    pub harness_lang: String,
    /// Holds `home/` (the harness's `HOME`) and `sessions/<id>/` (its working directory and the
    /// files that tell it how to reach the broker).
    pub harness_root: PathBuf,
    pub harness_uid: Option<u32>,
    pub harness_gid: Option<u32>,
    /// Most bytes of the harness's standard output, and of its standard error, kept.
    pub harness_output_max: usize,
    /// Most bytes of each output stream a tool hands back.
    pub tool_output_max: usize,
    /// A harness that makes no call for this long is stopped.
    pub harness_idle: Duration,
    /// The harness is stopped this long before the session's deadline, so the Warden can still
    /// report.
    pub deadline_margin: Duration,
    pub diagnose_timeout: Duration,
    pub action_timeout: Duration,
    /// How long after an action a recovery check waits before it asks the core to scan.
    pub settle_after_action: Duration,
    /// How often events are sent to the core.
    pub event_flush: Duration,
    /// The program a harness starts as its MCP server: this binary, `warden mcp-bridge FILE`.
    pub bridge_exe: PathBuf,
}

impl WardenConfig {
    pub fn harness(&self, kind: HarnessKind) -> Option<&HarnessBin> {
        self.harnesses.iter().find(|h| h.kind == kind)
    }

    pub fn harness_home(&self) -> PathBuf {
        self.harness_root.join("home")
    }

    pub fn sessions_dir(&self) -> PathBuf {
        self.harness_root.join("sessions")
    }
}

fn number<T: std::str::FromStr + PartialOrd + Copy + std::fmt::Display>(
    get: &dyn Fn(&str) -> Option<String>,
    name: &str,
    default: T,
    min: T,
    max: T,
) -> Result<T, String> {
    match get(name) {
        None => Ok(default),
        Some(v) => v
            .parse::<T>()
            .ok()
            .filter(|n| *n >= min && *n <= max)
            .ok_or_else(|| format!("{name} must be a whole number from {min} to {max}")),
    }
}

fn is_env_name(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_uppercase() || c == '_')
        && chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// A loopback host: plain HTTP is accepted only for it.
fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(a)) => a.is_loopback(),
        Some(url::Host::Ipv6(a)) => a.is_loopback(),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// Check the core's URL: HTTPS, or HTTP to a loopback address; no user name or password in it.
pub fn parse_core_url(s: &str) -> Result<Url, String> {
    let url = Url::parse(s).map_err(|_| {
        "PROBEWARD_WARDEN_CORE_URL must be a URL like https://core.example.org".to_owned()
    })?;
    if url.host().is_none() {
        return Err("PROBEWARD_WARDEN_CORE_URL names no host".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("PROBEWARD_WARDEN_CORE_URL must not carry a user name or password".into());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("PROBEWARD_WARDEN_CORE_URL must not have a query or a fragment".into());
    }
    match url.scheme() {
        "https" => Ok(url),
        "http" if is_loopback(&url) => Ok(url),
        "http" => Err(
            "PROBEWARD_WARDEN_CORE_URL must use https; plain http is accepted only for a loopback address"
                .into(),
        ),
        _ => Err("PROBEWARD_WARDEN_CORE_URL must be an https URL".into()),
    }
}

impl WardenConfig {
    /// Read the settings through `get` (the environment in production). `inherited_path` is
    /// the Warden's own `PATH`, the harness's unless `PROBEWARD_WARDEN_HARNESS_PATH` is set.
    /// Only parses; [`WardenConfig::check_host`] looks at the files.
    pub fn from_settings(
        get: &dyn Fn(&str) -> Option<String>,
        inherited_path: Option<String>,
        this_exe: Option<PathBuf>,
    ) -> Result<WardenConfig, String> {
        let core_url = parse_core_url(&get("PROBEWARD_WARDEN_CORE_URL").ok_or(
            "PROBEWARD_WARDEN_CORE_URL is required: the core's URL, like https://core.example.org",
        )?)?;
        let token_file = get("PROBEWARD_WARDEN_TOKEN_FILE").map(PathBuf::from).ok_or(
            "PROBEWARD_WARDEN_TOKEN_FILE is required: a file with the Warden's token, mode 0600",
        )?;
        let ca_file = get("PROBEWARD_WARDEN_CA_FILE").map(PathBuf::from);
        let state_dir = get("PROBEWARD_WARDEN_STATE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("./warden-state"));

        let list = get("PROBEWARD_WARDEN_HARNESSES").ok_or(
            "PROBEWARD_WARDEN_HARNESSES is required: the harnesses this Warden can start, like claude,codex",
        )?;
        let mut harnesses = Vec::new();
        for name in list.split(',').map(str::trim).filter(|n| !n.is_empty()) {
            let kind = HarnessKind::parse(name).ok_or_else(|| {
                format!(
                    "PROBEWARD_WARDEN_HARNESSES: `{name}` is not a harness; use claude or codex"
                )
            })?;
            if harnesses.iter().any(|h: &HarnessBin| h.kind == kind) {
                return Err(format!("PROBEWARD_WARDEN_HARNESSES names `{name}` twice"));
            }
            let var = match kind {
                HarnessKind::Claude => "PROBEWARD_WARDEN_CLAUDE_BIN",
                HarnessKind::Codex => "PROBEWARD_WARDEN_CODEX_BIN",
            };
            let path = get(var)
                .map(PathBuf::from)
                .ok_or_else(|| format!("{var} is required: the absolute path of `{name}`"))?;
            if !path.is_absolute() {
                return Err(format!("{var} must be an absolute path"));
            }
            if path.to_str().is_none() {
                return Err(format!("{var} must be a path of valid UTF-8"));
            }
            harnesses.push(HarnessBin { kind, path });
        }
        if harnesses.is_empty() {
            return Err("PROBEWARD_WARDEN_HARNESSES names no harness".into());
        }

        let mut harness_env = Vec::new();
        if let Some(names) = get("PROBEWARD_WARDEN_HARNESS_ENV") {
            for n in names.split(',').map(str::trim).filter(|n| !n.is_empty()) {
                if !is_env_name(n) {
                    return Err(format!(
                        "PROBEWARD_WARDEN_HARNESS_ENV: `{n}` is not an environment variable name \
                         (capital letters, digits and _)"
                    ));
                }
                if matches!(n, "PATH" | "HOME" | "LANG") {
                    return Err(format!(
                        "PROBEWARD_WARDEN_HARNESS_ENV: `{n}` is set by the Warden itself"
                    ));
                }
                if n.starts_with("PROBEWARD_") {
                    return Err(format!(
                        "PROBEWARD_WARDEN_HARNESS_ENV: the Warden's own settings (`{n}`) are not handed to a harness"
                    ));
                }
                if !harness_env.iter().any(|e: &String| e == n) {
                    harness_env.push(n.to_owned());
                }
            }
        }
        let harness_path = get("PROBEWARD_WARDEN_HARNESS_PATH")
            .or(inherited_path)
            .unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".to_owned());
        let harness_lang =
            get("PROBEWARD_WARDEN_HARNESS_LANG").unwrap_or_else(|| "C.UTF-8".to_owned());
        let harness_root = get("PROBEWARD_WARDEN_HARNESS_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| state_dir.join("harness"));
        let harness_uid = get("PROBEWARD_WARDEN_HARNESS_UID")
            .map(|v| {
                v.parse::<u32>().map_err(|_| {
                    "PROBEWARD_WARDEN_HARNESS_UID must be a numeric user id".to_owned()
                })
            })
            .transpose()?;
        let harness_gid = get("PROBEWARD_WARDEN_HARNESS_GID")
            .map(|v| {
                v.parse::<u32>().map_err(|_| {
                    "PROBEWARD_WARDEN_HARNESS_GID must be a numeric group id".to_owned()
                })
            })
            .transpose()?;
        if harness_uid.is_some() != harness_gid.is_some() {
            return Err(
                "PROBEWARD_WARDEN_HARNESS_UID and PROBEWARD_WARDEN_HARNESS_GID go together".into(),
            );
        }
        if harness_uid == Some(0) || harness_gid == Some(0) {
            return Err("the harness must not run as root (user or group 0)".into());
        }
        let harness_output_max = number(
            get,
            "PROBEWARD_WARDEN_HARNESS_OUTPUT_MAX_BYTES",
            1024 * 1024,
            4096,
            64 * 1024 * 1024,
        )?;
        let tool_output_max = number(
            get,
            "PROBEWARD_WARDEN_TOOL_OUTPUT_MAX_BYTES",
            16 * 1024,
            1024,
            256 * 1024,
        )?;
        let harness_idle = Duration::from_secs(number(
            get,
            "PROBEWARD_WARDEN_HARNESS_IDLE_SECS",
            600,
            10,
            86_400,
        )?);
        let deadline_margin = Duration::from_secs(number(
            get,
            "PROBEWARD_WARDEN_DEADLINE_MARGIN_SECS",
            60,
            5,
            3600,
        )?);
        let diagnose_timeout = Duration::from_secs(number(
            get,
            "PROBEWARD_WARDEN_DIAGNOSE_TIMEOUT_SECS",
            30,
            1,
            600,
        )?);
        let action_timeout = Duration::from_secs(number(
            get,
            "PROBEWARD_WARDEN_ACTION_TIMEOUT_SECS",
            120,
            1,
            3600,
        )?);
        let settle_after_action =
            Duration::from_secs(number(get, "PROBEWARD_WARDEN_SETTLE_SECS", 5, 0, 300)?);
        let bridge_exe = match get("PROBEWARD_WARDEN_BRIDGE_BIN") {
            Some(p) => PathBuf::from(p),
            None => this_exe.ok_or(
                "cannot tell where this binary is; set PROBEWARD_WARDEN_BRIDGE_BIN to the probeward binary",
            )?,
        };
        if !bridge_exe.is_absolute() || bridge_exe.to_str().is_none() {
            return Err("the bridge binary must be an absolute UTF-8 path".into());
        }
        Ok(WardenConfig {
            core_url,
            token_file,
            ca_file,
            state_dir,
            harnesses,
            harness_env,
            harness_path,
            harness_lang,
            harness_root,
            harness_uid,
            harness_gid,
            harness_output_max,
            tool_output_max,
            harness_idle,
            deadline_margin,
            diagnose_timeout,
            action_timeout,
            settle_after_action,
            event_flush: Duration::from_secs(2),
            bridge_exe,
        })
    }

    /// The checks that need the file system and the account the Warden runs as (`euid`):
    /// creates the private directories it needs and refuses what is unsafe.
    pub fn check_host(&self, euid: u32) -> Result<(), String> {
        if euid == 0 && self.harness_uid.is_none() {
            return Err(
                "the Warden runs as root, and a harness must not: set PROBEWARD_WARDEN_HARNESS_UID \
                 and PROBEWARD_WARDEN_HARNESS_GID to an unprivileged account, or run the Warden \
                 under its own account"
                    .into(),
            );
        }
        if self.harness_uid.is_some() && euid != 0 {
            return Err(
                "PROBEWARD_WARDEN_HARNESS_UID needs the Warden to run as root, to start the harness \
                 as that account"
                    .into(),
            );
        }
        token_file_mode(&self.token_file)?;
        crate::probe::state::create_private_dir(&self.state_dir)?;
        let separate_account = self.harness_uid.is_some_and(|u| u != euid);
        if separate_account && self.harness_root.starts_with(&self.state_dir) {
            return Err(
                "with a harness account, PROBEWARD_WARDEN_HARNESS_DIR must lie outside the state \
                 directory, which only the Warden can enter"
                    .into(),
            );
        }
        crate::probe::state::create_private_dir(&self.harness_root)?;
        crate::probe::state::create_private_dir(&self.harness_home())?;
        crate::probe::state::create_private_dir(&self.sessions_dir())?;
        let token = std::fs::canonicalize(&self.token_file)
            .map_err(|e| format!("{}: {e}", self.token_file.display()))?;
        let root = std::fs::canonicalize(&self.harness_root)
            .map_err(|e| format!("{}: {e}", self.harness_root.display()))?;
        if token.starts_with(&root) {
            return Err(
                "the token file must not lie in the harness directory, where a harness could read it"
                    .into(),
            );
        }
        if let (Some(uid), Some(gid)) = (self.harness_uid, self.harness_gid) {
            for dir in [
                self.harness_root.clone(),
                self.harness_home(),
                self.sessions_dir(),
            ] {
                std::os::unix::fs::chown(&dir, Some(uid), Some(gid)).map_err(|e| {
                    format!("cannot hand {} to the harness account: {e}", dir.display())
                })?;
            }
        }
        for h in &self.harnesses {
            if !h.path.is_file() {
                return Err(format!(
                    "the {} harness is not at {}",
                    h.kind.as_str(),
                    h.path.display()
                ));
            }
        }
        if !self.bridge_exe.is_file() {
            return Err(format!(
                "the bridge binary is not at {}",
                self.bridge_exe.display()
            ));
        }
        if let Some(ca) = &self.ca_file {
            std::fs::metadata(ca).map_err(|e| format!("{}: {e}", ca.display()))?;
        }
        Ok(())
    }
}

/// Refuse a token file that group or others can read.
pub fn token_file_mode(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a file", path.display()));
    }
    let mode = meta.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(format!(
            "{} can be read by other users (mode {:o}); run `chmod 600` on it",
            path.display(),
            mode & 0o777
        ));
    }
    Ok(())
}

/// Read the token. Its value is never shown, not even in an error.
pub fn read_token(path: &Path) -> Result<Zeroizing<String>, String> {
    token_file_mode(path)?;
    let raw = Zeroizing::new(
        std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?,
    );
    let token = Zeroizing::new(raw.trim().to_owned());
    let plain = token
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
    if !token.starts_with("pww_") || token.len() < 12 || !plain {
        return Err(format!(
            "{} does not hold a Warden token (one line starting with pww_)",
            path.display()
        ));
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::os::unix::fs::PermissionsExt;

    fn base() -> HashMap<&'static str, String> {
        HashMap::from([
            (
                "PROBEWARD_WARDEN_CORE_URL",
                "https://core.example.org".to_owned(),
            ),
            (
                "PROBEWARD_WARDEN_TOKEN_FILE",
                "/etc/probeward/warden.token".to_owned(),
            ),
            ("PROBEWARD_WARDEN_HARNESSES", "claude,codex".to_owned()),
            (
                "PROBEWARD_WARDEN_CLAUDE_BIN",
                "/usr/local/bin/claude".to_owned(),
            ),
            (
                "PROBEWARD_WARDEN_CODEX_BIN",
                "/usr/local/bin/codex".to_owned(),
            ),
        ])
    }

    fn load(m: &HashMap<&'static str, String>) -> Result<WardenConfig, String> {
        WardenConfig::from_settings(
            &|k| m.get(k).cloned(),
            Some("/usr/bin:/bin".into()),
            Some(PathBuf::from("/usr/bin/probeward")),
        )
    }

    #[test]
    fn a_plain_configuration_reads_with_its_defaults() {
        let c = load(&base()).expect("valid");
        assert_eq!(c.harnesses[0].kind, HarnessKind::Claude);
        assert_eq!(c.harnesses[1].kind, HarnessKind::Codex);
        assert_eq!(c.harness_path, "/usr/bin:/bin");
        assert_eq!(c.harness_root, PathBuf::from("./warden-state/harness"));
        assert_eq!(c.deadline_margin, Duration::from_secs(60));
        assert!(c.harness_env.is_empty());
    }

    #[test]
    fn the_core_must_be_https_unless_it_is_loopback() {
        for ok in [
            "https://core.example.org",
            "https://core.example.org:8443/probeward",
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
            "http://localhost:8080",
        ] {
            assert!(parse_core_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://core.example.org",
            "http://192.0.2.1",
            "ftp://core.example.org",
            "https://user:pw@core.example.org",
            "https://core.example.org/?x=1",
            "core.example.org",
        ] {
            assert!(parse_core_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn harnesses_and_environment_names_are_checked() {
        let mut m = base();
        m.insert("PROBEWARD_WARDEN_HARNESSES", "claude,other".into());
        assert!(load(&m).is_err());
        m.insert("PROBEWARD_WARDEN_HARNESSES", "claude,claude".into());
        assert!(load(&m).is_err());
        m.insert("PROBEWARD_WARDEN_HARNESSES", "codex".into());
        m.remove("PROBEWARD_WARDEN_CODEX_BIN");
        assert!(load(&m).is_err());
        let mut m = base();
        m.insert("PROBEWARD_WARDEN_CLAUDE_BIN", "claude".into());
        assert!(load(&m).is_err(), "relative path");
        for bad in [
            "lower",
            "A B",
            "PATH",
            "PROBEWARD_WARDEN_TOKEN_FILE",
            "A;B",
            "1ABC",
        ] {
            let mut m = base();
            m.insert("PROBEWARD_WARDEN_HARNESS_ENV", bad.into());
            assert!(load(&m).is_err(), "{bad}");
        }
        let mut m = base();
        m.insert(
            "PROBEWARD_WARDEN_HARNESS_ENV",
            "API_KEY_A, HTTPS_PROXY,API_KEY_A".into(),
        );
        assert_eq!(
            load(&m).expect("ok").harness_env,
            ["API_KEY_A", "HTTPS_PROXY"]
        );
    }

    #[test]
    fn numbers_and_accounts_are_bounded() {
        let mut m = base();
        m.insert("PROBEWARD_WARDEN_TOOL_OUTPUT_MAX_BYTES", "10".into());
        assert!(load(&m).is_err());
        let mut m = base();
        m.insert("PROBEWARD_WARDEN_HARNESS_UID", "1001".into());
        assert!(load(&m).is_err(), "uid without gid");
        m.insert("PROBEWARD_WARDEN_HARNESS_GID", "0".into());
        assert!(load(&m).is_err(), "root group");
        m.insert("PROBEWARD_WARDEN_HARNESS_GID", "1001".into());
        assert_eq!(load(&m).expect("ok").harness_uid, Some(1001));
    }

    fn on_disk(dir: &Path) -> WardenConfig {
        let token = dir.join("warden.token");
        std::fs::write(&token, "pww_abcdefghijklmnop\n").expect("write");
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let bin = dir.join("bin");
        std::fs::write(&bin, "").expect("write");
        let mut m = base();
        m.insert("PROBEWARD_WARDEN_TOKEN_FILE", token.display().to_string());
        m.insert(
            "PROBEWARD_WARDEN_STATE_DIR",
            dir.join("state").display().to_string(),
        );
        m.insert("PROBEWARD_WARDEN_CLAUDE_BIN", bin.display().to_string());
        m.insert("PROBEWARD_WARDEN_CODEX_BIN", bin.display().to_string());
        m.insert("PROBEWARD_WARDEN_BRIDGE_BIN", bin.display().to_string());
        load(&m).expect("valid")
    }

    #[test]
    fn a_token_others_can_read_is_refused_and_never_shown() {
        let dir = tempfile::tempdir().expect("dir");
        let c = on_disk(dir.path());
        assert_eq!(
            read_token(&c.token_file).expect("token").as_str(),
            "pww_abcdefghijklmnop"
        );
        c.check_host(1000).expect("fine");
        std::fs::set_permissions(&c.token_file, std::fs::Permissions::from_mode(0o640))
            .expect("chmod");
        let e = c.check_host(1000).expect_err("refused");
        assert!(e.contains("chmod 600") && !e.contains("pww_"), "{e}");
        assert!(read_token(&c.token_file).is_err());
        std::fs::set_permissions(&c.token_file, std::fs::Permissions::from_mode(0o600))
            .expect("chmod");
        std::fs::write(&c.token_file, "not-a-token-at-all").expect("write");
        let e = read_token(&c.token_file).expect_err("refused");
        assert!(!e.contains("not-a-token"), "{e}");
    }

    #[test]
    fn root_without_a_harness_account_is_refused() {
        let dir = tempfile::tempdir().expect("dir");
        let c = on_disk(dir.path());
        let e = c.check_host(0).expect_err("refused");
        assert!(e.contains("root"), "{e}");
        let mut with_uid = c.clone();
        with_uid.harness_uid = Some(1001);
        with_uid.harness_gid = Some(1001);
        let e = with_uid.check_host(0).expect_err("refused");
        assert!(e.contains("outside the state directory"), "{e}");
        let e = with_uid.check_host(1000).expect_err("refused");
        assert!(e.contains("needs the Warden to run as root"), "{e}");
    }

    #[test]
    fn the_token_must_not_lie_where_a_harness_can_read_it() {
        let dir = tempfile::tempdir().expect("dir");
        let mut c = on_disk(dir.path());
        c.check_host(1000).expect("fine");
        let inside = c.harness_home().join("warden.token");
        std::fs::copy(&c.token_file, &inside).expect("copy");
        std::fs::set_permissions(&inside, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        c.token_file = inside;
        let e = c.check_host(1000).expect_err("refused");
        assert!(e.contains("harness directory"), "{e}");
    }

    #[test]
    fn the_state_directory_is_private() {
        let dir = tempfile::tempdir().expect("dir");
        let c = on_disk(dir.path());
        c.check_host(1000).expect("fine");
        let mode = std::fs::metadata(&c.state_dir)
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
        std::fs::set_permissions(&c.state_dir, std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
        assert!(c.check_host(1000).is_err());
    }
}
