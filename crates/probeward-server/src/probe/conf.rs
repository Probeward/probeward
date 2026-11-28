//! Where a probe finds its settings. On Linux they are environment variables, set by the
//! systemd unit. A Windows service has no good place for those, so a Windows probe also reads
//! `%ProgramData%\Probeward\probe.conf`: `KEY=VALUE` lines with the same names. A variable that
//! is set in the environment wins over the file. The standard `OTEL_*` variables that switch on
//! telemetry export (see `docs/telemetry.md`) are accepted there too.
//!
//! The pairing token never goes into this file. The installer leaves it in `pairing-token`
//! in the state directory, and the probe removes it after pairing.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The settings file's name inside the probe's directory.
pub const FILE_NAME: &str = "probe.conf";

/// `%ProgramData%\Probeward`: the state, the settings file and the logs of a Windows probe.
pub fn windows_root() -> PathBuf {
    let base = std::env::var_os("ProgramData").unwrap_or_else(|| "C:\\ProgramData".into());
    PathBuf::from(base).join("Probeward")
}

/// Read `KEY=VALUE` lines. Blank lines and lines starting with `#` are skipped; only
/// `PROBEWARD_*` and `OTEL_*` names are accepted, so a typo is reported rather than ignored.
pub fn parse(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!("line {}: expected NAME=value", n + 1));
        };
        let k = k.trim();
        if !(k.starts_with("PROBEWARD_") || k.starts_with("OTEL_"))
            || k.contains(char::is_whitespace)
        {
            return Err(format!(
                "line {}: {k:?} is not a Probeward setting (they start with PROBEWARD_)",
                n + 1
            ));
        }
        if k == "PROBEWARD_PROBE_PAIRING_TOKEN" {
            return Err(format!(
                "line {}: the pairing token does not belong in {FILE_NAME}; put it in the \
                 pairing-token file in the state directory, which is removed after pairing",
                n + 1
            ));
        }
        out.insert(k.to_owned(), v.trim().to_owned());
    }
    Ok(out)
}

/// Write settings back in the same format, with a header saying what the file is.
pub fn render(settings: &BTreeMap<String, String>) -> String {
    let mut s = String::from(
        "# Probeward probe settings. One NAME=value per line; see docs/probes-windows.md.\r\n\
         # Environment variables of the same name take precedence.\r\n",
    );
    for (k, v) in settings {
        s.push_str(k);
        s.push('=');
        s.push_str(v);
        s.push_str("\r\n");
    }
    s
}

/// Settings from the environment, then from a file.
#[derive(Clone, Debug, Default)]
pub struct Settings {
    file: BTreeMap<String, String>,
}

impl Settings {
    /// Only the environment.
    pub fn env_only() -> Self {
        Settings::default()
    }

    /// The environment, then `path` if it exists.
    pub fn with_file(path: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(t) => Ok(Settings {
                file: parse(&t).map_err(|e| format!("{}: {e}", path.display()))?,
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    /// What `probeward probe` uses on this platform.
    pub fn for_this_platform() -> Result<Self, String> {
        if cfg!(windows) {
            Settings::with_file(&windows_root().join(FILE_NAME))
        } else {
            Ok(Settings::env_only())
        }
    }

    pub fn get(&self, key: &str) -> Option<String> {
        std::env::var(key)
            .ok()
            .or_else(|| self.file.get(key).cloned())
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    }
}

/// Where the state lives when `PROBEWARD_PROBE_STATE_DIR` is not set.
pub fn default_state_dir() -> PathBuf {
    if cfg!(windows) {
        windows_root()
    } else {
        PathBuf::from("./probe-state")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_files_are_read_strictly() {
        let m = parse(
            "\u{feff}# comment\r\nPROBEWARD_PROBE_CORE_URL = core.example.org:8443\r\n\r\n\
             PROBEWARD_LOG=debug\n",
        )
        .expect("parse");
        assert_eq!(
            m.get("PROBEWARD_PROBE_CORE_URL").map(String::as_str),
            Some("core.example.org:8443")
        );
        assert_eq!(m.get("PROBEWARD_LOG").map(String::as_str), Some("debug"));
        let o = parse("OTEL_EXPORTER_OTLP_ENDPOINT=http://collector:4318").expect("otel names");
        assert_eq!(o.len(), 1);
        assert!(
            parse("CORE=x")
                .expect_err("refused")
                .contains("not a Probeward")
        );
        assert!(
            parse("just words")
                .expect_err("refused")
                .contains("NAME=value")
        );
        let e = parse("PROBEWARD_PROBE_PAIRING_TOKEN=pw1-x").expect_err("refused");
        assert!(e.contains("pairing-token") && !e.contains("pw1-x"), "{e}");
        assert_eq!(parse(&render(&m)).expect("again"), m);
    }

    #[test]
    fn a_missing_file_is_no_settings_and_the_file_fills_gaps() {
        let dir = tempfile::tempdir().expect("dir");
        let s = Settings::with_file(&dir.path().join("none.conf")).expect("missing is fine");
        assert_eq!(s.get("PROBEWARD_TEST_CONF_UNSET_KEY"), None);
        let p = dir.path().join(FILE_NAME);
        std::fs::write(&p, "PROBEWARD_TEST_CONF_UNSET_KEY=from-file\n").expect("write");
        let s = Settings::with_file(&p).expect("read");
        assert_eq!(
            s.get("PROBEWARD_TEST_CONF_UNSET_KEY").as_deref(),
            Some("from-file")
        );
    }
}
