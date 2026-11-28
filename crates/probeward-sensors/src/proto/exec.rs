//! Running a program from the one designated script directory on the probe host.
//!
//! This is the only place in the crate that starts a local process. The rules live here, not in
//! the sensors, so they hold for every caller:
//!
//! - the directory comes from the environment of the Probeward process (`PROBEWARD_SCRIPT_DIR`)
//!   and, when it is not set, nothing runs;
//! - the program is chosen by file name only; the name is checked against the directory after
//!   symbolic links are resolved, so a link that leaves the directory is refused;
//! - the program is started directly with an argument vector, never through a shell, with a
//!   cleaned environment, no standard input, a timeout and a cap on the output it may produce;
//! - Probeward refuses to run programs while it is itself running as root.

use crate::error::ProtoError;
use async_trait::async_trait;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

/// The environment variable that names the script directory.
pub const SCRIPT_DIR_VAR: &str = "PROBEWARD_SCRIPT_DIR";

/// Most arguments one sensor may pass.
pub const MAX_ARGS: usize = 32;
/// Longest single argument, in bytes.
pub const MAX_ARG_LEN: usize = 1024;
/// Largest standard output accepted from a program, in bytes.
pub const MAX_STDOUT: usize = 256 * 1024;
#[cfg(unix)]
const MAX_STDERR: usize = 16 * 1024;

#[derive(Clone, PartialEq, Eq)]
pub struct ExecRequest {
    /// A file name inside the script directory, no path separators.
    pub file: String,
    pub args: Vec<String>,
    /// Extra environment variables, on top of the fixed minimal set. May carry a secret, so
    /// `Debug` shows only the names.
    pub env: Vec<(String, String)>,
    pub timeout: Duration,
}

impl std::fmt::Debug for ExecRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecRequest")
            .field("file", &self.file)
            .field("args", &self.args)
            .field(
                "env",
                &self.env.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
            )
            .field("timeout", &self.timeout)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ExecResult {
    pub stdout: String,
    /// The first part of what the program wrote to standard error.
    pub stderr: String,
    /// `None` when a signal ended the program.
    pub exit_code: Option<i32>,
    pub elapsed: Duration,
}

#[async_trait]
pub trait ExecClient: Send + Sync {
    async fn run(&self, req: &ExecRequest) -> Result<ExecResult, ProtoError>;
}

/// Check a script file name: a plain name, no directory part, nothing a path walk could use.
pub fn validate_file_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("must not be empty".into());
    }
    if name.len() > 128 {
        return Err("must be at most 128 characters".into());
    }
    if name.contains(['/', '\\']) {
        return Err(
            "must be a file name only, without `/` or `\\`: scripts are chosen from the \
             designated directory and cannot be addressed by path"
                .into(),
        );
    }
    if name.starts_with('.') {
        return Err("must not start with a dot".into());
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
    {
        return Err(
            "may contain only letters, digits, `.`, `_`, `-` and `+` (rename the script)".into(),
        );
    }
    Ok(())
}

/// Check an argument vector for the limits that hold whatever program receives it.
pub fn validate_args(args: &[String]) -> Result<(), String> {
    if args.len() > MAX_ARGS {
        return Err(format!("at most {MAX_ARGS} arguments are allowed"));
    }
    for a in args {
        if a.len() > MAX_ARG_LEN {
            return Err(format!("an argument is longer than {MAX_ARG_LEN} bytes"));
        }
        if a.contains('\0') {
            return Err("an argument contains a NUL character".into());
        }
    }
    Ok(())
}

/// The real thing. `dir` is `None` when the feature is switched off.
pub struct SystemExec {
    dir: Option<PathBuf>,
}

impl SystemExec {
    pub fn new(dir: Option<PathBuf>) -> Self {
        Self { dir }
    }

    /// Read the directory from `PROBEWARD_SCRIPT_DIR`. An empty value counts as unset.
    pub fn from_env() -> Self {
        let dir = std::env::var_os(SCRIPT_DIR_VAR)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        Self::new(dir)
    }

    pub fn is_enabled(&self) -> bool {
        self.dir.is_some()
    }
}

/// True when this process runs as user 0 (Linux). Where the answer cannot be found, false.
#[cfg(unix)]
fn running_as_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("Uid:").map(str::to_owned))
        })
        .and_then(|rest| rest.split_whitespace().nth(1).map(|euid| euid == "0"))
        .unwrap_or(false)
}

/// Resolve `file` inside `dir` and make sure it is a regular, executable file that really
/// lives in `dir` once links are followed.
#[cfg(unix)]
fn resolve(dir: &Path, file: &str) -> Result<(PathBuf, PathBuf), ProtoError> {
    validate_file_name(file)
        .map_err(|m| ProtoError::config(format!("script file name {file:?}: {m}")))?;
    let root = std::fs::canonicalize(dir).map_err(|e| {
        ProtoError::config(format!(
            "the script directory {} cannot be used: {e}",
            dir.display()
        ))
    })?;
    let path = std::fs::canonicalize(root.join(file)).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ProtoError::config(format!(
                "there is no file named {file} in the script directory"
            ))
        } else {
            ProtoError::config(format!("cannot open {file} in the script directory: {e}"))
        }
    })?;
    if path.parent() != Some(root.as_path()) {
        return Err(ProtoError::config(format!(
            "{file} is a link that leaves the script directory and is refused"
        )));
    }
    let meta = std::fs::metadata(&path)
        .map_err(|e| ProtoError::config(format!("cannot read {file}: {e}")))?;
    if !meta.is_file() {
        return Err(ProtoError::config(format!("{file} is not a regular file")));
    }
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return Err(ProtoError::config(format!(
                "{file} is not executable (chmod +x)"
            )));
        }
    }
    Ok((path, root))
}

#[cfg(unix)]
async fn read_capped<R: tokio::io::AsyncRead + Unpin>(
    mut r: R,
    cap: usize,
    stop_at_cap: bool,
) -> (Vec<u8>, bool) {
    use tokio::io::AsyncReadExt;
    let mut kept = Vec::new();
    let mut over = false;
    let mut buf = [0u8; 8192];
    loop {
        match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let room = cap.saturating_sub(kept.len());
                kept.extend_from_slice(&buf[..n.min(room)]);
                if n > room {
                    over = true;
                    if stop_at_cap {
                        break;
                    }
                }
            }
        }
    }
    (kept, over)
}

#[cfg(unix)]
async fn kill_group(child: &mut tokio::process::Child) {
    if let Some(pid) = child.id() {
        // The program leads its own process group, so one signal reaches whatever it started.
        let _ = tokio::process::Command::new("kill")
            .args(["-KILL", "--", &format!("-{pid}")])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .await;
    }
    let _ = child.start_kill();
    let _ = child.wait().await;
}

/// Said by script and plugin sensors on a probe that is not on Unix.
pub const NOT_ON_THIS_PLATFORM: &str = "running scripts and plugins is not available on a \
    Windows probe: it runs as a privileged service account and has no unprivileged user to run \
    them as. Poll this sensor from a Linux probe or the core";

#[cfg(not(unix))]
#[async_trait]
impl ExecClient for SystemExec {
    async fn run(&self, _req: &ExecRequest) -> Result<ExecResult, ProtoError> {
        Err(ProtoError::config(NOT_ON_THIS_PLATFORM))
    }
}

#[cfg(unix)]
#[async_trait]
impl ExecClient for SystemExec {
    async fn run(&self, req: &ExecRequest) -> Result<ExecResult, ProtoError> {
        let Some(dir) = &self.dir else {
            return Err(ProtoError::config(format!(
                "running scripts and plugins is switched off: set {SCRIPT_DIR_VAR} on the \
                 Probeward host to the directory that holds them"
            )));
        };
        if running_as_root() {
            return Err(ProtoError::config(
                "Probeward is running as root and refuses to run scripts; run it as an \
                 unprivileged user",
            ));
        }
        validate_args(&req.args).map_err(ProtoError::config)?;
        let (path, root) = resolve(dir, &req.file)?;

        let mut cmd = tokio::process::Command::new(&path);
        cmd.args(&req.args)
            .env_clear()
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .envs(req.env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .current_dir(&root)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .process_group(0);
        let started = Instant::now();
        let mut child = cmd
            .spawn()
            .map_err(|e| ProtoError::config(format!("cannot start {}: {e}", req.file)))?;
        let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
            kill_group(&mut child).await;
            return Err(ProtoError::internal("no pipes on the child process"));
        };

        let collect = async {
            let ((out, out_over), (err, _)) = tokio::join!(
                read_capped(stdout, MAX_STDOUT, true),
                read_capped(stderr, MAX_STDERR, false)
            );
            (out, out_over, err)
        };
        let Ok((out, out_over, err)) = tokio::time::timeout(req.timeout, collect).await else {
            kill_group(&mut child).await;
            return Err(ProtoError::timeout(format!(
                "{} did not finish within {} ms and was stopped",
                req.file,
                req.timeout.as_millis()
            )));
        };
        if out_over {
            kill_group(&mut child).await;
            return Err(ProtoError::protocol(format!(
                "{} wrote more than {} KiB to standard output and was stopped",
                req.file,
                MAX_STDOUT / 1024
            )));
        }
        let left = req.timeout.saturating_sub(started.elapsed());
        let status = match tokio::time::timeout(left, child.wait()).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                return Err(ProtoError::internal(format!(
                    "waiting for {}: {e}",
                    req.file
                )));
            }
            Err(_) => {
                kill_group(&mut child).await;
                return Err(ProtoError::timeout(format!(
                    "{} closed its output but did not exit within {} ms and was stopped",
                    req.file,
                    req.timeout.as_millis()
                )));
            }
        };
        Ok(ExecResult {
            stdout: String::from_utf8_lossy(&out).into_owned(),
            stderr: String::from_utf8_lossy(&err).into_owned(),
            exit_code: status.code(),
            elapsed: started.elapsed(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(unix))]
    #[tokio::test]
    async fn a_windows_probe_says_scripts_are_not_available() {
        let e = SystemExec::new(Some(PathBuf::from("C:\\scripts")))
            .run(&ExecRequest {
                file: "check.ps1".into(),
                args: Vec::new(),
                env: Vec::new(),
                timeout: Duration::from_secs(5),
            })
            .await
            .unwrap_err();
        assert_eq!(e.kind, probeward_model::FailureKind::Config);
        assert!(
            e.message.contains("not available on a Windows probe"),
            "{e}"
        );
    }

    #[test]
    fn file_names_are_plain() {
        for ok in ["check_disk", "backup-status.sh", "a_b+c.py", "x"] {
            assert_eq!(validate_file_name(ok), Ok(()), "{ok}");
        }
        for bad in [
            "",
            "../etc/passwd",
            "sub/script.sh",
            "/bin/sh",
            "..",
            ".hidden",
            "a b",
            "a;b",
            "a$(x)",
            "back\\slash",
            "nul\0",
            "new\nline",
            "ü.sh",
        ] {
            assert!(validate_file_name(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn argument_limits() {
        assert!(validate_args(&["-H".into(), "x y; rm -rf /".into()]).is_ok());
        assert!(validate_args(&["a\0b".into()]).is_err());
        assert!(validate_args(&vec!["a".to_owned(); MAX_ARGS + 1]).is_err());
        assert!(validate_args(&["x".repeat(MAX_ARG_LEN + 1)]).is_err());
    }

    #[test]
    fn debug_hides_environment_values() {
        let r = ExecRequest {
            file: "x".into(),
            args: vec![],
            env: vec![("PROBEWARD_SECRET".into(), "hunter2".into())],
            timeout: Duration::from_secs(1),
        };
        let s = format!("{r:?}");
        assert!(
            s.contains("PROBEWARD_SECRET") && !s.contains("hunter2"),
            "{s}"
        );
    }
}
