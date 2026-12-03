//! Starting a coding harness and keeping it on a short leash.
//!
//! The argument lists are pure functions, so tests pin them exactly. Neither carries the prompt
//! or a token: the prompt is written to the harness's standard input, which is then closed, and
//! the broker's token is in a file of mode 0600 that only the bridge reads. A harness gets an
//! empty working directory, an environment with only `PATH`, `HOME`, `LANG` and the names the
//! administrator lists, its own process group (which is killed whole when the session ends, so
//! the bridge and anything else it started go with it), and capped output capture.

use super::broker::TOOL_NAMES;
use super::mcp::SERVER_NAME;
use probeward_model::HarnessKind;
use serde_json::{Value, json};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

/// `mcp__warden__incident,mcp__warden__diagnose,...`: the only tools Claude Code may use.
pub fn claude_allowed_tools() -> String {
    TOOL_NAMES
        .iter()
        .map(|t| format!("mcp__{SERVER_NAME}__{t}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// Built-in tools of Claude Code, denied by name as well although `--tools ""` already removes
/// them, so a future default cannot slip one back in.
pub const CLAUDE_DENIED_TOOLS: &str = "Bash,BashOutput,KillShell,Edit,MultiEdit,Write,NotebookEdit,Read,Glob,Grep,\
WebFetch,WebSearch,Task,Agent,TodoWrite,SlashCommand,Skill";

/// `claude -p` reading the prompt from standard input, with only the bridge as MCP server and
/// only the broker's tools allowed. Every option that takes a list is followed by another
/// option, so the list cannot swallow a later argument.
pub fn claude_argv(mcp_config: &str) -> Vec<String> {
    [
        "-p",
        "--output-format",
        "json",
        "--no-session-persistence",
        "--strict-mcp-config",
        "--mcp-config",
        mcp_config,
        "--tools",
        "",
        "--allowedTools",
        &claude_allowed_tools(),
        "--disallowedTools",
        CLAUDE_DENIED_TOOLS,
        "--permission-mode",
        "dontAsk",
        "--permission-prompts",
        "none",
        "--disable-slash-commands",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

/// The `--mcp-config` file for Claude Code: the bridge, nothing else.
pub fn claude_mcp_config(bridge_exe: &str, conn_file: &str) -> String {
    let v: Value = json!({
        "mcpServers": {
            SERVER_NAME: {
                "type": "stdio",
                "command": bridge_exe,
                "args": ["warden", "mcp-bridge", conn_file],
            }
        }
    });
    v.to_string()
}

/// A TOML basic string, for Codex's `-c key=value` overrides.
pub fn toml_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Codex features that reach outside the broker; each is switched off.
pub const CODEX_DISABLED_FEATURES: [&str; 7] = [
    "shell_tool",
    "hooks",
    "plugins",
    "apps",
    "browser_use",
    "computer_use",
    "image_generation",
];

/// `codex exec` reading the prompt from standard input (`-`), with JSON events, a read-only
/// sandbox, no approvals, no user configuration and the bridge as its only MCP server.
pub fn codex_argv(bridge_exe: &str, conn_file: &str, workdir: &str) -> Vec<String> {
    let mut v: Vec<String> = [
        "exec",
        "--json",
        "--color",
        "never",
        "--sandbox",
        "read-only",
        "--skip-git-repo-check",
        "--ephemeral",
        "--ignore-user-config",
        "--ignore-rules",
        "-C",
        workdir,
        "-c",
        "approval_policy=\"never\"",
        "-c",
        "shell_environment_policy.inherit=\"none\"",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    v.push("-c".into());
    v.push(format!(
        "mcp_servers.{SERVER_NAME}.command={}",
        toml_string(bridge_exe)
    ));
    v.push("-c".into());
    v.push(format!(
        "mcp_servers.{SERVER_NAME}.args=[{}, {}, {}]",
        toml_string("warden"),
        toml_string("mcp-bridge"),
        toml_string(conn_file)
    ));
    // With approvals off Codex refuses every MCP tool call unless the server's tools are approved
    // in advance. The broker is the only server and decides for itself what each call may do.
    v.push("-c".into());
    v.push(format!(
        "mcp_servers.{SERVER_NAME}.default_tools_approval_mode=\"approve\""
    ));
    for f in CODEX_DISABLED_FEATURES {
        v.push("--disable".into());
        v.push(f.into());
    }
    v.push("-".into());
    v
}

/// The harness's whole environment.
pub fn harness_env(
    path: &str,
    home: &Path,
    lang: &str,
    pass: &[(String, OsString)],
) -> Vec<(String, OsString)> {
    let mut env = vec![
        ("PATH".to_owned(), OsString::from(path)),
        ("HOME".to_owned(), home.as_os_str().to_owned()),
        ("LANG".to_owned(), OsString::from(lang)),
    ];
    for (k, v) in pass {
        if !env.iter().any(|(e, _)| e == k) {
            env.push((k.clone(), v.clone()));
        }
    }
    env
}

/// What a harness run needs.
pub struct Spec {
    pub kind: HarnessKind,
    pub exe: PathBuf,
    pub argv: Vec<String>,
    pub env: Vec<(String, OsString)>,
    pub workdir: PathBuf,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub prompt: Zeroizing<String>,
    pub output_max: usize,
}

/// Output kept from one stream.
#[derive(Default, Debug)]
pub struct Captured {
    pub bytes: Vec<u8>,
    pub cut: bool,
}

async fn capture<R: tokio::io::AsyncRead + Unpin>(mut r: R, max: usize) -> Captured {
    let mut c = Captured::default();
    let mut buf = [0u8; 8192];
    loop {
        match r.read(&mut buf).await {
            Ok(0) | Err(_) => return c,
            Ok(n) => {
                // Read on after the cap so a chatty harness never blocks on a full pipe.
                let room = max.saturating_sub(c.bytes.len());
                c.bytes.extend_from_slice(&buf[..n.min(room)]);
                if n > room {
                    c.cut = true;
                }
            }
        }
    }
}

/// A started harness.
pub struct Running {
    child: tokio::process::Child,
    pgid: Option<i32>,
    stdout: Option<JoinHandle<Captured>>,
    stderr: Option<JoinHandle<Captured>>,
}

impl Running {
    pub fn pid(&self) -> Option<u32> {
        self.child.id()
    }

    pub async fn wait(&mut self) -> std::io::Result<ExitStatus> {
        self.child.wait().await
    }

    /// Kill the harness's whole process group: the harness, the bridge and anything else it
    /// started. Safe to call more than once.
    pub fn kill_group(&self) {
        if let Some(pg) = self.pgid.and_then(rustix::process::Pid::from_raw) {
            let _ = rustix::process::kill_process_group(pg, rustix::process::Signal::KILL);
        }
    }

    /// Kill what is left, reap the harness and collect its output.
    pub async fn end(mut self) -> (Option<ExitStatus>, Captured, Captured) {
        self.kill_group();
        let status = match tokio::time::timeout(Duration::from_secs(5), self.child.wait()).await {
            Ok(Ok(s)) => Some(s),
            _ => {
                let _ = self.child.start_kill();
                None
            }
        };
        let take = |h: Option<JoinHandle<Captured>>| async move {
            match h {
                Some(h) => match tokio::time::timeout(Duration::from_secs(5), h).await {
                    Ok(Ok(c)) => c,
                    _ => Captured::default(),
                },
                None => Captured::default(),
            }
        };
        let out = take(self.stdout.take()).await;
        let err = take(self.stderr.take()).await;
        (status, out, err)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.kill_group();
    }
}

/// Start the harness. The prompt goes to its standard input, which is closed after it.
pub fn spawn(spec: Spec) -> std::io::Result<Running> {
    let mut cmd = tokio::process::Command::new(&spec.exe);
    cmd.args(&spec.argv)
        .env_clear()
        .envs(spec.env.iter().map(|(k, v)| (k.as_str(), v.as_os_str())))
        .current_dir(&spec.workdir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);
    // When the Warden is root and starts the harness as another account, the standard library
    // also drops root's supplementary groups.
    if let Some(gid) = spec.gid {
        cmd.gid(gid);
    }
    if let Some(uid) = spec.uid {
        cmd.uid(uid);
    }
    let mut child = cmd.spawn()?;
    let pgid = child.id().and_then(|p| i32::try_from(p).ok());
    let stdout = child
        .stdout
        .take()
        .map(|s| tokio::spawn(capture(s, spec.output_max)));
    let stderr = child
        .stderr
        .take()
        .map(|s| tokio::spawn(capture(s, spec.output_max)));
    if let Some(mut stdin) = child.stdin.take() {
        let prompt = spec.prompt;
        tokio::spawn(async move {
            let _ = stdin.write_all(prompt.as_bytes()).await;
            let _ = stdin.shutdown().await;
        });
    }
    Ok(Running {
        child,
        pgid,
        stdout,
        stderr,
    })
}

/// A word from the harness's own vocabulary, kept only if it is plain.
fn plain_word(s: &str) -> Option<String> {
    (!s.is_empty()
        && s.len() <= 40
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
    .then(|| s.to_owned())
}

/// A short account of how the harness ended, from its JSON output. Only fixed words and
/// counts are taken from it, never its text, which can quote anything the model wrote.
pub fn summarise(kind: HarnessKind, stdout: &[u8]) -> String {
    let text = String::from_utf8_lossy(stdout);
    match kind {
        HarnessKind::Claude => {
            let Some(v) = text
                .lines()
                .rev()
                .find_map(|l| serde_json::from_str::<Value>(l.trim()).ok())
                .filter(|v| v.get("type").and_then(Value::as_str) == Some("result"))
            else {
                return "no result in its output".into();
            };
            let subtype = v
                .get("subtype")
                .and_then(Value::as_str)
                .and_then(plain_word)
                .unwrap_or_else(|| "unknown".into());
            let error = v.get("is_error").and_then(Value::as_bool).unwrap_or(false);
            let turns = v.get("num_turns").and_then(Value::as_u64);
            let mut s = format!("result {subtype}");
            if error {
                s.push_str(", an error");
            }
            if let Some(t) = turns {
                s.push_str(&format!(", {t} turns"));
            }
            s
        }
        HarnessKind::Codex => {
            let mut last = None;
            let mut tool_calls = 0u64;
            for v in text
                .lines()
                .filter_map(|l| serde_json::from_str::<Value>(l.trim()).ok())
            {
                let t = v.get("type").and_then(Value::as_str).unwrap_or("");
                if t == "item.completed"
                    && v.pointer("/item/type").and_then(Value::as_str) == Some("mcp_tool_call")
                {
                    tool_calls += 1;
                }
                if matches!(t, "turn.completed" | "turn.failed" | "error") {
                    last = Some(t.to_owned());
                }
            }
            match last {
                Some(t) => format!("{t}, {tool_calls} tool calls"),
                None => "no turn in its output".into(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_gets_only_the_broker_and_no_built_in_tool() {
        let argv = claude_argv("/state/harness/sessions/s/mcp.json");
        assert_eq!(
            argv,
            [
                "-p",
                "--output-format",
                "json",
                "--no-session-persistence",
                "--strict-mcp-config",
                "--mcp-config",
                "/state/harness/sessions/s/mcp.json",
                "--tools",
                "",
                "--allowedTools",
                "mcp__warden__incident,mcp__warden__diagnose,mcp__warden__run_action,\
                 mcp__warden__propose_action,mcp__warden__check_recovery,mcp__warden__report",
                "--disallowedTools",
                CLAUDE_DENIED_TOOLS,
                "--permission-mode",
                "dontAsk",
                "--permission-prompts",
                "none",
                "--disable-slash-commands",
            ]
        );
        let cfg: Value =
            serde_json::from_str(&claude_mcp_config("/usr/bin/probeward", "/s/broker.json"))
                .expect("json");
        assert_eq!(
            cfg,
            json!({"mcpServers": {"warden": {
                "type": "stdio",
                "command": "/usr/bin/probeward",
                "args": ["warden", "mcp-bridge", "/s/broker.json"]
            }}})
        );
    }

    #[test]
    fn codex_runs_read_only_without_approvals_with_the_bridge_only() {
        let argv = codex_argv("/usr/bin/probeward", "/s/broker.json", "/s/work");
        assert_eq!(
            argv,
            [
                "exec",
                "--json",
                "--color",
                "never",
                "--sandbox",
                "read-only",
                "--skip-git-repo-check",
                "--ephemeral",
                "--ignore-user-config",
                "--ignore-rules",
                "-C",
                "/s/work",
                "-c",
                "approval_policy=\"never\"",
                "-c",
                "shell_environment_policy.inherit=\"none\"",
                "-c",
                "mcp_servers.warden.command=\"/usr/bin/probeward\"",
                "-c",
                "mcp_servers.warden.args=[\"warden\", \"mcp-bridge\", \"/s/broker.json\"]",
                "-c",
                "mcp_servers.warden.default_tools_approval_mode=\"approve\"",
                "--disable",
                "shell_tool",
                "--disable",
                "hooks",
                "--disable",
                "plugins",
                "--disable",
                "apps",
                "--disable",
                "browser_use",
                "--disable",
                "computer_use",
                "--disable",
                "image_generation",
                "-",
            ]
        );
    }

    #[test]
    fn neither_argument_list_carries_a_prompt_or_token() {
        for a in claude_argv("/x/mcp.json")
            .iter()
            .chain(codex_argv("/b", "/x/broker.json", "/w").iter())
        {
            assert!(a.len() < 200, "{a}");
            assert!(!a.contains("pww_") && !a.contains("Bearer"), "{a}");
        }
    }

    #[test]
    fn toml_strings_are_escaped() {
        assert_eq!(toml_string(r#"a"b\c"#), r#""a\"b\\c""#);
        assert_eq!(toml_string("a\nb\u{1}"), "\"a\\nb\\u0001\"");
    }

    #[test]
    fn the_environment_holds_only_what_is_named() {
        let env = harness_env(
            "/usr/bin",
            Path::new("/h"),
            "C.UTF-8",
            &[
                ("API_KEY_A".into(), "v".into()),
                ("HOME".into(), "/root".into()),
            ],
        );
        let names: Vec<&str> = env.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(names, ["PATH", "HOME", "LANG", "API_KEY_A"]);
        assert_eq!(env[1].1, OsString::from("/h"));
    }

    #[test]
    fn summaries_take_words_and_counts_only() {
        let out = br#"{"type":"result","subtype":"success","is_error":false,"num_turns":4,"result":"secret text"}"#;
        assert_eq!(
            summarise(HarnessKind::Claude, out),
            "result success, 4 turns"
        );
        let bad = br#"{"type":"result","subtype":"x; rm -rf / and more words","is_error":true}"#;
        assert_eq!(
            summarise(HarnessKind::Claude, bad),
            "result unknown, an error"
        );
        assert_eq!(
            summarise(HarnessKind::Claude, b"plain text"),
            "no result in its output"
        );
        let codex = b"{\"type\":\"thread.started\"}\n{\"type\":\"item.completed\",\"item\":{\"type\":\"mcp_tool_call\"}}\n{\"type\":\"turn.completed\"}\n";
        assert_eq!(
            summarise(HarnessKind::Codex, codex),
            "turn.completed, 1 tool calls"
        );
    }
}
