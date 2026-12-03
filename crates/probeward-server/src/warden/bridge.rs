//! `probeward warden mcp-bridge FILE`: the MCP server a harness starts.
//!
//! Harnesses differ in how they reach an HTTP MCP server, but all of them can start a program
//! that speaks MCP on its standard streams. The bridge reads newline-delimited JSON-RPC on
//! standard input, posts each message to the broker, and writes each answer as one line to
//! standard output. It learns the broker's address and the session's token from `FILE`, which
//! the Warden writes in the session's private directory with mode 0600: not from the
//! environment and not from its arguments, where `ps` would show the token to every local user.
//! The bridge never sees a credential; it can only ask the broker for what the tools offer.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use zeroize::Zeroizing;

use super::mcp::MAX_MESSAGE_BYTES;

/// What the connection file holds.
#[derive(Serialize, Deserialize)]
pub struct Connection {
    pub url: String,
    pub token: String,
}

impl Drop for Connection {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.token);
    }
}

/// Write the connection file, mode 0600.
pub fn write_connection(path: &Path, url: &str, token: &str) -> Result<(), String> {
    let c = Connection {
        url: url.to_owned(),
        token: token.to_owned(),
    };
    let bytes = Zeroizing::new(serde_json::to_vec(&c).map_err(|e| e.to_string())?);
    crate::probe::state::write_private(path, &bytes)
}

/// Read the connection file; refuse one that others could read.
pub fn read_connection(path: &Path) -> Result<Connection, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .map_err(|e| format!("{}: {e}", path.display()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(format!(
                "{} is readable by other users; the bridge does not use it",
                path.display()
            ));
        }
    }
    let bytes =
        Zeroizing::new(std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?);
    let c: Connection = serde_json::from_slice(&bytes)
        .map_err(|_| format!("{} is not a connection file", path.display()))?;
    let url = url::Url::parse(&c.url).map_err(|_| "the connection file names no URL".to_owned())?;
    let loopback = match url.host() {
        Some(url::Host::Ipv4(a)) => a.is_loopback(),
        Some(url::Host::Ipv6(a)) => a.is_loopback(),
        _ => false,
    };
    if url.scheme() != "http" || !loopback {
        return Err("the broker must be on a loopback address".into());
    }
    Ok(c)
}

fn error_line(id: Value, message: &str) -> String {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": message}}).to_string()
}

/// Run until standard input ends.
pub async fn run(conn_file: &Path) -> Result<(), String> {
    let conn = read_connection(conn_file)?;
    // The broker is plain HTTP on loopback, but the client cannot be built without a provider.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        // A tool call can wait for SSH or a recovery check; the harness has its own timeouts.
        .timeout(Duration::from_secs(300))
        .build()
        .map_err(|e| format!("cannot build the HTTP client: {e}"))?;
    let mut input = BufReader::new(tokio::io::stdin());
    let mut out = tokio::io::stdout();
    loop {
        let mut line = Vec::new();
        let n = (&mut input)
            .take(MAX_MESSAGE_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)
            .await
            .map_err(|e| format!("cannot read standard input: {e}"))?;
        if n == 0 {
            return Ok(());
        }
        if line.len() > MAX_MESSAGE_BYTES && line.last() != Some(&b'\n') {
            // Too long: skip the rest of the line and say so.
            let mut rest = Vec::new();
            input
                .read_until(b'\n', &mut rest)
                .await
                .map_err(|e| format!("cannot read standard input: {e}"))?;
            write_line(
                &mut out,
                &error_line(Value::Null, "the message is too long"),
            )
            .await?;
            continue;
        }
        let text = String::from_utf8_lossy(&line);
        let text = text.trim();
        if text.is_empty() {
            continue;
        }
        let id = serde_json::from_str::<Value>(text)
            .ok()
            .and_then(|v| v.get("id").cloned());
        let sent = client
            .post(&conn.url)
            .bearer_auth(&conn.token)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(text.to_owned())
            .send()
            .await;
        let answer = match sent {
            Ok(r) if r.status() == reqwest::StatusCode::ACCEPTED => None,
            Ok(r) if r.status().is_success() => match r.bytes().await {
                Ok(b) => match serde_json::from_slice::<Value>(&b) {
                    // Written again compactly: one message, one line, whatever the broker sent.
                    Ok(v) => Some(v.to_string()),
                    Err(_) => id.map(|i| error_line(i, "the broker's answer is not JSON")),
                },
                Err(_) => id.map(|i| error_line(i, "the broker's answer was cut off")),
            },
            Ok(r) => id.map(|i| {
                error_line(
                    i,
                    &format!(
                        "the broker refused the message (status {})",
                        r.status().as_u16()
                    ),
                )
            }),
            Err(_) => id.map(|i| {
                error_line(
                    i,
                    "the broker cannot be reached; the session may have ended",
                )
            }),
        };
        if let Some(a) = answer {
            write_line(&mut out, &a).await?;
        }
    }
}

async fn write_line(out: &mut tokio::io::Stdout, line: &str) -> Result<(), String> {
    let mut buf = Vec::with_capacity(line.len() + 1);
    buf.extend_from_slice(line.as_bytes());
    buf.push(b'\n');
    out.write_all(&buf)
        .await
        .map_err(|e| format!("cannot write standard output: {e}"))?;
    out.flush()
        .await
        .map_err(|e| format!("cannot write standard output: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_connection_file_is_private_and_names_a_loopback_broker() {
        let dir = tempfile::tempdir().expect("dir");
        let p = dir.path().join("broker.json");
        write_connection(&p, "http://127.0.0.1:4000/mcp", "tok").expect("write");
        let c = read_connection(&p).expect("read");
        assert_eq!(c.url, "http://127.0.0.1:4000/mcp");
        assert_eq!(c.token, "tok");
        write_connection(&p, "http://192.0.2.1:4000/mcp", "tok").expect("write");
        assert!(read_connection(&p).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            write_connection(&p, "http://127.0.0.1:4000/mcp", "tok").expect("write");
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).expect("chmod");
            let e = read_connection(&p).err().unwrap_or_default();
            assert!(e.contains("other users"), "{e}");
        }
    }
}
