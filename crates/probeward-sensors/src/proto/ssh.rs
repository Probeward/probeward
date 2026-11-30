use crate::error::{ProtoError, io_error};
use async_trait::async_trait;
use probeward_model::Credential;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct SshExecRequest {
    pub addr: SocketAddr,
    /// `SshPassword` or `SshKey`.
    pub credential: Credential,
    /// The fingerprint recorded on the first successful poll (`SHA256:...`). `None` means
    /// trust on first use: accept whatever the server shows and report it.
    pub expected_host_key: Option<String>,
    pub command: String,
    pub timeout: Duration,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshExecResult {
    pub stdout: String,
    pub stderr: String,
    pub exit_status: Option<u32>,
    /// Fingerprint of the host key the server presented, `SHA256:...`.
    pub host_key: String,
}

/// Message text used when the host key differs from the recorded one. Sensors and tests
/// look for it.
pub const HOST_KEY_CHANGED: &str = "SSH host key changed";

#[async_trait]
pub trait SshClient: Send + Sync {
    /// Run one command. The host key is checked before any credential is sent.
    async fn exec(&self, req: &SshExecRequest) -> Result<SshExecResult, ProtoError>;
}

pub struct SystemSsh;

const MAX_OUTPUT: usize = 1024 * 1024;

#[derive(Default)]
struct HostKeyState {
    seen: Option<String>,
    mismatch: bool,
}

pub(crate) struct Handler {
    expected: Option<String>,
    state: Arc<Mutex<HostKeyState>>,
}

impl russh::client::Handler for Handler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        use russh::keys::{HashAlg, PublicKeyOrCertificate};
        let fp = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                key.fingerprint(HashAlg::Sha256).to_string()
            }
            PublicKeyOrCertificate::Certificate(c) => {
                c.public_key().fingerprint(HashAlg::Sha256).to_string()
            }
        };
        let ok = self.expected.as_ref().is_none_or(|e| *e == fp);
        if let Ok(mut s) = self.state.lock() {
            s.seen = Some(fp);
            s.mismatch = !ok;
        }
        Ok(ok)
    }
}

pub(crate) fn ssh_error(e: &russh::Error, addr: SocketAddr) -> ProtoError {
    match e {
        russh::Error::IO(io) => io_error(&format!("SSH connection to {addr}"), io),
        russh::Error::ConnectionTimeout | russh::Error::InactivityTimeout => {
            ProtoError::timeout(format!("SSH connection to {addr} timed out"))
        }
        russh::Error::Disconnect | russh::Error::HUP => {
            ProtoError::protocol(format!("{addr} closed the SSH connection"))
        }
        other => ProtoError::protocol(format!("SSH error with {addr}: {other}")),
    }
}

#[async_trait]
impl SshClient for SystemSsh {
    async fn exec(&self, req: &SshExecRequest) -> Result<SshExecResult, ProtoError> {
        match tokio::time::timeout(req.timeout, run(req)).await {
            Ok(r) => r,
            Err(_) => Err(ProtoError::timeout(format!(
                "SSH to {} did not finish within {} ms",
                req.addr,
                req.timeout.as_millis()
            ))),
        }
    }
}

/// An SSH session that has passed the host key check and signed in.
pub(crate) struct OpenSession {
    pub session: russh::client::Handle<Handler>,
    /// Fingerprint of the host key the server presented, `SHA256:...`.
    pub host_key: String,
    /// Opening the connection and exchanging keys, before any credential was sent.
    pub connect: Duration,
}

/// Connect, check the host key against the recorded one before any credential is sent, and sign
/// in. Shared by running a command and by the SFTP client.
pub(crate) async fn open_session(
    addr: SocketAddr,
    credential: &Credential,
    expected_host_key: Option<&str>,
    timeout: Duration,
) -> Result<OpenSession, ProtoError> {
    use russh::client;
    use russh::keys::PrivateKeyWithHashAlg;

    let (username, password, key) = match credential {
        Credential::SshPassword { username, password } => {
            (username.as_str(), Some(password.as_str()), None)
        }
        Credential::SshKey {
            username,
            private_key,
            passphrase,
        } => {
            let key = russh::keys::decode_secret_key(private_key, passphrase.as_deref())
                .map_err(|e| ProtoError::config(format!("SSH private key is unusable: {e}")))?;
            (username.as_str(), None, Some(Arc::new(key)))
        }
        other => {
            return Err(ProtoError::config(format!(
                "a {} credential cannot be used for SSH",
                other.kind()
            )));
        }
    };

    let state = Arc::new(Mutex::new(HostKeyState::default()));
    let handler = Handler {
        expected: expected_host_key.map(str::to_owned),
        state: state.clone(),
    };
    let config = Arc::new(client::Config {
        inactivity_timeout: Some(timeout),
        ..client::Config::default()
    });

    let mismatch_error = |state: &Arc<Mutex<HostKeyState>>| -> Option<ProtoError> {
        let s = state.lock().ok()?;
        if !s.mismatch {
            return None;
        }
        Some(ProtoError::protocol(format!(
            "{HOST_KEY_CHANGED}: {addr} now presents {} but {} was recorded. Nothing was sent. \
             If the change is expected, choose \"Forget stored state\" in the sensor's settings \
             (DELETE /api/v1/sensors/{{id}}/state) and the next poll records the new key.",
            s.seen.as_deref().unwrap_or("an unknown key"),
            expected_host_key.unwrap_or("?"),
        )))
    };

    let started = Instant::now();
    let mut session = match client::connect(config, addr, handler).await {
        Ok(s) => s,
        Err(e) => {
            return Err(mismatch_error(&state).unwrap_or_else(|| ssh_error(&e, addr)));
        }
    };
    let connect = started.elapsed();
    let host_key = state
        .lock()
        .ok()
        .and_then(|s| s.seen.clone())
        .ok_or_else(|| ProtoError::protocol("the server presented no host key"))?;

    let auth = match (password, key) {
        (Some(pw), _) => session
            .authenticate_password(username, pw)
            .await
            .map_err(|e| ssh_error(&e, addr))?,
        (None, Some(key)) => {
            let hash = session
                .best_supported_rsa_hash()
                .await
                .map_err(|e| ssh_error(&e, addr))?
                .flatten();
            session
                .authenticate_publickey(username, PrivateKeyWithHashAlg::new(key, hash))
                .await
                .map_err(|e| ssh_error(&e, addr))?
        }
        (None, None) => return Err(ProtoError::config("no SSH secret in the credential")),
    };
    if !auth.success() {
        return Err(ProtoError::auth(format!(
            "{addr} rejected the SSH credential for user {username}"
        )));
    }
    Ok(OpenSession {
        session,
        host_key,
        connect,
    })
}

async fn run(req: &SshExecRequest) -> Result<SshExecResult, ProtoError> {
    use russh::ChannelMsg;

    let open = open_session(
        req.addr,
        &req.credential,
        req.expected_host_key.as_deref(),
        req.timeout,
    )
    .await?;
    let (session, host_key) = (open.session, open.host_key);

    let mut channel = session
        .channel_open_session()
        .await
        .map_err(|e| ssh_error(&e, req.addr))?;
    channel
        .exec(true, req.command.as_str())
        .await
        .map_err(|e| ssh_error(&e, req.addr))?;

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_status = None;
    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { data } => {
                if stdout.len() < MAX_OUTPUT {
                    stdout.extend_from_slice(&data);
                }
            }
            ChannelMsg::ExtendedData { data, .. } => {
                if stderr.len() < MAX_OUTPUT {
                    stderr.extend_from_slice(&data);
                }
            }
            ChannelMsg::ExitStatus { exit_status: s } => exit_status = Some(s),
            _ => {}
        }
    }
    let _ = session
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await;
    Ok(SshExecResult {
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        exit_status,
        host_key,
    })
}
