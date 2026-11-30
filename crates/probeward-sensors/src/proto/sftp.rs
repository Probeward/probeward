//! SFTP over the SSH session the other SSH sensors use: the same credentials, and the same
//! recording of the host key on the first poll and refusal of a different one afterwards.

use super::remote::{MAX_ENTRIES, RemoteFile, RemoteItem, RemoteTarget};
use super::ssh::{open_session, ssh_error};
use crate::error::ProtoError;
use async_trait::async_trait;
use probeward_model::Credential;
use russh_sftp::client::SftpSession;
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::{FileType, StatusCode};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct SftpRequest {
    pub addr: SocketAddr,
    /// `SshPassword` or `SshKey`.
    pub credential: Credential,
    /// The fingerprint recorded on the first successful poll (`SHA256:...`); `None` trusts
    /// whatever the server shows and reports it.
    pub expected_host_key: Option<String>,
    pub target: RemoteTarget,
    /// For the whole operation.
    pub timeout: Duration,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SftpOutcome {
    /// Fingerprint of the host key the server presented, `SHA256:...`.
    pub host_key: String,
    /// Opening the connection and exchanging keys.
    pub connect: Duration,
    /// Everything up to the SFTP subsystem being ready: keys, the login, the subsystem.
    pub login: Duration,
    /// Everything, the look at the target included.
    pub total: Duration,
    pub item: RemoteItem,
}

#[async_trait]
pub trait SftpClient: Send + Sync {
    /// Sign in, start SFTP and look at the target. The host key is checked before any
    /// credential is sent.
    async fn run(&self, req: &SftpRequest) -> Result<SftpOutcome, ProtoError>;
}

pub struct SystemSftp;

fn status_of(e: &SftpError) -> Option<StatusCode> {
    match e {
        SftpError::Status(s) => Some(s.status_code),
        _ => None,
    }
}

fn map_error(e: SftpError, what: &str) -> ProtoError {
    match &e {
        SftpError::Status(s) if s.status_code == StatusCode::PermissionDenied => {
            ProtoError::protocol(format!("the server refused {what}: permission denied"))
        }
        SftpError::Timeout => ProtoError::timeout(format!("SFTP {what} timed out")),
        other => ProtoError::protocol(format!("SFTP {what} failed: {other}")),
    }
}

fn file_of(name: String, m: &russh_sftp::protocol::FileAttributes) -> RemoteFile {
    RemoteFile {
        name,
        size: m.size,
        modified: m.mtime.map(i64::from),
        is_dir: m.file_type() == FileType::Dir,
    }
}

async fn look(sftp: &SftpSession, target: &RemoteTarget) -> Result<RemoteItem, ProtoError> {
    match target {
        RemoteTarget::Nothing => Ok(RemoteItem::Nothing),
        RemoteTarget::File(path) => match sftp.metadata(path.clone()).await {
            Ok(m) => {
                let name = path.rsplit('/').next().unwrap_or(path).to_owned();
                Ok(RemoteItem::File(Some(file_of(name, &m))))
            }
            Err(e) if status_of(&e) == Some(StatusCode::NoSuchFile) => Ok(RemoteItem::File(None)),
            Err(e) => Err(map_error(e, &format!("looking at {path}"))),
        },
        RemoteTarget::Folder(path) => match sftp.read_dir(path.clone()).await {
            Ok(dir) => {
                let mut out = Vec::new();
                for entry in dir {
                    if out.len() >= MAX_ENTRIES {
                        return Err(ProtoError::protocol(format!(
                            "{path} holds more than {MAX_ENTRIES} entries; narrow it down"
                        )));
                    }
                    out.push(file_of(entry.file_name(), &entry.metadata()));
                }
                Ok(RemoteItem::Folder(Some(out)))
            }
            Err(e) if status_of(&e) == Some(StatusCode::NoSuchFile) => Ok(RemoteItem::Folder(None)),
            Err(e) => Err(map_error(e, &format!("reading folder {path}"))),
        },
    }
}

async fn run(req: &SftpRequest) -> Result<SftpOutcome, ProtoError> {
    let started = Instant::now();
    let open = open_session(
        req.addr,
        &req.credential,
        req.expected_host_key.as_deref(),
        req.timeout,
    )
    .await?;
    let channel = open
        .session
        .channel_open_session()
        .await
        .map_err(|e| ssh_error(&e, req.addr))?;
    channel
        .request_subsystem(true, "sftp")
        .await
        .map_err(|e| ssh_error(&e, req.addr))?;
    let sftp = SftpSession::new(channel.into_stream())
        .await
        .map_err(|e| map_error(e, "start (does the server run the sftp subsystem?)"))?;
    let login = started.elapsed();
    let item = look(&sftp, &req.target).await;
    let total = started.elapsed();
    let _ = sftp.close().await;
    let _ = open
        .session
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await;
    Ok(SftpOutcome {
        host_key: open.host_key,
        connect: open.connect,
        login,
        total,
        item: item?,
    })
}

#[async_trait]
impl SftpClient for SystemSftp {
    async fn run(&self, req: &SftpRequest) -> Result<SftpOutcome, ProtoError> {
        match tokio::time::timeout(req.timeout, run(req)).await {
            Ok(r) => r,
            Err(_) => Err(ProtoError::timeout(format!(
                "SFTP with {} did not finish within {} ms",
                req.addr,
                req.timeout.as_millis()
            ))),
        }
    }
}
