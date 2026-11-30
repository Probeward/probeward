//! FTP and FTPS (explicit with AUTH TLS, or implicit) on suppaftp, with the TLS configuration of
//! the rest of the product: the system trust store or a pinned fingerprint, rustls with ring.

use super::login::Login;
use super::remote::{MAX_ENTRIES, RemoteFile, RemoteItem, RemoteTarget};
use super::tls::{ChainSlot, TlsPolicy, capturing_config_for, tls_failure};
use crate::error::{ProtoError, io_error};
use async_trait::async_trait;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};
use suppaftp::list::{File, ListParser};
use suppaftp::tokio::{AsyncRustlsConnector, AsyncRustlsFtpStream};
use suppaftp::types::FileType;
use suppaftp::{FtpError, Status};
use tokio::net::TcpStream;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FtpSecurity {
    /// Nothing is protected, the login included.
    Plain,
    /// `AUTH TLS` after the greeting, on the ordinary port.
    Explicit,
    /// TLS from the first byte, on the dedicated port.
    Implicit,
}

#[derive(Clone, Debug)]
pub struct FtpRequest {
    pub addr: SocketAddr,
    pub security: FtpSecurity,
    pub tls: TlsPolicy,
    /// `None` signs in as `anonymous`.
    pub login: Option<Login>,
    /// The server opens the data connection (passive, the usual way through firewalls); when
    /// off, this side listens and the server connects back.
    pub passive: bool,
    pub target: RemoteTarget,
    /// For the whole operation.
    pub timeout: Duration,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FtpOutcome {
    /// The server's greeting without its code, cut to one line.
    pub greeting: String,
    /// Opening the TCP connection.
    pub connect: Duration,
    /// Everything up to being signed in: connecting, TLS and the login.
    pub login: Duration,
    /// Everything, the look at the target included.
    pub total: Duration,
    /// The certificates the server presented, leaf first, DER encoded; empty without TLS.
    pub chain: Vec<Vec<u8>>,
    pub item: RemoteItem,
}

#[async_trait]
pub trait FtpClient: Send + Sync {
    async fn run(&self, req: &FtpRequest) -> Result<FtpOutcome, ProtoError>;
}

#[derive(Clone, Default)]
pub struct SystemFtp {
    /// Trust anchors to use instead of the operating system's store, DER encoded. Empty in
    /// production; the live tests set the lab's authority here.
    pub extra_roots: Vec<Vec<u8>>,
}

fn tidy(text: &str) -> String {
    let one: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    one.trim().chars().take(160).collect()
}

/// A failure of the library, in the product's classes.
fn map_error(e: FtpError, addr: SocketAddr, presented: &[Vec<u8>], pinned: bool) -> ProtoError {
    match e {
        FtpError::ConnectionError(io) => io_error(&format!("FTP connection to {addr}"), &io),
        FtpError::SecureError(text) => {
            tls_failure(addr, &std::io::Error::other(text), presented, pinned)
        }
        FtpError::UnexpectedResponse(r) => {
            let text = tidy(&String::from_utf8_lossy(&r.body));
            match r.status {
                Status::NotLoggedIn | Status::InvalidCredentials | Status::LoginNeedAccount => {
                    ProtoError::auth(format!("the server rejected the login: {text}"))
                }
                Status::NotAvailable => {
                    ProtoError::unreachable(format!("the server is not available: {text}"))
                }
                _ => ProtoError::protocol(format!("FTP: {text}")),
            }
        }
        FtpError::BadResponse => {
            ProtoError::protocol(format!("{addr} sent an answer that is not valid FTP"))
        }
        other => ProtoError::protocol(format!("FTP: {other}")),
    }
}

fn is_status(e: &FtpError, wanted: &[Status]) -> bool {
    matches!(e, FtpError::UnexpectedResponse(r) if wanted.contains(&r.status))
}

fn unix(file: &File) -> Option<i64> {
    let secs = file.modified().duration_since(UNIX_EPOCH).ok()?.as_secs();
    // A listing with no time leaves the epoch in its place.
    (secs > 0).then_some(secs as i64)
}

fn remote_file(f: &File) -> RemoteFile {
    RemoteFile {
        name: f.name().to_owned(),
        size: Some(f.size() as u64),
        modified: unix(f),
        is_dir: f.is_directory(),
    }
}

/// The entries of the folder the session is in: by MLSD when the server has it, else by LIST,
/// whose times are read as far as that format allows.
async fn entries(ftp: &mut AsyncRustlsFtpStream) -> Result<Vec<RemoteFile>, FtpError> {
    match ftp.mlsd(None).await {
        Ok(lines) => Ok(lines
            .iter()
            .filter(|l| {
                let l = l.to_ascii_lowercase();
                !(l.contains("type=cdir") || l.contains("type=pdir"))
            })
            .filter_map(|l| ListParser::parse_mlsd(l).ok())
            .filter(|f| f.name() != "." && f.name() != "..")
            .map(|f| remote_file(&f))
            .collect()),
        Err(e)
            if is_status(
                &e,
                &[
                    Status::BadCommand,
                    Status::BadArguments,
                    Status::NotImplemented,
                    Status::NotImplementedParameter,
                    Status::CommandNotImplemented,
                ],
            ) =>
        {
            let lines = ftp.list(None).await?;
            let mut parsed = Vec::new();
            let mut unreadable = 0usize;
            for line in lines.iter().filter(|l| !l.trim().is_empty()) {
                match ListParser::parse_posix(line).or_else(|_| ListParser::parse_dos(line)) {
                    Ok(f) if f.name() != "." && f.name() != ".." => parsed.push(f),
                    Ok(_) => {}
                    // The `total 12` line of a Unix listing is not an entry.
                    Err(_) => unreadable += 1,
                }
            }
            if parsed.is_empty() && unreadable > 1 {
                return Err(FtpError::BadResponse);
            }
            let mut out: Vec<RemoteFile> = parsed.iter().map(remote_file).collect();
            // A listing gives the time to the minute, in the server's own zone; the exact UTC
            // time of the newest few is asked for, which is all the age is read from.
            let mut newest: Vec<usize> = (0..out.len()).filter(|i| !out[*i].is_dir).collect();
            newest.sort_by_key(|i| std::cmp::Reverse(out[*i].modified));
            for i in newest.into_iter().take(5) {
                if let Ok(t) = ftp.mdtm(out[i].name.clone()).await
                    && let Some(secs) = civil_to_unix(&t)
                {
                    out[i].modified = Some(secs);
                }
            }
            Ok(out)
        }
        Err(e) => Err(e),
    }
}

fn civil_to_unix(t: &jiff::civil::DateTime) -> Option<i64> {
    let date = chrono::NaiveDate::from_ymd_opt(
        i32::from(t.year()),
        u32::try_from(t.month()).ok()?,
        u32::try_from(t.day()).ok()?,
    )?;
    let at = date.and_hms_opt(
        u32::try_from(t.hour()).ok()?,
        u32::try_from(t.minute()).ok()?,
        u32::try_from(t.second()).ok()?,
    )?;
    Some(at.and_utc().timestamp())
}

async fn look(
    ftp: &mut AsyncRustlsFtpStream,
    target: &RemoteTarget,
) -> Result<RemoteItem, FtpError> {
    let missing = [Status::FileUnavailable];
    match target {
        RemoteTarget::Nothing => Ok(RemoteItem::Nothing),
        RemoteTarget::File(path) => {
            // SIZE is refused in ASCII mode by some servers.
            ftp.transfer_type(FileType::Binary).await?;
            let size = ftp.size(path.clone()).await;
            let time = ftp.mdtm(path.clone()).await;
            let name = path.rsplit('/').next().unwrap_or(path).to_owned();
            match (size, time) {
                (Err(a), Err(b)) => {
                    if is_status(&a, &missing) || is_status(&b, &missing) {
                        Ok(RemoteItem::File(None))
                    } else {
                        Err(a)
                    }
                }
                (size, time) => Ok(RemoteItem::File(Some(RemoteFile {
                    name,
                    size: size.ok().map(|s| s as u64),
                    modified: time.ok().and_then(|t| civil_to_unix(&t)),
                    is_dir: false,
                }))),
            }
        }
        RemoteTarget::Folder(path) => {
            match ftp.cwd(path.clone()).await {
                Ok(()) => {}
                Err(e) if is_status(&e, &missing) => return Ok(RemoteItem::Folder(None)),
                Err(e) => return Err(e),
            }
            let list = entries(ftp).await?;
            if list.len() > MAX_ENTRIES {
                return Err(FtpError::BadResponse);
            }
            Ok(RemoteItem::Folder(Some(list)))
        }
    }
}

async fn run(req: &FtpRequest) -> Result<FtpOutcome, ProtoError> {
    let started = Instant::now();
    let addr = req.addr;
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|e| io_error(&format!("connect to {addr}"), &e))?;
    let connect = started.elapsed();

    let slot = ChainSlot::default();
    let config = capturing_config_for(
        req.tls.verify,
        req.tls.pin.as_deref(),
        slot.clone(),
        &req.tls.roots,
        None,
        Vec::new(),
    )
    .map_err(ProtoError::internal)?;
    let connector = AsyncRustlsConnector::from(tokio_rustls::TlsConnector::from(Arc::new(config)));
    let domain = req
        .tls
        .server_name
        .clone()
        .unwrap_or_else(|| addr.ip().to_string());
    let pinned = req.tls.pin.is_some();
    let fail = |e: FtpError, slot: &ChainSlot| map_error(e, addr, &slot.take(), pinned);

    let mut ftp = match req.security {
        FtpSecurity::Plain => AsyncRustlsFtpStream::connect_with_stream(tcp)
            .await
            .map_err(|e| fail(e, &slot))?,
        FtpSecurity::Explicit => AsyncRustlsFtpStream::connect_with_stream(tcp)
            .await
            .map_err(|e| fail(e, &slot))?
            .into_secure(connector, &domain)
            .await
            .map_err(|e| fail(e, &slot))?,
        FtpSecurity::Implicit => {
            AsyncRustlsFtpStream::connect_secure_implicit_with_stream(tcp, connector, &domain)
                .await
                .map_err(|e| fail(e, &slot))?
        }
    };
    // Taken before the data connections, which do their own handshakes.
    let chain = slot.take();
    let greeting = ftp
        .get_welcome_msg()
        .map(|m| {
            let m = tidy(m);
            // The library keeps the reply code in front of the text.
            match m.split_once(' ') {
                Some((code, rest))
                    if code.len() == 3 && code.chars().all(|c| c.is_ascii_digit()) =>
                {
                    rest.trim().to_owned()
                }
                _ => m,
            }
        })
        .unwrap_or_default();
    // A server behind address translation names an address in its passive answer that this
    // side cannot reach; the address the control connection is already talking to always can be.
    ftp.set_passive_nat_workaround(true);
    if !req.passive {
        ftp = ftp.active_mode(Duration::from_secs(10));
    }
    let (user, password) = match &req.login {
        Some(l) => (l.username.clone(), l.password.clone()),
        None => ("anonymous".to_owned(), "probeward@localhost".to_owned()),
    };
    ftp.login(user, password)
        .await
        .map_err(|e| fail(e, &slot))?;
    let login = started.elapsed();
    let item = look(&mut ftp, &req.target)
        .await
        .map_err(|e| fail(e, &slot))?;
    let total = started.elapsed();
    // The server has answered everything asked; whether it says goodbye does not matter.
    let _ = tokio::time::timeout(Duration::from_millis(500), ftp.quit()).await;
    Ok(FtpOutcome {
        greeting,
        connect,
        login,
        total,
        chain,
        item,
    })
}

#[async_trait]
impl FtpClient for SystemFtp {
    async fn run(&self, req: &FtpRequest) -> Result<FtpOutcome, ProtoError> {
        let mut req = req.clone();
        req.tls.roots.extend(self.extra_roots.iter().cloned());
        let req = &req;
        match tokio::time::timeout(req.timeout, run(req)).await {
            Ok(r) => r,
            Err(_) => Err(ProtoError::timeout(format!(
                "FTP with {} did not finish within {} ms",
                req.addr,
                req.timeout.as_millis()
            ))),
        }
    }
}
