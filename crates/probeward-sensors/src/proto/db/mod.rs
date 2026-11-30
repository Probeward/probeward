//! Database clients for the query sensors: PostgreSQL, MySQL and MariaDB, and SQL Server.
//!
//! A client connects, runs one read-only query, reads the result as text (counting rows and
//! keeping the first one) and disconnects. Nothing here keeps a connection between polls: a
//! monitoring query runs every minute or so, and a connection that is never reused cannot go stale.
//!
//! The wire protocols are spoken here, over the probe's own TCP and TLS code, so that the
//! certificate rules (the system trust store, `verify_tls`, a pinned fingerprint) are the ones
//! the web sensors use. PostgreSQL uses `tokio-postgres` for the protocol itself; the MySQL and
//! TDS protocols are written for the little they need, because the libraries for them either
//! pull in a second TLS stack or cannot take a pinned certificate.

mod guard;
mod mssql;
mod mysql;
mod postgres;

pub use guard::{QueryError, prepare_query};

use crate::error::{ProtoError, io_error};
use async_trait::async_trait;
use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use zeroize::Zeroize;

/// Which database server speaks at the other end.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Engine {
    Postgres,
    /// MySQL and MariaDB.
    MySql,
    /// Microsoft SQL Server, over TDS 7.4.
    MsSql,
}

impl Engine {
    pub fn name(self) -> &'static str {
        match self {
            Engine::Postgres => "PostgreSQL",
            Engine::MySql => "MySQL or MariaDB",
            Engine::MsSql => "SQL Server",
        }
    }
}

/// Whether and how the connection is encrypted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TlsMode {
    /// Never encrypt. SQL Server still obfuscates the password in its login packet, which is
    /// not encryption.
    Off,
    /// Encrypt when the server offers it, send plain text when it does not.
    Optional,
    /// Encrypt, or fail.
    Required,
}

/// How the client proves who it is.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Login {
    /// A user name and a password the server checks itself.
    Password,
    /// Windows authentication over NTLM (SQL Server only). The domain may be empty.
    Ntlm { domain: String },
}

/// A password that never prints.
#[derive(Clone, PartialEq, Eq)]
pub struct Password(pub String);

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Drop for Password {
    fn drop(&mut self) {
        // The request lives for one poll; do not leave the password in freed memory.
        self.0.zeroize();
    }
}

/// One query against one server.
#[derive(Clone, Debug)]
pub struct DbRequest {
    pub engine: Engine,
    pub addr: SocketAddr,
    /// The name to check the certificate against and to send as SNI. The address when none.
    pub server_name: Option<String>,
    pub user: String,
    pub password: Password,
    pub login: Login,
    /// The database to open. The server's default for the account when absent.
    pub database: Option<String>,
    /// A single read-only statement, already through [`prepare_query`].
    pub query: String,
    /// The most rows the query may return. More is a configuration failure, not a truncation:
    /// a count that silently stops at a limit would be wrong.
    pub max_rows: usize,
    pub tls: TlsMode,
    pub verify_tls: bool,
    /// SHA-256 fingerprint of the one certificate to accept, 64 lower-case digits.
    pub tls_fingerprint: Option<String>,
    /// Connect, log in, run the query and read the result within this.
    pub timeout: Duration,
}

/// What a query returned, as text.
#[derive(Clone, PartialEq, Debug, Default)]
pub struct DbResult {
    /// Connecting and logging in.
    pub connect: Duration,
    /// Sending the query and reading the whole result.
    pub query: Duration,
    /// The number of rows the query returned.
    pub rows: usize,
    /// The column names of the result, empty when the query returned no result set.
    pub columns: Vec<String>,
    /// The first row, each value as the server's own text for it. `None` is SQL NULL.
    pub first_row: Option<Vec<Option<String>>>,
    /// What the server calls itself, for the message of a poll.
    pub server: Option<String>,
    /// Whether the connection carried the query encrypted.
    pub encrypted: bool,
}

/// The longest value kept from the first row, in characters.
pub const MAX_VALUE_CHARS: usize = 4096;

#[async_trait]
pub trait DbClient: Send + Sync {
    async fn run(&self, req: &DbRequest) -> Result<DbResult, ProtoError>;
}

/// The real clients.
pub struct SystemDb;

#[async_trait]
impl DbClient for SystemDb {
    async fn run(&self, req: &DbRequest) -> Result<DbResult, ProtoError> {
        // The sensor has checked the query; the client that sends it checks again, so that no
        // caller can reach the server with something else.
        let query = prepare_query(req.engine, &req.query)
            .map_err(|e| ProtoError::config(format!("the query is refused: {e}")))?;
        let work = async {
            match req.engine {
                Engine::Postgres => postgres::run(req, &query).await,
                Engine::MySql => mysql::run(req, &query).await,
                Engine::MsSql => mssql::run(req, &query).await,
            }
        };
        let started = tokio::time::Instant::now();
        let late = || {
            ProtoError::timeout(format!(
                "the {} server did not finish within {} ms",
                req.engine.name(),
                req.timeout.as_millis()
            ))
        };
        match tokio::time::timeout(req.timeout, work).await {
            // The server's own limit equals ours, so it may stop the query and answer just before
            // our timer fires. Usually that answer is an error, but MySQL's interrupted SLEEP()
            // returns 1 as if it had finished. An answer at or past the deadline is a timeout.
            Ok(Ok(_)) if started.elapsed() >= req.timeout => Err(late()),
            Ok(r) => r,
            Err(_) => Err(late()),
        }
    }
}

/// A byte stream the protocol code can use whether or not it is encrypted.
trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

async fn tcp_connect(addr: SocketAddr) -> Result<tokio::net::TcpStream, ProtoError> {
    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|e| io_error(&format!("connect to {addr}"), &e))?;
    // Small request and answer packets: do not wait for more to fill a segment.
    let _ = tcp.set_nodelay(true);
    Ok(tcp)
}

/// The name a certificate is checked against.
fn tls_name(req: &DbRequest) -> Result<rustls::pki_types::ServerName<'static>, ProtoError> {
    match req.server_name.as_deref().filter(|n| !n.is_empty()) {
        Some(n) => rustls::pki_types::ServerName::try_from(n.to_owned())
            .map_err(|_| ProtoError::config(format!("{n:?} is not a valid server name"))),
        None => Ok(rustls::pki_types::ServerName::IpAddress(
            req.addr.ip().into(),
        )),
    }
}

/// A rustls connector with the product's certificate rules, and the place where the
/// certificates the server presents are left for an error message.
fn tls_connector(
    req: &DbRequest,
    tls12_only: bool,
) -> Result<(tokio_rustls::TlsConnector, super::tls::ChainSlot), ProtoError> {
    let slot = super::tls::ChainSlot::default();
    let config = super::tls::database_config(
        req.verify_tls,
        req.tls_fingerprint.as_deref(),
        tls12_only,
        slot.clone(),
    )
    .map_err(ProtoError::internal)?;
    Ok((
        tokio_rustls::TlsConnector::from(std::sync::Arc::new(config)),
        slot,
    ))
}

/// A failed TLS handshake in words that say what to do. The text of the error is rustls's own,
/// matched the way the HTTP clients do it, and a refused certificate is named by its
/// fingerprint so that it can be compared and pinned.
fn tls_error(
    what: &str,
    error_text: &str,
    slot: &super::tls::ChainSlot,
    req: &DbRequest,
) -> ProtoError {
    if let Some(at) = error_text.find(super::pin::MISMATCH_MARK) {
        let rest = &error_text[at + super::pin::MISMATCH_MARK.len()..];
        return ProtoError::protocol(format!(
            "TLS error: {rest}. If the certificate was renewed, compare the fingerprint with the \
             new one and update tls_fingerprint"
        ));
    }
    let lower = error_text.to_ascii_lowercase();
    let reason = match super::http::tls_reason(&lower) {
        Some(r) => r.to_owned(),
        None if lower.contains("causedasendentity") => "the server's certificate is marked as a \
             certificate authority's (a CA certificate), which cannot serve as a server's own; \
             pin it with tls_fingerprint, or give the server a certificate of its own"
            .to_owned(),
        None if lower.contains("invalid peer certificate") => format!(
            "the certificate was refused ({}); install its authority on the probe host, pin it \
             with tls_fingerprint, or turn off verify_tls",
            error_text
                .rsplit("invalid peer certificate: ")
                .next()
                .unwrap_or(error_text)
        ),
        None => return ProtoError::protocol(format!("{what}: {error_text}")),
    };
    let mut message = format!("TLS error: {reason}");
    if req.tls_fingerprint.is_none()
        && let Some(leaf) = slot.take().first()
    {
        message.push_str(&format!(
            ". The server presented a certificate with the SHA-256 fingerprint {}; to trust \
             exactly that certificate, set tls_fingerprint to it",
            super::pin::display_fingerprint(&super::pin::fingerprint_of(leaf))
        ));
    }
    ProtoError::protocol(message)
}

/// Keep at most [`MAX_VALUE_CHARS`] characters of a value and drop control characters other
/// than line breaks, so text from the server is safe to show.
fn clean(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .take(MAX_VALUE_CHARS)
        .collect()
}

/// Text from a server, cut to a length a message can carry and stripped of control characters.
fn shown(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(200)
        .collect();
    cleaned.trim().to_owned()
}

fn too_many_rows(max: usize) -> ProtoError {
    ProtoError::config(format!(
        "the query returned more than {max} rows; select only what you need, aggregate, add a \
         limit, or raise max_rows"
    ))
}

/// An error and its causes in one line, for the errors whose useful part is deep inside.
fn error_chain(e: &dyn std::error::Error) -> String {
    let mut text = e.to_string();
    let mut cause = e.source();
    while let Some(c) = cause {
        let part = c.to_string();
        if !text.contains(&part) {
            text.push_str(": ");
            text.push_str(&part);
        }
        cause = c.source();
    }
    text
}
