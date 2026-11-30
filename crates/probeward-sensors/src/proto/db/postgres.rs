//! PostgreSQL: a read-only transaction, the query behind a server-side cursor, and the rows
//! fetched a few hundred at a time as text.
//!
//! The cursor is what bounds the work: the sensor stops asking as soon as the row limit is
//! passed, and the server never sends the rest. It also means the statement is sent through the
//! extended protocol, which the server accepts only as a single statement.

use super::{
    DbRequest, DbResult, Engine, Login, TlsMode, clean, error_chain, shown, tcp_connect,
    tls_connector, tls_error, tls_name, too_many_rows,
};
use crate::error::ProtoError;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::config::SslMode;
use tokio_postgres::error::SqlState;
use tokio_postgres::tls::{ChannelBinding, TlsConnect, TlsStream};
use tokio_postgres::{Config, SimpleQueryMessage};

const BATCH: usize = 200;

/// Aborts the task that drives the connection when the poll ends, however it ends.
struct Driver(tokio::task::JoinHandle<()>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Connector {
    tls: tokio_rustls::TlsConnector,
    name: rustls::pki_types::ServerName<'static>,
}

struct Encrypted(tokio_rustls::client::TlsStream<tokio::net::TcpStream>);

impl AsyncRead for Encrypted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for Encrypted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl TlsStream for Encrypted {
    fn channel_binding(&self) -> ChannelBinding {
        // SCRAM-SHA-256-PLUS is optional; the plain variant is used inside the tunnel.
        ChannelBinding::none()
    }
}

type Handshake = Pin<Box<dyn Future<Output = io::Result<Encrypted>> + Send>>;

impl TlsConnect<tokio::net::TcpStream> for Connector {
    type Stream = Encrypted;
    type Error = io::Error;
    type Future = Handshake;

    fn connect(self, stream: tokio::net::TcpStream) -> Self::Future {
        Box::pin(async move {
            self.tls
                .connect(self.name, stream)
                .await
                .map(Encrypted)
                .map_err(|e| io::Error::other(error_chain(&e)))
        })
    }
}

pub(super) async fn run(req: &DbRequest, query: &str) -> Result<DbResult, ProtoError> {
    let started = Instant::now();
    let Login::Password = req.login else {
        return Err(ProtoError::config(
            "PostgreSQL logs in with a user name and password; Windows authentication is for SQL Server",
        ));
    };
    let tcp = tcp_connect(req.addr).await?;
    let mut config = Config::new();
    config
        .user(&req.user)
        .password(req.password.0.as_bytes())
        .dbname(req.database.as_deref().unwrap_or("postgres"))
        .application_name("probeward")
        .ssl_mode(match req.tls {
            TlsMode::Off => SslMode::Disable,
            TlsMode::Optional => SslMode::Prefer,
            TlsMode::Required => SslMode::Require,
        });
    let (tls, slot) = tls_connector(req, false)?;
    let connector = Connector {
        tls,
        name: tls_name(req)?,
    };
    let (client, connection) = config
        .connect_raw(tcp, connector)
        .await
        .map_err(|e| explain(&e, req, &slot))?;
    let _driver = Driver(tokio::spawn(async move {
        let _ = connection.await;
    }));
    // What the server is, and whether this connection ended up encrypted. Not worth failing for.
    let (server, encrypted) = client
        .simple_query(
            "SELECT version(), coalesce((SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()), false)",
        )
        .await
        .ok()
        .and_then(|m| {
            m.into_iter().find_map(|m| match m {
                SimpleQueryMessage::Row(r) => Some((
                    // "PostgreSQL 18.1 (Debian ...) on x86_64..." is more than a message needs.
                    r.get(0)
                        .map(|v| v.split_whitespace().take(2).collect::<Vec<_>>().join(" ")),
                    r.get(1) == Some("t"),
                )),
                _ => None,
            })
        })
        .unwrap_or((None, false));

    // One transaction that cannot write and cannot run long. SET LOCAL ends with it.
    let ms = req.timeout.as_millis().max(1);
    client
        .batch_execute(&format!(
            "BEGIN READ ONLY; SET LOCAL statement_timeout = {ms}; SET LOCAL lock_timeout = {ms}; \
             SET LOCAL idle_in_transaction_session_timeout = {ms}"
        ))
        .await
        .map_err(|e| explain(&e, req, &slot))?;
    let connect = started.elapsed();

    let sent = Instant::now();
    client
        .execute(
            &format!("DECLARE pw_query NO SCROLL CURSOR FOR {query}"),
            &[],
        )
        .await
        .map_err(|e| explain(&e, req, &slot))?;
    let mut result = DbResult {
        connect,
        server,
        encrypted,
        ..DbResult::default()
    };
    loop {
        let batch = client
            .simple_query(&format!("FETCH FORWARD {BATCH} FROM pw_query"))
            .await
            .map_err(|e| explain(&e, req, &slot))?;
        let mut got = 0;
        for message in batch {
            let SimpleQueryMessage::Row(row) = message else {
                continue;
            };
            got += 1;
            result.rows += 1;
            if result.rows > req.max_rows {
                return Err(too_many_rows(req.max_rows));
            }
            if result.first_row.is_none() {
                result.columns = row.columns().iter().map(|c| clean(c.name())).collect();
                result.first_row = Some(
                    (0..row.len())
                        .map(|i| row.get(i).map(clean))
                        .collect::<Vec<_>>(),
                );
            }
        }
        if got < BATCH {
            break;
        }
    }
    result.query = sent.elapsed();
    // The transaction only ever read; ending it is courtesy, and the server rolls it back when
    // the connection closes if this does not get through.
    let _ = client.batch_execute("ROLLBACK").await;
    Ok(result)
}

/// A PostgreSQL error as a failure the engine understands, with the server's own words.
fn explain(
    e: &tokio_postgres::Error,
    req: &DbRequest,
    slot: &super::super::tls::ChainSlot,
) -> ProtoError {
    if let Some(db) = e.as_db_error() {
        let code = db.code();
        let text = shown(db.message());
        let said = format!("PostgreSQL said: {text} (SQLSTATE {})", code.code());
        return if code == &SqlState::INVALID_PASSWORD
            || code == &SqlState::INVALID_AUTHORIZATION_SPECIFICATION
        {
            ProtoError::auth(format!("the server refused the login ({text})"))
        } else if code == &SqlState::INVALID_CATALOG_NAME {
            ProtoError::config(format!("the database does not exist ({text})"))
        } else if code == &SqlState::QUERY_CANCELED {
            ProtoError::timeout(format!(
                "the query did not finish within {} ms and was cancelled by the server",
                req.timeout.as_millis()
            ))
        } else if code == &SqlState::READ_ONLY_SQL_TRANSACTION {
            ProtoError::config(format!(
                "the query tried to write; the sensor only reads ({text})"
            ))
        } else if code == &SqlState::INSUFFICIENT_PRIVILEGE {
            ProtoError::config(format!(
                "the account may not read what the query reads ({text})"
            ))
        } else if code.code().starts_with("42") || code.code().starts_with("22") {
            ProtoError::config(said)
        } else if code.code().starts_with("28") {
            ProtoError::auth(said)
        } else {
            ProtoError::protocol(said)
        };
    }
    let text = error_chain(e);
    if text.contains("TLS") || text.contains("certificate") || text.contains("handshake") {
        return tls_error("TLS handshake failed", &text, slot, req);
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("server does not support tls") {
        return ProtoError::config(
            "the server does not support TLS; set tls to optional or off for this sensor",
        );
    }
    if lower.contains("connection closed") || lower.contains("unexpected eof") {
        return ProtoError::protocol(format!(
            "the server closed the connection ({text}); it may require TLS, or refuse this \
             account from this address"
        ));
    }
    ProtoError::protocol(format!("{} error: {text}", Engine::Postgres.name()))
}
