use crate::error::{ProtoError, io_error};
use async_trait::async_trait;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;

/// Ask for the first bytes the server sends after connecting (SSH, SMTP, FTP and similar
/// protocols speak first).
#[derive(Clone, Copy, Debug)]
pub struct BannerRead {
    pub wait: Duration,
    pub max_bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpConnection {
    pub connect_time: Duration,
    /// `Some` only when a banner read was requested; empty when the server stayed silent.
    pub banner: Option<Vec<u8>>,
}

#[async_trait]
pub trait TcpClient: Send + Sync {
    async fn connect(
        &self,
        addr: SocketAddr,
        timeout: Duration,
        banner: Option<BannerRead>,
    ) -> Result<TcpConnection, ProtoError>;
}

pub struct SystemTcp;

#[async_trait]
impl TcpClient for SystemTcp {
    async fn connect(
        &self,
        addr: SocketAddr,
        timeout: Duration,
        banner: Option<BannerRead>,
    ) -> Result<TcpConnection, ProtoError> {
        let started = Instant::now();
        let mut stream =
            match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr)).await {
                Err(_) => {
                    return Err(ProtoError::timeout(format!(
                        "no answer from {addr} within {} ms",
                        timeout.as_millis()
                    )));
                }
                Ok(Err(e)) => return Err(io_error(&format!("connect to {addr}"), &e)),
                Ok(Ok(s)) => s,
            };
        let connect_time = started.elapsed();
        let banner = match banner {
            None => None,
            Some(b) => {
                let mut buf = vec![0u8; b.max_bytes.max(1)];
                let n = match tokio::time::timeout(b.wait, stream.read(&mut buf)).await {
                    Ok(Ok(n)) => n,
                    // A silent or closing server has no banner, but the port is open.
                    _ => 0,
                };
                buf.truncate(n);
                Some(buf)
            }
        };
        Ok(TcpConnection {
            connect_time,
            banner,
        })
    }
}
