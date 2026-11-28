//! A small HTTP/1.1 client over one kept-alive connection.
//!
//! NTLM and Kerberos authenticate the TCP connection, not the request, and the session keys
//! that encrypt WinRM messages belong to it as well. A pooled client may hand the next request
//! to a different connection, so the exchange is driven here by hand on a single stream.

use crate::error::{ProtoError, io_error};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(crate) trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

const MAX_HEADER_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub(crate) struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The server will close the connection after this response.
    pub closes: bool,
}

impl Response {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Every value of a header that may repeat, such as `WWW-Authenticate`.
    pub(crate) fn headers_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub(crate) struct Connection {
    io: Box<dyn Io>,
    buf: Vec<u8>,
    host_header: String,
    max_body: usize,
    /// DER of the server's leaf certificate on HTTPS, for channel binding.
    pub peer_certificate: Option<Vec<u8>>,
}

/// Open a connection, with TLS when `tls` is given.
pub(crate) async fn connect(
    addr: SocketAddr,
    host_header: String,
    tls: Option<(
        Arc<rustls::ClientConfig>,
        rustls::pki_types::ServerName<'static>,
    )>,
    max_body: usize,
) -> Result<Connection, ProtoError> {
    super::wire::count(&super::wire::TCP_CONNECTS);
    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|e| io_error(&format!("connect to {addr}"), &e))?;
    let _ = tcp.set_nodelay(true);
    let (io, peer_certificate): (Box<dyn Io>, _) = match tls {
        None => (Box::new(tcp), None),
        Some((config, name)) => {
            let connector = tokio_rustls::TlsConnector::from(config);
            let stream = connector
                .connect(name, tcp)
                .await
                .map_err(|e| tls_error(addr, &e))?;
            let cert = stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|c| c.first())
                .map(|c| c.as_ref().to_vec());
            (Box::new(stream), cert)
        }
    };
    Ok(Connection {
        io,
        buf: Vec::new(),
        host_header,
        max_body,
        peer_certificate,
    })
}

fn tls_error(addr: SocketAddr, e: &std::io::Error) -> ProtoError {
    let text = e.to_string();
    if text.contains("certificate") || text.contains("Certificate") {
        ProtoError::protocol(format!(
            "the WinRM HTTPS certificate of {addr} is not trusted: {text}. Install the issuing \
             CA on the Probeward host, or switch on \"accept a self-signed certificate\" for \
             this credential or sensor"
        ))
    } else {
        ProtoError::protocol(format!("TLS handshake with {addr} failed: {text}"))
    }
}

impl Connection {
    /// Send one `POST` and read the whole response.
    pub(crate) async fn post(
        &mut self,
        path: &str,
        headers: &[(&str, String)],
        body: &[u8],
    ) -> Result<Response, ProtoError> {
        super::wire::count(&super::wire::HTTP_REQUESTS);
        let mut req = format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Probeward\r\nConnection: Keep-Alive\r\nContent-Length: {}\r\n",
            self.host_header,
            body.len()
        );
        for (k, v) in headers {
            req.push_str(k);
            req.push_str(": ");
            req.push_str(v);
            req.push_str("\r\n");
        }
        req.push_str("\r\n");
        let mut wire = req.into_bytes();
        wire.extend_from_slice(body);
        self.io
            .write_all(&wire)
            .await
            .map_err(|e| io_error("sending the WinRM request", &e))?;
        self.io
            .flush()
            .await
            .map_err(|e| io_error("sending the WinRM request", &e))?;
        self.read_response().await
    }

    async fn fill(&mut self) -> Result<usize, ProtoError> {
        let mut chunk = [0u8; 16 * 1024];
        let n = self
            .io
            .read(&mut chunk)
            .await
            .map_err(|e| io_error("reading the WinRM response", &e))?;
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(n)
    }

    async fn read_response(&mut self) -> Result<Response, ProtoError> {
        let head_end = loop {
            if let Some(i) = find(&self.buf, b"\r\n\r\n") {
                break i;
            }
            if self.buf.len() > MAX_HEADER_BYTES {
                return Err(ProtoError::protocol(
                    "the WinRM server sent more than 64 KiB of HTTP headers",
                ));
            }
            if self.fill().await? == 0 {
                return Err(ProtoError::protocol(if self.buf.is_empty() {
                    "the WinRM server closed the connection without answering".to_owned()
                } else {
                    "the WinRM server closed the connection in the middle of a response".to_owned()
                }));
            }
        };
        let head = String::from_utf8_lossy(&self.buf[..head_end]).into_owned();
        self.buf.drain(..head_end + 4);
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap_or_default();
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|_| status_line.starts_with("HTTP/1."))
            .ok_or_else(|| {
                ProtoError::protocol(format!(
                    "the server on the WinRM port does not speak HTTP (it said {:?})",
                    status_line.chars().take(60).collect::<String>()
                ))
            })?;
        let headers: Vec<(String, String)> = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
            .collect();
        let get = |name: &str| {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        };
        let closes = get("Connection").is_some_and(|v| v.eq_ignore_ascii_case("close"))
            || status_line.starts_with("HTTP/1.0");
        let chunked = get("Transfer-Encoding").is_some_and(|v| v.contains("chunked"));
        let length = get("Content-Length").and_then(|v| v.parse::<usize>().ok());
        let body = if chunked {
            self.read_chunked().await?
        } else if let Some(len) = length {
            self.check_size(len)?;
            while self.buf.len() < len {
                if self.fill().await? == 0 {
                    return Err(ProtoError::protocol(
                        "the WinRM server closed the connection before the response body ended",
                    ));
                }
            }
            self.buf.drain(..len).collect()
        } else if closes {
            while self.fill().await? > 0 {
                self.check_size(self.buf.len())?;
            }
            std::mem::take(&mut self.buf)
        } else {
            Vec::new()
        };
        Ok(Response {
            status,
            headers,
            body,
            closes,
        })
    }

    fn check_size(&self, len: usize) -> Result<(), ProtoError> {
        if len > self.max_body {
            return Err(ProtoError::protocol(format!(
                "the WinRM response is larger than the limit of {} KiB; narrow the query",
                self.max_body / 1024
            )));
        }
        Ok(())
    }

    async fn read_chunked(&mut self) -> Result<Vec<u8>, ProtoError> {
        let mut body = Vec::new();
        loop {
            let line_end = loop {
                if let Some(i) = find(&self.buf, b"\r\n") {
                    break i;
                }
                if self.buf.len() > 1024 || self.fill().await? == 0 {
                    return Err(ProtoError::protocol("malformed chunked WinRM response"));
                }
            };
            let size_text = String::from_utf8_lossy(&self.buf[..line_end]).into_owned();
            let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
                .map_err(|_| ProtoError::protocol("malformed chunk size in the WinRM response"))?;
            self.buf.drain(..line_end + 2);
            if size == 0 {
                // Trailers, if any, end with an empty line.
                loop {
                    if let Some(i) = find(&self.buf, b"\r\n") {
                        let empty = i == 0;
                        self.buf.drain(..i + 2);
                        if empty {
                            return Ok(body);
                        }
                    } else if self.fill().await? == 0 {
                        return Ok(body);
                    }
                }
            }
            self.check_size(body.len() + size)?;
            while self.buf.len() < size + 2 {
                if self.fill().await? == 0 {
                    return Err(ProtoError::protocol(
                        "the WinRM server closed the connection inside a chunk",
                    ));
                }
            }
            body.extend_from_slice(&self.buf[..size]);
            self.buf.drain(..size + 2);
        }
    }
}

pub(crate) fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    async fn pair(script: &'static [u8]) -> Connection {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut sink = vec![0u8; 4096];
            let _ = server.read(&mut sink).await;
            let _ = server.write_all(script).await;
        });
        Connection {
            io: Box::new(client),
            buf: Vec::new(),
            host_header: "h".into(),
            max_body: 1024,
            peer_certificate: None,
        }
    }

    #[tokio::test]
    async fn reads_a_content_length_response() {
        let mut c = pair(b"HTTP/1.1 401 \r\nWWW-Authenticate: Negotiate abc\r\nWWW-Authenticate: Kerberos\r\nContent-Length: 3\r\n\r\nxyz").await;
        let r = c.post("/wsman", &[], b"").await.unwrap();
        assert_eq!(r.status, 401);
        assert_eq!(r.body, b"xyz");
        assert_eq!(r.headers_named("www-authenticate").count(), 2);
    }

    #[tokio::test]
    async fn reads_a_chunked_response() {
        let mut c = pair(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n").await;
        let r = c.post("/wsman", &[], b"").await.unwrap();
        assert_eq!(r.body, b"abcde");
    }

    #[tokio::test]
    async fn refuses_an_oversized_body() {
        let mut c = pair(b"HTTP/1.1 200 OK\r\nContent-Length: 999999\r\n\r\n").await;
        let e = c.post("/wsman", &[], b"").await.unwrap_err();
        assert!(e.message.contains("larger than the limit"), "{e}");
    }

    #[tokio::test]
    async fn a_non_http_answer_is_a_protocol_error() {
        let mut c = pair(b"SSH-2.0-OpenSSH_9.6\r\n\r\n").await;
        let e = c.post("/wsman", &[], b"").await.unwrap_err();
        assert!(e.message.contains("does not speak HTTP"), "{e}");
    }
}
