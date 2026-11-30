//! SIP OPTIONS (RFC 3261) over UDP, TCP and TLS: one request, the final answer to it.
//!
//! OPTIONS is the "are you there" request of SIP. The server answers with a status line and its
//! capabilities; it does not open a dialogue or ring anything, so nothing is left behind.

use crate::error::{ProtoError, io_error};
use crate::proto::tls::{ChainSlot, capturing_config_for, handshake_error};
use crate::proto::winrm::random_bytes;
use async_trait::async_trait;
use rustls::pki_types::ServerName;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SipTransport {
    Udp,
    Tcp,
    Tls,
}

impl SipTransport {
    fn via(self) -> &'static str {
        match self {
            SipTransport::Udp => "UDP",
            SipTransport::Tcp => "TCP",
            SipTransport::Tls => "TLS",
        }
    }
}

#[derive(Clone, Debug)]
pub struct SipRequest {
    pub server: SocketAddr,
    pub transport: SipTransport,
    /// The host part of the request URI and of the `To` header: a domain, or an address (an
    /// IPv6 one in brackets).
    pub domain: String,
    /// Over TLS, the name the certificate has to be valid for. The address when `None`.
    pub server_name: Option<String>,
    pub verify_tls: bool,
    pub tls_fingerprint: Option<String>,
    pub timeout: Duration,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SipReply {
    pub status: u16,
    pub reason: String,
    /// From the start (connecting and the TLS handshake included) to the final answer.
    pub elapsed: Duration,
    /// The `Server` header, cleaned and shortened.
    pub server: Option<String>,
    /// The certificates the server presented over TLS, leaf first, DER encoded.
    pub peer_chain: Vec<Vec<u8>>,
}

#[async_trait]
pub trait SipClient: Send + Sync {
    async fn options(&self, req: &SipRequest) -> Result<SipReply, ProtoError>;
}

pub struct SystemSip;

/// A parsed message: status line and headers, names lower-cased and compact forms expanded.
#[derive(Debug, PartialEq)]
pub(crate) struct SipMessage {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
}

impl SipMessage {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

fn expand(name: &str) -> String {
    match name.to_ascii_lowercase().as_str() {
        "i" => "call-id".to_owned(),
        "v" => "via".to_owned(),
        "f" => "from".to_owned(),
        "t" => "to".to_owned(),
        "l" => "content-length".to_owned(),
        other => other.to_owned(),
    }
}

/// Take the first complete message off the front of `buf`: its header block, and a body as long
/// as Content-Length says. `None` while more bytes are needed, or when it is not a SIP response.
pub(crate) fn take_message(buf: &mut Vec<u8>) -> Result<Option<SipMessage>, ProtoError> {
    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        if buf.len() > 64 * 1024 {
            return Err(ProtoError::protocol(
                "the server sent over 64 KiB without finishing a SIP header",
            ));
        }
        return Ok(None);
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.splitn(3, ' ');
    let (version, code, reason) = (parts.next(), parts.next(), parts.next().unwrap_or_default());
    let status = match (version, code.and_then(|c| c.parse::<u16>().ok())) {
        (Some(v), Some(c)) if v.starts_with("SIP/2.") && (100..700).contains(&c) => c,
        _ => {
            return Err(ProtoError::protocol(format!(
                "the answer is not a SIP response: {:?}",
                status_line.chars().take(60).collect::<String>()
            )));
        }
    };
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.starts_with([' ', '\t']) {
            // A folded line continues the header before it.
            if let Some(last) = headers.last_mut() {
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
        } else if let Some((n, v)) = line.split_once(':') {
            headers.push((expand(n.trim()), v.trim().to_owned()));
        }
    }
    let msg = SipMessage {
        status,
        reason: reason.trim().to_owned(),
        headers,
    };
    let body = msg
        .header("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let total = end + 4 + body;
    if buf.len() < total {
        return Ok(None);
    }
    buf.drain(..total);
    Ok(Some(msg))
}

pub(crate) struct Ids {
    pub branch: String,
    pub tag: String,
    pub call_id: String,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn ids() -> Result<Ids, ProtoError> {
    let r = random_bytes::<24>()?;
    Ok(Ids {
        branch: format!("z9hG4bK{}", hex(&r[..8])),
        tag: hex(&r[8..12]),
        call_id: hex(&r[12..24]),
    })
}

fn host_text(addr: &SocketAddr) -> String {
    match addr {
        SocketAddr::V4(a) => a.ip().to_string(),
        SocketAddr::V6(a) => format!("[{}]", a.ip()),
    }
}

/// The OPTIONS request as it goes on the wire. `local` is where answers come back to.
pub(crate) fn build_options(
    domain: &str,
    transport: SipTransport,
    local: SocketAddr,
    ids: &Ids,
) -> String {
    let me = host_text(&local);
    let port = local.port();
    let param = match transport {
        SipTransport::Udp => "",
        SipTransport::Tcp => ";transport=tcp",
        SipTransport::Tls => ";transport=tls",
    };
    format!(
        "OPTIONS sip:{domain} SIP/2.0\r\n\
         Via: SIP/2.0/{via} {me}:{port};branch={branch};rport\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:probeward@{me}>;tag={tag}\r\n\
         To: <sip:{domain}>\r\n\
         Call-ID: {call_id}@{me}\r\n\
         CSeq: 1 OPTIONS\r\n\
         Contact: <sip:probeward@{me}:{port}{param}>\r\n\
         Accept: application/sdp\r\n\
         User-Agent: Probeward\r\n\
         Content-Length: 0\r\n\r\n",
        via = transport.via(),
        branch = ids.branch,
        tag = ids.tag,
        call_id = ids.call_id,
    )
}

/// Whether `m` answers the request with these identifiers.
fn answers(m: &SipMessage, ids: &Ids) -> bool {
    m.header("call-id")
        .is_some_and(|c| c.starts_with(&ids.call_id))
        && m.header("cseq")
            .is_some_and(|c| c.to_ascii_uppercase().contains("OPTIONS"))
}

fn reply_from(m: SipMessage, started: Instant, peer_chain: Vec<Vec<u8>>) -> SipReply {
    let clean = |s: &str| -> String {
        s.chars()
            .filter(|c| !c.is_control())
            .take(80)
            .collect::<String>()
    };
    SipReply {
        status: m.status,
        reason: clean(&m.reason),
        elapsed: started.elapsed(),
        server: m.header("server").map(clean).filter(|s| !s.is_empty()),
        peer_chain,
    }
}

fn timed_out(req: &SipRequest) -> ProtoError {
    ProtoError::timeout(format!(
        "{} sent no final answer to OPTIONS within {} ms",
        req.server,
        req.timeout.as_millis()
    ))
}

async fn over_udp(req: &SipRequest) -> Result<SipReply, ProtoError> {
    let bind = if req.server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = tokio::net::UdpSocket::bind(bind)
        .await
        .map_err(|e| io_error("open a UDP socket", &e))?;
    sock.connect(req.server)
        .await
        .map_err(|e| io_error(&format!("connect to {}", req.server), &e))?;
    let local = sock
        .local_addr()
        .map_err(|e| io_error("read the local address", &e))?;
    let ids = ids()?;
    let packet = build_options(&req.domain, SipTransport::Udp, local, &ids);
    let started = Instant::now();
    // Timer A of RFC 3261: send again after 500 ms, then 1 s, 2 s and 4 s, so that one lost
    // datagram does not fail the poll.
    let mut resend = Duration::from_millis(500);
    let mut next_send = Duration::ZERO;
    let mut buf = vec![0u8; 8192];
    loop {
        if started.elapsed() >= req.timeout {
            return Err(timed_out(req));
        }
        if started.elapsed() >= next_send {
            sock.send(packet.as_bytes())
                .await
                .map_err(|e| io_error(&format!("send to {}", req.server), &e))?;
            next_send = started.elapsed() + resend;
            resend = (resend * 2).min(Duration::from_secs(4));
        }
        let wake = next_send.min(req.timeout);
        let wait = wake.saturating_sub(started.elapsed());
        match tokio::time::timeout(wait, sock.recv(&mut buf)).await {
            Err(_) => {}
            Ok(Err(e)) => return Err(io_error(&format!("receive from {}", req.server), &e)),
            Ok(Ok(n)) => {
                let mut data = buf[..n].to_vec();
                // Not SIP, or an answer to something else: keep listening.
                if let Ok(Some(m)) = take_message(&mut data)
                    && answers(&m, &ids)
                    && m.status >= 200
                {
                    return Ok(reply_from(m, started, Vec::new()));
                }
            }
        }
    }
}

async fn read_final<S>(
    stream: &mut S,
    ids: &Ids,
    started: Instant,
    req: &SipRequest,
) -> Result<SipMessage, ProtoError>
where
    S: AsyncReadExt + Unpin,
{
    let mut data: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; 8192];
    loop {
        while let Some(m) = take_message(&mut data)? {
            if answers(&m, ids) && m.status >= 200 {
                return Ok(m);
            }
        }
        let wait = req.timeout.saturating_sub(started.elapsed());
        match tokio::time::timeout(wait, stream.read(&mut buf)).await {
            Err(_) => return Err(timed_out(req)),
            Ok(Err(e)) => return Err(io_error(&format!("read from {}", req.server), &e)),
            Ok(Ok(0)) => {
                return Err(ProtoError::protocol(format!(
                    "{} closed the connection without a final answer to OPTIONS",
                    req.server
                )));
            }
            Ok(Ok(n)) => data.extend_from_slice(&buf[..n]),
        }
    }
}

async fn over_stream(req: &SipRequest) -> Result<SipReply, ProtoError> {
    let started = Instant::now();
    let tcp =
        match tokio::time::timeout(req.timeout, tokio::net::TcpStream::connect(req.server)).await {
            Err(_) => return Err(timed_out(req)),
            Ok(Err(e)) => return Err(io_error(&format!("connect to {}", req.server), &e)),
            Ok(Ok(s)) => s,
        };
    let local = tcp
        .local_addr()
        .map_err(|e| io_error("read the local address", &e))?;
    let ids = ids()?;
    let packet = build_options(&req.domain, req.transport, local, &ids);
    if req.transport == SipTransport::Tcp {
        let mut tcp = tcp;
        tcp.write_all(packet.as_bytes())
            .await
            .map_err(|e| io_error(&format!("send to {}", req.server), &e))?;
        let m = read_final(&mut tcp, &ids, started, req).await?;
        return Ok(reply_from(m, started, Vec::new()));
    }
    let slot = ChainSlot::default();
    let config = capturing_config_for(
        req.verify_tls,
        req.tls_fingerprint.as_deref(),
        slot.clone(),
        &[],
        None,
        Vec::new(),
    )
    .map_err(ProtoError::internal)?;
    let name = match &req.server_name {
        Some(n) => ServerName::try_from(n.clone())
            .map_err(|_| ProtoError::config(format!("{n:?} is not a valid server name")))?,
        None => ServerName::IpAddress(req.server.ip().into()),
    };
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let wait = req.timeout.saturating_sub(started.elapsed());
    let mut tls = match tokio::time::timeout(wait, connector.connect(name, tcp)).await {
        Err(_) => return Err(timed_out(req)),
        Ok(Err(e)) => {
            let text = crate::proto::http::error_chain(&e);
            return Err(handshake_error(&text));
        }
        Ok(Ok(s)) => s,
    };
    tls.write_all(packet.as_bytes())
        .await
        .map_err(|e| io_error(&format!("send to {}", req.server), &e))?;
    let m = read_final(&mut tls, &ids, started, req).await?;
    Ok(reply_from(m, started, slot.take()))
}

#[async_trait]
impl SipClient for SystemSip {
    async fn options(&self, req: &SipRequest) -> Result<SipReply, ProtoError> {
        let out = match req.transport {
            SipTransport::Udp => over_udp(req).await,
            SipTransport::Tcp | SipTransport::Tls => over_stream(req).await,
        };
        match out {
            Err(e) if req.transport == SipTransport::Tls => {
                Err(crate::proto::pin::explain_refused_certificate(
                    e,
                    req.tls_fingerprint.is_some(),
                    req.server,
                    req.server_name.as_deref(),
                    req.timeout,
                )
                .await)
            }
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ids() -> Ids {
        Ids {
            branch: "z9hG4bKabc".into(),
            tag: "t1".into(),
            call_id: "cafe".into(),
        }
    }

    fn response(status: &str, extra: &str) -> Vec<u8> {
        format!(
            "SIP/2.0 {status}\r\nVia: SIP/2.0/UDP 192.0.2.5:5060;branch=z9hG4bKabc\r\n\
             i: cafe@192.0.2.5\r\nCSeq: 1 OPTIONS\r\n{extra}\r\n"
        )
        .into_bytes()
    }

    #[test]
    fn the_request_names_the_domain_and_where_to_answer() {
        let local: SocketAddr = "192.0.2.5:40000".parse().expect("address");
        let text = build_options("pbx.example.org", SipTransport::Udp, local, &test_ids());
        assert!(
            text.starts_with("OPTIONS sip:pbx.example.org SIP/2.0\r\n"),
            "{text}"
        );
        assert!(text.contains("Via: SIP/2.0/UDP 192.0.2.5:40000;branch=z9hG4bKabc;rport\r\n"));
        assert!(text.contains("To: <sip:pbx.example.org>\r\n"));
        assert!(text.contains("Call-ID: cafe@192.0.2.5\r\n"));
        assert!(text.contains("CSeq: 1 OPTIONS\r\n"));
        assert!(text.ends_with("Content-Length: 0\r\n\r\n"));
        let v6: SocketAddr = "[2001:db8::5]:40000".parse().expect("address");
        let text = build_options("[2001:db8::1]", SipTransport::Tls, v6, &test_ids());
        assert!(
            text.contains("Via: SIP/2.0/TLS [2001:db8::5]:40000;"),
            "{text}"
        );
        assert!(text.contains(";transport=tls>"));
    }

    #[test]
    fn a_response_is_parsed_and_its_headers_found_under_the_compact_names() {
        let mut data = response("200 OK", "Server: Asterisk PBX 20\r\nContent-Length: 0\r\n");
        let m = take_message(&mut data).expect("parses").expect("complete");
        assert_eq!((m.status, m.reason.as_str()), (200, "OK"));
        assert!(answers(&m, &test_ids()));
        assert_eq!(m.header("server"), Some("Asterisk PBX 20"));
        assert!(data.is_empty());
    }

    #[test]
    fn a_message_waits_for_its_body_and_the_next_one_stays_in_the_buffer() {
        let mut data = response("100 Trying", "Content-Length: 4\r\n");
        data.extend_from_slice(b"12");
        assert_eq!(take_message(&mut data).expect("ok"), None);
        data.extend_from_slice(b"34");
        let first = take_message(&mut data).expect("ok").expect("complete");
        assert_eq!(first.status, 100);
        data.extend_from_slice(&response("200 OK", "Content-Length: 0\r\n"));
        let second = take_message(&mut data).expect("ok").expect("complete");
        assert_eq!(second.status, 200);
    }

    #[test]
    fn answers_to_other_requests_and_junk_are_not_ours() {
        let mut other = response("200 OK", "Content-Length: 0\r\n");
        let text = String::from_utf8(other.clone())
            .expect("text")
            .replace("cafe@", "beef@");
        other = text.into_bytes();
        let m = take_message(&mut other).expect("ok").expect("complete");
        assert!(!answers(&m, &test_ids()));
        let mut junk = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        assert!(take_message(&mut junk).is_err());
        let mut partial = b"SIP/2.0 200 OK\r\nVia: x".to_vec();
        assert_eq!(take_message(&mut partial).expect("ok"), None);
        let mut huge = vec![b'a'; 70_000];
        assert!(take_message(&mut huge).is_err());
    }

    #[test]
    fn folded_header_lines_are_joined() {
        let mut data = response("486 Busy Here", "Server: A\r\n B\r\nContent-Length: 0\r\n");
        let m = take_message(&mut data).expect("ok").expect("complete");
        assert_eq!(m.header("server"), Some("A B"));
    }
}
