//! SMTP, IMAP and POP3 clients, small and written for monitoring: they connect, check what the
//! server says, optionally sign in, and report how long each step took. They are not mail
//! clients. The three protocols are line based, so a general mail library would add far more
//! than these checks use and hide the greeting and the timings the sensors report.
//!
//! The sensors only see the traits here, so their logic is tested with scripted answers; the
//! `System*` implementation is tested against servers started by the tests.

use super::login::Login;
use super::tls::{TlsPolicy, handshake};
use crate::error::{ProtoError, io_error};
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MailProtocol {
    Smtp,
    Imap,
    Pop3,
}

impl MailProtocol {
    pub fn name(self) -> &'static str {
        match self {
            MailProtocol::Smtp => "SMTP",
            MailProtocol::Imap => "IMAP",
            MailProtocol::Pop3 => "POP3",
        }
    }
}

/// How the connection is protected.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TlsMode {
    /// Not at all.
    Plain,
    /// Upgraded after the greeting with STARTTLS (STLS for POP3). Fails if the server does not
    /// offer it, so that a downgrade is noticed.
    StartTls,
    /// TLS from the first byte, as on the dedicated ports.
    Implicit,
}

#[derive(Clone, Debug)]
pub struct MailEndpoint {
    pub addr: SocketAddr,
    pub protocol: MailProtocol,
    pub security: TlsMode,
    pub tls: TlsPolicy,
    /// For the whole operation.
    pub timeout: Duration,
}

#[derive(Clone, Debug)]
pub struct MailCheckRequest {
    pub endpoint: MailEndpoint,
    /// Sign in with this; the connection is only looked at when `None`.
    pub login: Option<Login>,
    /// What to say in EHLO; the local address in brackets when `None`.
    pub helo_name: Option<String>,
    /// IMAP: count the messages of this mailbox (needs a login).
    pub mailbox: Option<String>,
    /// POP3: count the messages (needs a login).
    pub count_messages: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MailCheck {
    /// The server's greeting without its status word, cut to one line.
    pub greeting: String,
    /// Opening the TCP connection.
    pub connect: Duration,
    /// Everything: connecting, TLS, the greeting, signing in and counting.
    pub total: Duration,
    /// The certificates the server presented, leaf first, DER encoded; empty without TLS.
    pub chain: Vec<Vec<u8>>,
    pub tls_protocol: Option<String>,
    pub authenticated: bool,
    pub messages: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct SubmitRequest {
    pub endpoint: MailEndpoint,
    pub login: Option<Login>,
    pub helo_name: Option<String>,
    /// The envelope sender and recipients, bare addresses.
    pub from: String,
    pub to: Vec<String>,
    /// The whole message, headers and body, with any line endings; the client sends it with CRLF.
    pub message: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Receipt {
    /// What the server said when it took the message, for the log line.
    pub reply: String,
    /// From the start of the connection until the server accepted the message.
    pub total: Duration,
}

#[derive(Clone, Debug)]
pub struct MailboxRequest {
    pub endpoint: MailEndpoint,
    pub login: Login,
    /// IMAP only.
    pub mailbox: String,
}

/// A message found in a mailbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoundMessage {
    /// What `delete` takes.
    pub id: String,
    pub subject: String,
}

/// An open mailbox, to look for messages by subject and delete them.
#[async_trait]
pub trait MailSession: Send {
    /// The messages whose subject contains `subject`, newest messages included: the mailbox is
    /// looked at afresh on every call.
    async fn find(&mut self, subject: &str) -> Result<Vec<FoundMessage>, ProtoError>;
    /// Delete messages found by `find`. POP3 applies the deletion when the session ends or is
    /// looked at again, IMAP at once.
    async fn delete(&mut self, ids: &[String]) -> Result<(), ProtoError>;
    /// Sign out. Always call it: it is what makes a POP3 server delete.
    async fn close(self: Box<Self>) -> Result<(), ProtoError>;
}

#[async_trait]
pub trait MailClient: Send + Sync {
    /// Connect, check the greeting and optionally sign in.
    async fn check(&self, req: &MailCheckRequest) -> Result<MailCheck, ProtoError>;
    /// Send one message over SMTP.
    async fn submit(&self, req: &SubmitRequest) -> Result<Receipt, ProtoError>;
    /// Sign in to an IMAP or POP3 mailbox.
    async fn open(&self, req: &MailboxRequest) -> Result<Box<dyn MailSession>, ProtoError>;
}

/// The real client.
#[derive(Clone, Default)]
pub struct SystemMail {
    /// Trust anchors to use instead of the operating system's store, DER encoded. Empty in
    /// production; the live tests set the lab's authority here rather than touching the system.
    pub extra_roots: Vec<Vec<u8>>,
}

impl SystemMail {
    fn endpoint(&self, ep: &MailEndpoint) -> MailEndpoint {
        let mut ep = ep.clone();
        ep.tls.roots.extend(self.extra_roots.iter().cloned());
        ep
    }
}

// The stream -----------------------------------------------------------------------------------

enum Stream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
    /// While a handshake has the connection.
    Gone,
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Stream::Gone => Poll::Ready(Err(std::io::ErrorKind::NotConnected.into())),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            Stream::Gone => Poll::Ready(Err(std::io::ErrorKind::NotConnected.into())),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_flush(cx),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Stream::Gone => Poll::Ready(Err(std::io::ErrorKind::NotConnected.into())),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Stream::Gone => Poll::Ready(Ok(())),
        }
    }
}

/// The longest line read from a server, and the most lines in one reply.
const MAX_LINE: usize = 16 * 1024;
const MAX_LINES: usize = 1000;
/// The most bytes of one IMAP literal read.
const MAX_LITERAL: usize = 64 * 1024;

/// Server text for a message: one line, no control characters, not too long.
fn tidy(text: &str) -> String {
    let one: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = one.trim();
    let cut: String = trimmed.chars().take(160).collect();
    if trimmed.chars().count() > 160 {
        format!("{cut}...")
    } else {
        cut
    }
}

struct Conn {
    io: BufReader<Stream>,
    addr: SocketAddr,
    local: SocketAddr,
    protocol: MailProtocol,
    chain: Vec<Vec<u8>>,
    tls_protocol: Option<String>,
    secure: bool,
}

impl Conn {
    async fn connect(ep: &MailEndpoint) -> Result<(Conn, Duration), ProtoError> {
        let started = Instant::now();
        let tcp = TcpStream::connect(ep.addr)
            .await
            .map_err(|e| io_error(&format!("connect to {}", ep.addr), &e))?;
        let connect = started.elapsed();
        let local = tcp
            .local_addr()
            .map_err(|e| io_error(&format!("connect to {}", ep.addr), &e))?;
        let mut conn = Conn {
            io: BufReader::new(Stream::Plain(tcp)),
            addr: ep.addr,
            local,
            protocol: ep.protocol,
            chain: Vec::new(),
            tls_protocol: None,
            secure: false,
        };
        if ep.security == TlsMode::Implicit {
            conn.upgrade(&ep.tls).await?;
        }
        Ok((conn, connect))
    }

    /// The TLS handshake, on a connection nothing else is waiting to be read from.
    async fn upgrade(&mut self, policy: &TlsPolicy) -> Result<(), ProtoError> {
        if !self.io.buffer().is_empty() {
            // A server that sends more after its STARTTLS answer is trying to have its words
            // taken as part of the protected conversation.
            return Err(ProtoError::protocol(format!(
                "{} sent data before the TLS handshake; refusing to continue",
                self.addr
            )));
        }
        let tcp = match std::mem::replace(self.io.get_mut(), Stream::Gone) {
            Stream::Plain(t) => t,
            other => {
                *self.io.get_mut() = other;
                return Err(ProtoError::internal("the connection already uses TLS"));
            }
        };
        let hs = handshake(tcp, policy, self.addr).await?;
        self.chain = hs.chain;
        self.tls_protocol = hs.protocol;
        self.secure = true;
        *self.io.get_mut() = Stream::Tls(Box::new(hs.stream));
        Ok(())
    }

    fn eof(&self) -> ProtoError {
        ProtoError::protocol(format!(
            "{} closed the {} connection unexpectedly",
            self.addr,
            self.protocol.name()
        ))
    }

    /// One line without its line ending.
    async fn line(&mut self) -> Result<String, ProtoError> {
        let mut buf = Vec::new();
        let n = (&mut self.io)
            .take(MAX_LINE as u64 + 1)
            .read_until(b'\n', &mut buf)
            .await
            .map_err(|e| io_error(&format!("read from {}", self.addr), &e))?;
        if n == 0 {
            return Err(self.eof());
        }
        if buf.last() != Some(&b'\n') {
            return Err(if buf.len() > MAX_LINE {
                ProtoError::protocol(format!("{} sent a line that is far too long", self.addr))
            } else {
                self.eof()
            });
        }
        while matches!(buf.last(), Some(b'\n' | b'\r')) {
            buf.pop();
        }
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }

    async fn send(&mut self, bytes: &[u8]) -> Result<(), ProtoError> {
        let io = self.io.get_mut();
        io.write_all(bytes)
            .await
            .map_err(|e| io_error(&format!("write to {}", self.addr), &e))?;
        io.flush()
            .await
            .map_err(|e| io_error(&format!("write to {}", self.addr), &e))
    }

    async fn send_line(&mut self, text: &str) -> Result<(), ProtoError> {
        let mut bytes = Vec::with_capacity(text.len() + 2);
        bytes.extend_from_slice(text.as_bytes());
        bytes.extend_from_slice(b"\r\n");
        self.send(&bytes).await
    }

    /// `n` bytes, for an IMAP literal.
    async fn bytes(&mut self, n: usize) -> Result<Vec<u8>, ProtoError> {
        let mut buf = vec![0u8; n];
        self.io
            .read_exact(&mut buf)
            .await
            .map_err(|e| io_error(&format!("read from {}", self.addr), &e))?;
        Ok(buf)
    }
}

fn expired<T>(what: &str, addr: SocketAddr, timeout: Duration) -> Result<T, ProtoError> {
    Err(ProtoError::timeout(format!(
        "{what} with {addr} did not finish within {} ms",
        timeout.as_millis()
    )))
}

fn check_login(login: &Login) -> Result<(), ProtoError> {
    if login.is_sendable() {
        Ok(())
    } else {
        Err(ProtoError::config(
            "the login is empty or contains control characters, which a mail protocol cannot carry",
        ))
    }
}

/// `\0user\0password`, the SASL PLAIN message, base64 encoded.
fn sasl_plain(login: &Login) -> String {
    let mut raw = Vec::new();
    raw.push(0);
    raw.extend_from_slice(login.username.as_bytes());
    raw.push(0);
    raw.extend_from_slice(login.password.as_bytes());
    B64.encode(raw)
}

// SMTP -----------------------------------------------------------------------------------------

struct Reply {
    code: u16,
    lines: Vec<String>,
}

impl Reply {
    fn first(&self) -> &str {
        self.lines.first().map_or("", String::as_str)
    }
    fn is(&self, code: u16) -> bool {
        self.code == code
    }
}

async fn smtp_reply(c: &mut Conn) -> Result<Reply, ProtoError> {
    let mut lines = Vec::new();
    loop {
        let line = c.line().await?;
        let (digits, rest) = line.split_at_checked(3).unwrap_or((&line, ""));
        let code = digits.parse::<u16>().ok().filter(|_| digits.len() == 3);
        let (Some(code), sep) = (code, rest.chars().next()) else {
            return Err(ProtoError::protocol(format!(
                "{} sent something that is not an SMTP reply: {}",
                c.addr,
                tidy(&line)
            )));
        };
        let text = rest.get(1..).unwrap_or("").to_owned();
        lines.push(text);
        match sep {
            Some('-') if lines.len() < MAX_LINES => continue,
            Some('-') => {
                return Err(ProtoError::protocol(format!(
                    "{} sent an endless reply",
                    c.addr
                )));
            }
            _ => return Ok(Reply { code, lines }),
        }
    }
}

async fn smtp_cmd(c: &mut Conn, line: &str) -> Result<Reply, ProtoError> {
    c.send_line(line).await?;
    smtp_reply(c).await
}

fn smtp_unexpected(what: &str, r: &Reply) -> ProtoError {
    ProtoError::protocol(format!("SMTP {what}: {} {}", r.code, tidy(r.first())))
}

struct SmtpSession {
    conn: Conn,
    greeting: String,
    connect: Duration,
    started: Instant,
    authenticated: bool,
}

/// The address literal of this end of the connection, which every server accepts as a name.
fn address_literal(local: SocketAddr) -> String {
    match local.ip() {
        std::net::IpAddr::V4(a) => format!("[{a}]"),
        std::net::IpAddr::V6(a) => format!("[IPv6:{a}]"),
    }
}

/// Greeting, EHLO, STARTTLS and sign-in: what every SMTP operation starts with.
async fn smtp_open(
    ep: &MailEndpoint,
    login: Option<&Login>,
    helo: Option<&str>,
) -> Result<SmtpSession, ProtoError> {
    if let Some(l) = login {
        check_login(l)?;
    }
    let started = Instant::now();
    let (mut c, connect) = Conn::connect(ep).await?;
    let greeting = smtp_reply(&mut c).await?;
    if !greeting.is(220) {
        return Err(smtp_unexpected("greeting", &greeting));
    }
    let greeting_text = tidy(greeting.first());
    let name = helo.map_or_else(|| address_literal(c.local), str::to_owned);
    let mut ehlo = smtp_cmd(&mut c, &format!("EHLO {name}")).await?;
    if !ehlo.is(250) {
        // An old server that does not know EHLO.
        ehlo = smtp_cmd(&mut c, &format!("HELO {name}")).await?;
        if !ehlo.is(250) {
            return Err(smtp_unexpected("refused EHLO and HELO", &ehlo));
        }
    }
    if ep.security == TlsMode::StartTls {
        let offered = ehlo
            .lines
            .iter()
            .any(|l| l.trim().eq_ignore_ascii_case("STARTTLS"));
        if !offered {
            return Err(ProtoError::protocol(
                "the server does not offer STARTTLS, so the connection cannot be protected",
            ));
        }
        let r = smtp_cmd(&mut c, "STARTTLS").await?;
        if !r.is(220) {
            return Err(smtp_unexpected("refused STARTTLS", &r));
        }
        c.upgrade(&ep.tls).await?;
        // What was offered before the handshake means nothing after it.
        ehlo = smtp_cmd(&mut c, &format!("EHLO {name}")).await?;
        if !ehlo.is(250) {
            return Err(smtp_unexpected("refused EHLO after STARTTLS", &ehlo));
        }
    }
    let mut authenticated = false;
    if let Some(l) = login {
        smtp_auth(&mut c, &ehlo, l).await?;
        authenticated = true;
    }
    Ok(SmtpSession {
        conn: c,
        greeting: greeting_text,
        connect,
        started,
        authenticated,
    })
}

async fn smtp_auth(c: &mut Conn, ehlo: &Reply, login: &Login) -> Result<(), ProtoError> {
    let mechanisms: Vec<String> = ehlo
        .lines
        .iter()
        .filter_map(|l| {
            let l = l.trim();
            let (word, rest) = l.split_once(char::is_whitespace).unwrap_or((l, ""));
            // Old servers write `AUTH=PLAIN LOGIN` as well.
            (word.eq_ignore_ascii_case("AUTH") || word.to_ascii_uppercase().starts_with("AUTH="))
                .then(|| {
                    let tail = word.get(5..).unwrap_or("");
                    format!("{tail} {rest}").to_ascii_uppercase()
                })
        })
        .collect();
    let offers = |m: &str| {
        mechanisms
            .iter()
            .any(|l| l.split_whitespace().any(|w| w == m))
    };
    let reply = if offers("PLAIN") {
        smtp_cmd(c, &format!("AUTH PLAIN {}", sasl_plain(login))).await?
    } else if offers("LOGIN") {
        let r = smtp_cmd(c, "AUTH LOGIN").await?;
        if !r.is(334) {
            r
        } else {
            let r = smtp_cmd(c, &B64.encode(&login.username)).await?;
            if !r.is(334) {
                r
            } else {
                smtp_cmd(c, &B64.encode(&login.password)).await?
            }
        }
    } else if mechanisms.is_empty() {
        return Err(ProtoError::protocol(
            "the server does not offer authentication on this connection",
        ));
    } else {
        return Err(ProtoError::protocol(
            "the server offers no authentication method this sensor supports (PLAIN, LOGIN)",
        ));
    };
    match reply.code {
        235 => Ok(()),
        534 | 535 | 538 => Err(ProtoError::auth(format!(
            "the server rejected the login: {} {}",
            reply.code,
            tidy(reply.first())
        ))),
        _ => Err(smtp_unexpected("authentication failed", &reply)),
    }
}

async fn smtp_quit(c: &mut Conn) {
    // A server that does not answer QUIT has already told us everything we came for.
    let _ = tokio::time::timeout(Duration::from_millis(500), smtp_cmd(c, "QUIT")).await;
}

async fn smtp_check(req: &MailCheckRequest) -> Result<MailCheck, ProtoError> {
    let mut s = smtp_open(&req.endpoint, req.login.as_ref(), req.helo_name.as_deref()).await?;
    let total = s.started.elapsed();
    smtp_quit(&mut s.conn).await;
    Ok(MailCheck {
        greeting: s.greeting,
        connect: s.connect,
        total,
        chain: s.conn.chain,
        tls_protocol: s.conn.tls_protocol,
        authenticated: s.authenticated,
        messages: None,
    })
}

/// A bare address in an SMTP path: nothing that could end the command or the path.
fn smtp_address(a: &str) -> Result<&str, ProtoError> {
    if a.is_empty()
        || a.chars()
            .any(|c| c.is_control() || matches!(c, '<' | '>' | ' '))
    {
        return Err(ProtoError::config(format!(
            "{a:?} is not an address the sensor can send to or from"
        )));
    }
    Ok(a)
}

/// The message with CRLF line endings and the leading dot of a line doubled, ended by a line
/// with a single dot, as the DATA command wants it.
fn data_block(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(message.len() + 16);
    let mut at_line_start = true;
    let mut prev = 0u8;
    for &b in message {
        match b {
            b'\r' => {}
            b'\n' => {
                out.extend_from_slice(b"\r\n");
                at_line_start = true;
            }
            _ => {
                if at_line_start && b == b'.' {
                    out.push(b'.');
                }
                out.push(b);
                at_line_start = false;
            }
        }
        prev = b;
    }
    if prev != b'\n' && !message.is_empty() {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b".\r\n");
    out
}

async fn smtp_submit(req: &SubmitRequest) -> Result<Receipt, ProtoError> {
    let from = smtp_address(&req.from)?;
    let mut s = smtp_open(&req.endpoint, req.login.as_ref(), req.helo_name.as_deref()).await?;
    let r = smtp_cmd(&mut s.conn, &format!("MAIL FROM:<{from}>")).await?;
    if !r.is(250) {
        return Err(smtp_unexpected("refused the sender", &r));
    }
    for to in &req.to {
        let to = smtp_address(to)?;
        let r = smtp_cmd(&mut s.conn, &format!("RCPT TO:<{to}>")).await?;
        if !matches!(r.code, 250 | 251) {
            return Err(smtp_unexpected(
                "refused the recipient (a relay that requires a login answers 530 or 554)",
                &r,
            ));
        }
    }
    let r = smtp_cmd(&mut s.conn, "DATA").await?;
    if !r.is(354) {
        return Err(smtp_unexpected("refused DATA", &r));
    }
    s.conn.send(&data_block(&req.message)).await?;
    let r = smtp_reply(&mut s.conn).await?;
    if !r.is(250) {
        return Err(smtp_unexpected("did not accept the message", &r));
    }
    let total = s.started.elapsed();
    smtp_quit(&mut s.conn).await;
    Ok(Receipt {
        reply: tidy(r.first()),
        total,
    })
}

// IMAP -----------------------------------------------------------------------------------------

/// What came back from one IMAP command.
struct ImapAnswer {
    /// The untagged responses, with any literal put in place of its `{n}`.
    untagged: Vec<String>,
    ok: bool,
    /// The text after the status word of the tagged line.
    text: String,
}

struct Imap {
    conn: Conn,
    tag: u32,
    capabilities: Vec<String>,
    greeting: String,
    connect: Duration,
    started: Instant,
    authenticated: bool,
}

fn imap_quote(s: &str) -> Result<String, ProtoError> {
    if s.chars().any(|c| c.is_control() || !c.is_ascii()) {
        return Err(ProtoError::config(
            "this IMAP login or mailbox name has characters that cannot be sent without a literal; use ASCII",
        ));
    }
    Ok(format!(
        "\"{}\"",
        s.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

impl Imap {
    fn has(&self, cap: &str) -> bool {
        self.capabilities
            .iter()
            .any(|c| c.eq_ignore_ascii_case(cap))
    }

    /// Read until the tagged answer to `tag`, answering nothing in between. Responses that end
    /// in a literal announcement have the literal read and put in their place.
    async fn answer(&mut self, tag: &str) -> Result<ImapAnswer, ProtoError> {
        let mut untagged = Vec::new();
        loop {
            let mut line = self.conn.line().await?;
            // `{n}` at the end of a line announces n bytes, after which the line goes on.
            while let Some(n) = literal_size(&line) {
                if n > MAX_LITERAL {
                    return Err(ProtoError::protocol(format!(
                        "{} sent a literal of {n} bytes; refusing to read it",
                        self.conn.addr
                    )));
                }
                let cut = line.rfind('{').unwrap_or(line.len());
                line.truncate(cut);
                let data = self.conn.bytes(n).await?;
                line.push_str(&String::from_utf8_lossy(&data));
                let rest = self.conn.line().await?;
                line.push_str(&rest);
            }
            if untagged.len() >= MAX_LINES {
                return Err(ProtoError::protocol(format!(
                    "{} sent an endless answer",
                    self.conn.addr
                )));
            }
            if let Some(rest) = line.strip_prefix(tag).and_then(|r| r.strip_prefix(' ')) {
                let (status, text) = rest.split_once(' ').unwrap_or((rest, ""));
                return Ok(ImapAnswer {
                    untagged,
                    ok: status.eq_ignore_ascii_case("OK"),
                    text: text.to_owned(),
                });
            }
            untagged.push(line);
        }
    }

    async fn cmd(&mut self, text: &str) -> Result<ImapAnswer, ProtoError> {
        self.tag += 1;
        let tag = format!("pw{}", self.tag);
        self.conn.send_line(&format!("{tag} {text}")).await?;
        self.answer(&tag).await
    }

    async fn read_capabilities(&mut self) -> Result<(), ProtoError> {
        let a = self.cmd("CAPABILITY").await?;
        if !a.ok {
            return Err(ProtoError::protocol(format!(
                "IMAP CAPABILITY: {}",
                tidy(&a.text)
            )));
        }
        self.capabilities = a
            .untagged
            .iter()
            .filter_map(|l| l.strip_prefix("* CAPABILITY "))
            .flat_map(|l| l.split_whitespace().map(str::to_owned).collect::<Vec<_>>())
            .collect();
        Ok(())
    }

    async fn login(&mut self, login: &Login) -> Result<(), ProtoError> {
        if self.has("LOGINDISABLED") {
            return Err(ProtoError::protocol(
                "the server does not allow login on this connection (LOGINDISABLED); use starttls or tls",
            ));
        }
        let a = if self.has("AUTH=PLAIN") && self.has("SASL-IR") {
            self.cmd(&format!("AUTHENTICATE PLAIN {}", sasl_plain(login)))
                .await?
        } else {
            let (u, p) = (imap_quote(&login.username)?, imap_quote(&login.password)?);
            self.cmd(&format!("LOGIN {u} {p}")).await?
        };
        if a.ok {
            self.authenticated = true;
            // The server may list what it offers once signed in.
            if let Some(caps) = a
                .text
                .strip_prefix("[CAPABILITY ")
                .and_then(|t| t.split_once(']'))
            {
                self.capabilities = caps.0.split_whitespace().map(str::to_owned).collect();
            }
            Ok(())
        } else {
            Err(ProtoError::auth(format!(
                "the server rejected the login: {}",
                tidy(&a.text)
            )))
        }
    }

    async fn logout(&mut self) {
        let _ = tokio::time::timeout(Duration::from_millis(500), self.cmd("LOGOUT")).await;
    }
}

/// The size in a trailing `{n}` or `{n+}`.
fn literal_size(line: &str) -> Option<usize> {
    let inner = line.strip_suffix('}')?.rsplit_once('{')?.1;
    inner.strip_suffix('+').unwrap_or(inner).parse().ok()
}

async fn imap_open(ep: &MailEndpoint, login: Option<&Login>) -> Result<Imap, ProtoError> {
    if let Some(l) = login {
        check_login(l)?;
    }
    let started = Instant::now();
    let (mut conn, connect) = Conn::connect(ep).await?;
    let greeting = conn.line().await?;
    let Some(rest) = greeting.strip_prefix("* ") else {
        return Err(ProtoError::protocol(format!(
            "{} did not greet like an IMAP server: {}",
            ep.addr,
            tidy(&greeting)
        )));
    };
    let (status, text) = rest.split_once(' ').unwrap_or((rest, ""));
    if !(status.eq_ignore_ascii_case("OK") || status.eq_ignore_ascii_case("PREAUTH")) {
        return Err(ProtoError::protocol(format!(
            "IMAP greeting: {}",
            tidy(rest)
        )));
    }
    let preauth = status.eq_ignore_ascii_case("PREAUTH");
    // The text in square brackets is a response code, not part of the greeting.
    let shown = match text.strip_prefix('[').and_then(|t| t.split_once(']')) {
        Some((_, after)) => after.trim_start().to_owned(),
        None => text.to_owned(),
    };
    let mut imap = Imap {
        conn,
        tag: 0,
        capabilities: Vec::new(),
        greeting: tidy(&shown),
        connect,
        started,
        authenticated: preauth,
    };
    imap.read_capabilities().await?;
    if ep.security == TlsMode::StartTls {
        if !imap.has("STARTTLS") {
            return Err(ProtoError::protocol(
                "the server does not offer STARTTLS, so the connection cannot be protected",
            ));
        }
        let a = imap.cmd("STARTTLS").await?;
        if !a.ok {
            return Err(ProtoError::protocol(format!(
                "IMAP refused STARTTLS: {}",
                tidy(&a.text)
            )));
        }
        imap.conn.upgrade(&ep.tls).await?;
        imap.read_capabilities().await?;
    }
    if let Some(l) = login
        && !imap.authenticated
    {
        imap.login(l).await?;
    }
    Ok(imap)
}

async fn imap_check(req: &MailCheckRequest) -> Result<MailCheck, ProtoError> {
    let mut imap = imap_open(&req.endpoint, req.login.as_ref()).await?;
    let mut messages = None;
    if let Some(mailbox) = &req.mailbox {
        if !imap.authenticated {
            return Err(ProtoError::config(
                "counting messages needs a login; turn on authenticate",
            ));
        }
        let a = imap
            .cmd(&format!("STATUS {} (MESSAGES)", imap_quote(mailbox)?))
            .await?;
        if !a.ok {
            return Err(ProtoError::protocol(format!(
                "IMAP could not look at mailbox {mailbox:?}: {}",
                tidy(&a.text)
            )));
        }
        messages = a.untagged.iter().find_map(|l| {
            let at = l.find("(MESSAGES ")? + "(MESSAGES ".len();
            let digits: String = l[at..].chars().take_while(char::is_ascii_digit).collect();
            digits.parse::<u64>().ok()
        });
        if messages.is_none() {
            return Err(ProtoError::protocol(
                "IMAP STATUS did not say how many messages the mailbox holds",
            ));
        }
    }
    let total = imap.started.elapsed();
    imap.logout().await;
    Ok(MailCheck {
        greeting: imap.greeting.clone(),
        connect: imap.connect,
        total,
        chain: imap.conn.chain,
        tls_protocol: imap.conn.tls_protocol,
        authenticated: imap.authenticated,
        messages,
    })
}

struct ImapSession {
    imap: Imap,
    mailbox: String,
    selected: bool,
}

/// The subject out of a `FETCH` response that carries `HEADER.FIELDS (SUBJECT)`, with folded
/// lines joined.
fn fetched_subject(response: &str) -> Option<String> {
    let lower = response.to_ascii_lowercase();
    let at = lower.find("subject:")? + "subject:".len();
    let mut text = String::new();
    let mut lines = response[at..].split("\r\n");
    text.push_str(lines.next()?.trim());
    for l in lines {
        if l.starts_with([' ', '\t']) {
            text.push(' ');
            text.push_str(l.trim());
        } else {
            break;
        }
    }
    Some(text)
}

fn fetched_uid(response: &str) -> Option<String> {
    let at = response.find("UID ")? + 4;
    let digits: String = response[at..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    (!digits.is_empty()).then_some(digits)
}

/// How many of the newest matches are looked at; a mailbox with more tagged messages than this
/// has far worse problems than the sensor can report.
const MAX_FOUND: usize = 200;

#[async_trait]
impl MailSession for ImapSession {
    async fn find(&mut self, subject: &str) -> Result<Vec<FoundMessage>, ProtoError> {
        if !self.selected {
            let a = self
                .imap
                .cmd(&format!("SELECT {}", imap_quote(&self.mailbox)?))
                .await?;
            if !a.ok {
                return Err(ProtoError::protocol(format!(
                    "IMAP could not open mailbox {:?}: {}",
                    self.mailbox,
                    tidy(&a.text)
                )));
            }
            self.selected = true;
        } else {
            // Lets the server say what arrived since the last look.
            self.imap.cmd("NOOP").await?;
        }
        let a = self
            .imap
            .cmd(&format!("UID SEARCH SUBJECT {}", imap_quote(subject)?))
            .await?;
        if !a.ok {
            return Err(ProtoError::protocol(format!(
                "IMAP SEARCH: {}",
                tidy(&a.text)
            )));
        }
        let mut uids: Vec<String> = a
            .untagged
            .iter()
            .filter_map(|l| l.strip_prefix("* SEARCH"))
            .flat_map(|l| l.split_whitespace().map(str::to_owned).collect::<Vec<_>>())
            .collect();
        if uids.len() > MAX_FOUND {
            uids.drain(..uids.len() - MAX_FOUND);
        }
        if uids.is_empty() {
            return Ok(Vec::new());
        }
        let a = self
            .imap
            .cmd(&format!(
                "UID FETCH {} (BODY.PEEK[HEADER.FIELDS (SUBJECT)])",
                uids.join(",")
            ))
            .await?;
        if !a.ok {
            return Err(ProtoError::protocol(format!(
                "IMAP FETCH: {}",
                tidy(&a.text)
            )));
        }
        Ok(a.untagged
            .iter()
            .filter(|l| l.contains(" FETCH "))
            .filter_map(|l| {
                Some(FoundMessage {
                    id: fetched_uid(l)?,
                    subject: fetched_subject(l)?,
                })
            })
            .collect())
    }

    async fn delete(&mut self, ids: &[String]) -> Result<(), ProtoError> {
        if ids.is_empty() {
            return Ok(());
        }
        if ids
            .iter()
            .any(|i| i.is_empty() || !i.chars().all(|c| c.is_ascii_digit()))
        {
            return Err(ProtoError::internal("a message id that is not a UID"));
        }
        let set = ids.join(",");
        let a = self
            .imap
            .cmd(&format!("UID STORE {set} +FLAGS.SILENT (\\Deleted)"))
            .await?;
        if !a.ok {
            return Err(ProtoError::protocol(format!(
                "IMAP could not mark messages deleted: {}",
                tidy(&a.text)
            )));
        }
        // Only the messages marked here: a plain EXPUNGE would also remove what a person
        // marked in the same mailbox.
        let expunge = if self.imap.has("UIDPLUS") {
            format!("UID EXPUNGE {set}")
        } else {
            "EXPUNGE".to_owned()
        };
        let a = self.imap.cmd(&expunge).await?;
        if !a.ok {
            return Err(ProtoError::protocol(format!(
                "IMAP could not remove deleted messages: {}",
                tidy(&a.text)
            )));
        }
        Ok(())
    }

    async fn close(mut self: Box<Self>) -> Result<(), ProtoError> {
        self.imap.logout().await;
        Ok(())
    }
}

// POP3 -----------------------------------------------------------------------------------------

struct Pop3 {
    conn: Conn,
    greeting: String,
    connect: Duration,
    started: Instant,
    authenticated: bool,
}

/// The text after `+OK`, or the failure for `-ERR` and anything else.
fn pop_status(line: &str, what: &str) -> Result<String, ProtoError> {
    if let Some(rest) = line.strip_prefix("+OK") {
        Ok(rest.trim().to_owned())
    } else {
        let text = line.strip_prefix("-ERR").unwrap_or(line);
        Err(ProtoError::protocol(format!("POP3 {what}: {}", tidy(text))))
    }
}

async fn pop_cmd(c: &mut Conn, line: &str) -> Result<String, ProtoError> {
    c.send_line(line).await?;
    c.line().await
}

/// The lines of a multi-line answer, up to the one that is a single dot, with byte-stuffing
/// removed.
async fn pop_multiline(c: &mut Conn) -> Result<Vec<String>, ProtoError> {
    let mut out = Vec::new();
    loop {
        let line = c.line().await?;
        if line == "." {
            return Ok(out);
        }
        out.push(line.strip_prefix('.').map_or(line.clone(), str::to_owned));
        if out.len() > 100_000 {
            return Err(ProtoError::protocol(format!(
                "{} sent an endless answer",
                c.addr
            )));
        }
    }
}

async fn pop_open(ep: &MailEndpoint, login: Option<&Login>) -> Result<Pop3, ProtoError> {
    if let Some(l) = login {
        check_login(l)?;
    }
    let started = Instant::now();
    let (mut conn, connect) = Conn::connect(ep).await?;
    let line = conn.line().await?;
    let greeting = tidy(&pop_status(&line, "greeting")?);
    if ep.security == TlsMode::StartTls {
        conn.send_line("CAPA").await?;
        let first = conn.line().await?;
        pop_status(&first, "CAPA")?;
        let caps = pop_multiline(&mut conn).await?;
        if !caps.iter().any(|l| l.trim().eq_ignore_ascii_case("STLS")) {
            return Err(ProtoError::protocol(
                "the server does not offer STLS, so the connection cannot be protected",
            ));
        }
        let r = pop_cmd(&mut conn, "STLS").await?;
        pop_status(&r, "refused STLS")?;
        conn.upgrade(&ep.tls).await?;
    }
    let mut authenticated = false;
    if let Some(l) = login {
        let r = pop_cmd(&mut conn, &format!("USER {}", l.username)).await?;
        if r.starts_with("+OK") {
            let r = pop_cmd(&mut conn, &format!("PASS {}", l.password)).await?;
            if !r.starts_with("+OK") {
                return Err(ProtoError::auth(format!(
                    "the server rejected the login: {}",
                    tidy(r.strip_prefix("-ERR").unwrap_or(&r))
                )));
            }
            authenticated = true;
        } else {
            return Err(ProtoError::auth(format!(
                "the server rejected the user name: {}",
                tidy(r.strip_prefix("-ERR").unwrap_or(&r))
            )));
        }
    }
    Ok(Pop3 {
        conn,
        greeting,
        connect,
        started,
        authenticated,
    })
}

async fn pop_quit(c: &mut Conn) {
    let _ = tokio::time::timeout(Duration::from_millis(500), pop_cmd(c, "QUIT")).await;
}

async fn pop_check(req: &MailCheckRequest) -> Result<MailCheck, ProtoError> {
    let mut p = pop_open(&req.endpoint, req.login.as_ref()).await?;
    let mut messages = None;
    if req.count_messages {
        if !p.authenticated {
            return Err(ProtoError::config(
                "counting messages needs a login; turn on authenticate",
            ));
        }
        let r = pop_cmd(&mut p.conn, "STAT").await?;
        let text = pop_status(&r, "STAT")?;
        messages = text
            .split_whitespace()
            .next()
            .and_then(|n| n.parse::<u64>().ok());
        if messages.is_none() {
            return Err(ProtoError::protocol(
                "POP3 STAT did not say how many messages the mailbox holds",
            ));
        }
    }
    let total = p.started.elapsed();
    pop_quit(&mut p.conn).await;
    Ok(MailCheck {
        greeting: p.greeting,
        connect: p.connect,
        total,
        chain: p.conn.chain,
        tls_protocol: p.conn.tls_protocol,
        authenticated: p.authenticated,
        messages,
    })
}

struct Pop3Session {
    endpoint: MailEndpoint,
    login: Login,
    conn: Option<Pop3>,
}

impl Pop3Session {
    /// A POP3 mailbox is a snapshot taken at sign-in, so looking again means signing in again.
    /// Signing out first is what applies any deletion made since.
    async fn fresh(&mut self) -> Result<&mut Pop3, ProtoError> {
        if let Some(mut old) = self.conn.take() {
            pop_quit(&mut old.conn).await;
        }
        let p = pop_open(&self.endpoint, Some(&self.login)).await?;
        Ok(self.conn.insert(p))
    }
}

/// How many of the newest messages `find` reads the headers of.
const POP_LOOK_AT: u64 = 100;

#[async_trait]
impl MailSession for Pop3Session {
    async fn find(&mut self, subject: &str) -> Result<Vec<FoundMessage>, ProtoError> {
        let wanted = subject.to_ascii_lowercase();
        let p = self.fresh().await?;
        let r = pop_cmd(&mut p.conn, "STAT").await?;
        let count = pop_status(&r, "STAT")?
            .split_whitespace()
            .next()
            .and_then(|n| n.parse::<u64>().ok())
            .ok_or_else(|| ProtoError::protocol("POP3 STAT did not say how many messages"))?;
        let mut found = Vec::new();
        for n in (count.saturating_sub(POP_LOOK_AT) + 1)..=count {
            let r = pop_cmd(&mut p.conn, &format!("TOP {n} 0")).await?;
            pop_status(&r, "TOP")?;
            let headers = pop_multiline(&mut p.conn).await?.join("\r\n");
            if let Some(s) = fetched_subject(&format!("{headers}\r\n"))
                && s.to_ascii_lowercase().contains(&wanted)
            {
                found.push(FoundMessage {
                    id: n.to_string(),
                    subject: s,
                });
            }
        }
        Ok(found)
    }

    async fn delete(&mut self, ids: &[String]) -> Result<(), ProtoError> {
        let Some(p) = self.conn.as_mut() else {
            return Err(ProtoError::internal("no POP3 session to delete in"));
        };
        for id in ids {
            if id.is_empty() || !id.chars().all(|c| c.is_ascii_digit()) {
                return Err(ProtoError::internal("a message id that is not a number"));
            }
            let r = pop_cmd(&mut p.conn, &format!("DELE {id}")).await?;
            pop_status(&r, "DELE")?;
        }
        Ok(())
    }

    async fn close(mut self: Box<Self>) -> Result<(), ProtoError> {
        if let Some(mut p) = self.conn.take() {
            // The answer to QUIT says whether the deletions were applied.
            let r = tokio::time::timeout(Duration::from_secs(5), pop_cmd(&mut p.conn, "QUIT"))
                .await
                .map_err(|_| ProtoError::timeout("POP3 QUIT was not answered"))??;
            pop_status(&r, "QUIT")?;
        }
        Ok(())
    }
}

// The client -----------------------------------------------------------------------------------

#[async_trait]
impl MailClient for SystemMail {
    async fn check(&self, req: &MailCheckRequest) -> Result<MailCheck, ProtoError> {
        let mut req = req.clone();
        req.endpoint = self.endpoint(&req.endpoint);
        let (req, ep) = (&req, &req.endpoint);
        let run = async {
            match ep.protocol {
                MailProtocol::Smtp => smtp_check(req).await,
                MailProtocol::Imap => imap_check(req).await,
                MailProtocol::Pop3 => pop_check(req).await,
            }
        };
        match tokio::time::timeout(ep.timeout, run).await {
            Ok(r) => r,
            Err(_) => expired(ep.protocol.name(), ep.addr, ep.timeout),
        }
    }

    async fn submit(&self, req: &SubmitRequest) -> Result<Receipt, ProtoError> {
        let mut req = req.clone();
        req.endpoint = self.endpoint(&req.endpoint);
        let (req, ep) = (&req, &req.endpoint);
        match tokio::time::timeout(ep.timeout, smtp_submit(req)).await {
            Ok(r) => r,
            Err(_) => expired("sending mail", ep.addr, ep.timeout),
        }
    }

    async fn open(&self, req: &MailboxRequest) -> Result<Box<dyn MailSession>, ProtoError> {
        let mut req = req.clone();
        req.endpoint = self.endpoint(&req.endpoint);
        let (req, ep) = (&req, &req.endpoint);
        let run = async {
            match ep.protocol {
                MailProtocol::Imap => {
                    let imap = imap_open(ep, Some(&req.login)).await?;
                    Ok(Box::new(ImapSession {
                        imap,
                        mailbox: req.mailbox.clone(),
                        selected: false,
                    }) as Box<dyn MailSession>)
                }
                MailProtocol::Pop3 => {
                    let mut s = Pop3Session {
                        endpoint: req.endpoint.clone(),
                        login: req.login.clone(),
                        conn: None,
                    };
                    // Sign in now, so a wrong password is reported here.
                    s.fresh().await?;
                    Ok(Box::new(s) as Box<dyn MailSession>)
                }
                MailProtocol::Smtp => Err(ProtoError::config("SMTP has no mailbox to open")),
            }
        };
        match tokio::time::timeout(ep.timeout, run).await {
            Ok(r) => r,
            Err(_) => expired(ep.protocol.name(), ep.addr, ep.timeout),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_data_block_doubles_leading_dots_and_ends_with_a_dot() {
        assert_eq!(
            data_block(b"Subject: x\n\n.hidden\nplain"),
            b"Subject: x\r\n\r\n..hidden\r\nplain\r\n.\r\n"
        );
        assert_eq!(data_block(b"a\r\n"), b"a\r\n.\r\n");
        assert_eq!(data_block(b""), b".\r\n");
    }

    #[test]
    fn a_literal_announcement_is_read_from_the_end_of_a_line() {
        assert_eq!(literal_size("* 1 FETCH (BODY[HEADER] {42}"), Some(42));
        assert_eq!(literal_size("a {7+}"), Some(7));
        assert_eq!(literal_size("* OK {not a size}"), None);
        assert_eq!(literal_size("* OK done"), None);
    }

    #[test]
    fn subjects_are_read_from_fetch_responses_with_folding() {
        let r = "* 3 FETCH (UID 17 BODY[HEADER.FIELDS (SUBJECT)] Subject: probeward-rt-1\r\n continued\r\n\r\n)";
        assert_eq!(fetched_uid(r).as_deref(), Some("17"));
        assert_eq!(
            fetched_subject(r).as_deref(),
            Some("probeward-rt-1 continued")
        );
        assert_eq!(fetched_subject("* 3 FETCH (UID 1)"), None);
    }

    #[test]
    fn quoting_escapes_and_refuses_what_a_quoted_string_cannot_carry() {
        assert_eq!(imap_quote(r#"a"b\c"#).as_deref().ok(), Some(r#""a\"b\\c""#));
        assert!(imap_quote("a\r\nb").is_err());
        assert!(imap_quote("caf\u{e9}").is_err());
    }

    #[test]
    fn sasl_plain_is_nul_user_nul_password() {
        let l = Login {
            username: "u".into(),
            password: "p".into(),
        };
        assert_eq!(B64.decode(sasl_plain(&l)).ok(), Some(b"\0u\0p".to_vec()));
    }

    #[test]
    fn server_text_is_tidied_for_messages() {
        assert_eq!(tidy(" 250 ok\r\x07 "), "250 ok");
        assert!(tidy(&"x".repeat(500)).len() < 200);
    }
}
