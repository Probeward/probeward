//! Microsoft SQL Server, over TDS 7.4.
//!
//! The sensor needs a login (a SQL login, or Windows authentication over NTLM), one batch and
//! the first result set, read as text. The pieces that make that safe are here: TLS inside the
//! protocol's own framing with the product's certificate rules, a transaction that is always
//! rolled back, `XACT_ABORT` and a lock timeout, and a reader that decodes a row only as far as
//! it needs to count it.
//!
//! Not spoken: Kerberos, Azure Active Directory tokens, MARS, named instances (the SQL Server
//! Browser service), `text`, `ntext`, `image`, `sql_variant` and CLR types in a result.

use super::{
    DbRequest, DbResult, Login, MAX_VALUE_CHARS, TlsMode, clean, error_chain, shown, tcp_connect,
    tls_connector, tls_error, tls_name, too_many_rows,
};
use crate::error::{ProtoError, io_error};
use crate::proto::winrm::ntlm;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const PRELOGIN: u8 = 0x12;
const BATCH: u8 = 0x01;
const LOGIN7: u8 = 0x10;
const SSPI_MESSAGE: u8 = 0x11;
const REPLY: u8 = 0x04;
const EOM: u8 = 0x01;
const HEADER: usize = 8;
const PACKET_SIZE: usize = 4096;

const ENCRYPT_OFF: u8 = 0;
const ENCRYPT_ON: u8 = 1;
const ENCRYPT_NOT_SUP: u8 = 2;
const ENCRYPT_REQ: u8 = 3;

/// The longest value kept for any one column of the first row, in bytes read from the wire.
const MAX_VALUE_BYTES: usize = 4 * MAX_VALUE_CHARS;

// --- framing -------------------------------------------------------------------------------

/// TLS records that travel inside TDS packets while the handshake runs, as the protocol
/// wants them, and bare afterwards.
struct Wrapped {
    tcp: tokio::net::TcpStream,
    handshaking: Arc<AtomicBool>,
    header: [u8; HEADER],
    header_len: usize,
    left: usize,
    /// TLS bytes the handshake has produced and not yet put in a packet.
    gathered: Vec<u8>,
    out: Vec<u8>,
    out_at: usize,
    packet_id: u8,
}

impl Wrapped {
    fn new(tcp: tokio::net::TcpStream, handshaking: Arc<AtomicBool>) -> Self {
        Wrapped {
            tcp,
            handshaking,
            header: [0; HEADER],
            header_len: 0,
            left: 0,
            gathered: Vec::new(),
            out: Vec::new(),
            out_at: 0,
            packet_id: 1,
        }
    }

    /// Put what the handshake has produced since the last flight into packets. A flight is one
    /// TDS message: the server does not take a change-cipher-spec and the finished message in
    /// separate packets.
    fn seal(&mut self) {
        let room = usize::from(u16::MAX) - HEADER;
        let gathered = std::mem::take(&mut self.gathered);
        let chunks: Vec<&[u8]> = gathered.chunks(room).collect();
        for (i, chunk) in chunks.iter().enumerate() {
            self.out.push(PRELOGIN);
            self.out.push(if i + 1 == chunks.len() { EOM } else { 0 });
            self.out
                .extend_from_slice(&((chunk.len() + HEADER) as u16).to_be_bytes());
            self.out.extend_from_slice(&[0, 0, self.packet_id, 0]);
            self.packet_id = self.packet_id.wrapping_add(1);
            self.out.extend_from_slice(chunk);
        }
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        while self.out_at < self.out.len() {
            let n = ready!(Pin::new(&mut self.tcp).poll_write(cx, &self.out[self.out_at..]))?;
            if n == 0 {
                return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
            }
            self.out_at += n;
        }
        self.out.clear();
        self.out_at = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for Wrapped {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let me = &mut *self;
        if !me.handshaking.load(Ordering::Acquire) {
            return Pin::new(&mut me.tcp).poll_read(cx, buf);
        }
        // The client's last flight must be out before it can expect an answer to it.
        me.seal();
        if let Poll::Ready(Err(e)) = me.drain(cx) {
            return Poll::Ready(Err(e));
        }
        while me.left == 0 {
            while me.header_len < HEADER {
                let mut rb = ReadBuf::new(&mut me.header[me.header_len..]);
                ready!(Pin::new(&mut me.tcp).poll_read(cx, &mut rb))?;
                let n = rb.filled().len();
                if n == 0 {
                    return Poll::Ready(Ok(()));
                }
                me.header_len += n;
            }
            me.header_len = 0;
            let total = usize::from(u16::from_be_bytes([me.header[2], me.header[3]]));
            me.left = total.saturating_sub(HEADER);
        }
        let want = buf.remaining().min(me.left);
        let mut limited = ReadBuf::new(buf.initialize_unfilled_to(want));
        ready!(Pin::new(&mut me.tcp).poll_read(cx, &mut limited))?;
        let n = limited.filled().len();
        buf.advance(n);
        me.left -= n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Wrapped {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let me = &mut *self;
        if !me.handshaking.load(Ordering::Acquire) {
            return Pin::new(&mut me.tcp).poll_write(cx, data);
        }
        me.gathered.extend_from_slice(data);
        Poll::Ready(Ok(data.len()))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let me = &mut *self;
        me.seal();
        ready!(me.drain(cx))?;
        Pin::new(&mut me.tcp).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

/// The connection: bare, or inside TLS.
enum Link {
    Plain(tokio::net::TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<Wrapped>>),
}

impl AsyncRead for Link {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Link::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Link::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Link {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Link::Plain(s) => Pin::new(s).poll_write(cx, data),
            Link::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, data),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Link::Plain(s) => Pin::new(s).poll_flush(cx),
            Link::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Link::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Link::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Send one message, split into packets of the agreed size.
async fn send<S: AsyncWrite + Unpin + ?Sized>(
    s: &mut S,
    kind: u8,
    payload: &[u8],
    packet_size: usize,
) -> Result<(), ProtoError> {
    let room = packet_size.saturating_sub(HEADER).max(512);
    let chunks: Vec<&[u8]> = if payload.is_empty() {
        vec![payload]
    } else {
        payload.chunks(room).collect()
    };
    let last = chunks.len() - 1;
    let mut out = Vec::with_capacity(payload.len() + HEADER * chunks.len());
    for (i, chunk) in chunks.iter().enumerate() {
        out.push(kind);
        out.push(if i == last { EOM } else { 0 });
        out.extend_from_slice(&((chunk.len() + HEADER) as u16).to_be_bytes());
        out.extend_from_slice(&[0, 0, (i as u8).wrapping_add(1), 0]);
        out.extend_from_slice(chunk);
    }
    s.write_all(&out)
        .await
        .map_err(|e| io_error("write to the server", &e))?;
    s.flush()
        .await
        .map_err(|e| io_error("write to the server", &e))
}

/// A message being read, packet by packet, as the parser asks for bytes.
struct Rd<'a, S: AsyncRead + Unpin + ?Sized> {
    s: &'a mut S,
    buf: Vec<u8>,
    pos: usize,
    eom: bool,
}

impl<'a, S: AsyncRead + Unpin + ?Sized> Rd<'a, S> {
    fn new(s: &'a mut S) -> Self {
        Rd {
            s,
            buf: Vec::new(),
            pos: 0,
            eom: false,
        }
    }

    async fn packet(&mut self) -> Result<(), ProtoError> {
        let mut h = [0u8; HEADER];
        self.s
            .read_exact(&mut h)
            .await
            .map_err(|e| io_error("read from the server", &e))?;
        let len = usize::from(u16::from_be_bytes([h[2], h[3]]));
        if len < HEADER {
            return Err(ProtoError::protocol(
                "the server sent a packet shorter than its own header",
            ));
        }
        if h[0] != REPLY {
            return Err(ProtoError::protocol(format!(
                "the server sent a packet of type {:#04x} where a reply was expected",
                h[0]
            )));
        }
        if self.pos > 0 && self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        let at = self.buf.len();
        self.buf.resize(at + len - HEADER, 0);
        self.s
            .read_exact(&mut self.buf[at..])
            .await
            .map_err(|e| io_error("read from the server", &e))?;
        self.eom = h[1] & EOM != 0;
        Ok(())
    }

    async fn need(&mut self, n: usize) -> Result<(), ProtoError> {
        while self.buf.len() - self.pos < n {
            if self.eom {
                return Err(ProtoError::protocol(
                    "the server's reply ended in the middle of a value",
                ));
            }
            self.packet().await?;
        }
        Ok(())
    }

    /// True when the message has no more bytes.
    async fn at_end(&mut self) -> Result<bool, ProtoError> {
        if self.pos < self.buf.len() {
            return Ok(false);
        }
        if self.eom {
            return Ok(true);
        }
        self.packet().await?;
        Ok(self.pos >= self.buf.len() && self.eom)
    }

    async fn bytes(&mut self, n: usize) -> Result<&[u8], ProtoError> {
        self.need(n).await?;
        let r = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(r)
    }
    async fn skip(&mut self, mut n: usize) -> Result<(), ProtoError> {
        while n > 0 {
            let step = n.min(32 * 1024);
            self.bytes(step).await?;
            n -= step;
        }
        Ok(())
    }
    async fn u8(&mut self) -> Result<u8, ProtoError> {
        Ok(self.bytes(1).await?[0])
    }
    async fn u16(&mut self) -> Result<u16, ProtoError> {
        let b = self.bytes(2).await?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    async fn u32(&mut self) -> Result<u32, ProtoError> {
        let b = self.bytes(4).await?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    async fn u64(&mut self) -> Result<u64, ProtoError> {
        let b = self.bytes(8).await?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }
    /// A string with a one-byte length in characters.
    async fn b_varchar(&mut self) -> Result<String, ProtoError> {
        let n = usize::from(self.u8().await?);
        Ok(utf16(self.bytes(n * 2).await?))
    }
    /// A string with a two-byte length in characters.
    async fn us_varchar(&mut self) -> Result<String, ProtoError> {
        let n = usize::from(self.u16().await?);
        Ok(utf16(self.bytes(n * 2).await?))
    }
}

fn utf16(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_le_bytes(*p))
        .collect();
    String::from_utf16_lossy(&units)
}

fn to_utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

// --- prelogin and login ---------------------------------------------------------------------

fn prelogin(encryption: u8) -> Vec<u8> {
    // (token, data) in the order the specification lists them.
    let options: [(u8, Vec<u8>); 5] = [
        (0, vec![0x0E, 0, 0, 0, 0, 0]),
        (1, vec![encryption]),
        (2, vec![0]),
        (3, vec![0; 4]),
        (4, vec![0]),
    ];
    let table = options.len() * 5 + 1;
    let mut head = Vec::new();
    let mut data = Vec::new();
    for (token, d) in &options {
        head.push(*token);
        head.extend_from_slice(&((table + data.len()) as u16).to_be_bytes());
        head.extend_from_slice(&(d.len() as u16).to_be_bytes());
        data.extend_from_slice(d);
    }
    head.push(0xFF);
    head.extend_from_slice(&data);
    head
}

/// The encryption the server chose, from its prelogin reply.
fn server_encryption(reply: &[u8]) -> Result<u8, ProtoError> {
    let bad = || ProtoError::protocol("the server's answer to the prelogin is not valid");
    let mut at = 0;
    loop {
        let token = *reply.get(at).ok_or_else(bad)?;
        if token == 0xFF {
            return Err(ProtoError::protocol(
                "the server's prelogin answer does not say whether it encrypts",
            ));
        }
        let h = reply.get(at + 1..at + 5).ok_or_else(bad)?;
        let offset = usize::from(u16::from_be_bytes([h[0], h[1]]));
        let len = usize::from(u16::from_be_bytes([h[2], h[3]]));
        if token == 1 {
            return reply
                .get(offset..offset + len)
                .and_then(|d| d.first().copied())
                .ok_or_else(bad);
        }
        at += 5;
    }
}

struct Credentials<'a> {
    host: &'a str,
    user: &'a str,
    password: &'a str,
    database: Option<&'a str>,
    /// An NTLM NEGOTIATE message for Windows authentication.
    sspi: Option<&'a [u8]>,
}

fn login7(c: &Credentials<'_>) -> Vec<u8> {
    fn obfuscate(password: &str) -> Vec<u8> {
        to_utf16(password)
            .into_iter()
            .map(|b| b.rotate_right(4) ^ 0xA5)
            .collect()
    }
    // Offsets are in the order of the fields; each pair is (offset, length in characters).
    let fixed = 36 + 9 * 4 + 6 + 4 + 4 + 4 + 4;
    let strings: [(Vec<u8>, usize); 9] = {
        let s = |t: &str| (to_utf16(t), t.encode_utf16().count());
        let (user, password) = if c.sspi.is_some() {
            ((Vec::new(), 0), (Vec::new(), 0))
        } else {
            (
                s(c.user),
                (obfuscate(c.password), c.password.encode_utf16().count()),
            )
        };
        [
            s("probeward"),
            user,
            password,
            s("probeward"),
            s(c.host),
            (Vec::new(), 0),
            s("probeward"),
            (Vec::new(), 0),
            s(c.database.unwrap_or("")),
        ]
    };
    let sspi = c.sspi.unwrap_or_default();
    let mut table = Vec::new();
    let mut data = Vec::new();
    for (bytes, chars) in &strings {
        table.extend_from_slice(&((fixed + data.len()) as u16).to_le_bytes());
        table.extend_from_slice(&(*chars as u16).to_le_bytes());
        data.extend_from_slice(bytes);
    }
    let sspi_at = fixed + data.len();
    data.extend_from_slice(sspi);
    let total = fixed + data.len();

    let mut m = Vec::with_capacity(total);
    m.extend_from_slice(&(total as u32).to_le_bytes());
    m.extend_from_slice(&0x7400_0004u32.to_le_bytes()); // TDS 7.4
    m.extend_from_slice(&(PACKET_SIZE as u32).to_le_bytes());
    m.extend_from_slice(&0u32.to_le_bytes()); // client program version
    m.extend_from_slice(&std::process::id().to_le_bytes());
    m.extend_from_slice(&0u32.to_le_bytes()); // connection id
    m.push(0xE0); // USE_DB_NOTIFY, INIT_DB_FATAL, SET_LANG_ON
    m.push(0x03 | if c.sspi.is_some() { 0x80 } else { 0 }); // ODBC, INIT_LANG_FATAL, integrated
    m.push(0); // type flags
    m.push(0); // option flags 3
    m.extend_from_slice(&0u32.to_le_bytes()); // time zone
    m.extend_from_slice(&0x0409u32.to_le_bytes()); // collation of the client: English
    m.extend_from_slice(&table);
    m.extend_from_slice(&[0; 6]); // client id
    m.extend_from_slice(&(sspi_at as u16).to_le_bytes());
    m.extend_from_slice(&(sspi.len().min(0xFFFF) as u16).to_le_bytes());
    m.extend_from_slice(&[0; 4]); // attached database file
    m.extend_from_slice(&[0; 4]); // change password
    m.extend_from_slice(&(sspi.len() as u32).to_le_bytes());
    debug_assert_eq!(m.len(), fixed);
    m.extend_from_slice(&data);
    m
}

// --- tokens ---------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ServerMessage {
    number: u32,
    text: String,
}

#[derive(Default)]
struct Seen {
    errors: Vec<ServerMessage>,
    server: Option<String>,
    logged_in: bool,
    sspi: Option<Vec<u8>>,
    packet_size: Option<usize>,
}

async fn read_error<S: AsyncRead + Unpin + ?Sized>(
    rd: &mut Rd<'_, S>,
) -> Result<ServerMessage, ProtoError> {
    let _len = rd.u16().await?;
    let number = rd.u32().await?;
    rd.skip(2).await?; // state, class
    let text = shown(&rd.us_varchar().await?);
    rd.b_varchar().await?; // server
    rd.b_varchar().await?; // procedure
    rd.skip(4).await?; // line
    Ok(ServerMessage { number, text })
}

/// Read a token that is not a result and record what matters. `Ok(false)` when `token` is
/// not one of these.
async fn common_token<S: AsyncRead + Unpin + ?Sized>(
    rd: &mut Rd<'_, S>,
    token: u8,
    seen: &mut Seen,
) -> Result<bool, ProtoError> {
    match token {
        // INFO: informational messages ("changed database context") are not needed.
        0xAB => {
            let n = usize::from(rd.u16().await?);
            rd.skip(n).await?;
        }
        0xAA => {
            let e = read_error(rd).await?;
            seen.errors.push(e);
        }
        0xAD => {
            let n = usize::from(rd.u16().await?);
            let body = rd.bytes(n).await?.to_vec();
            seen.logged_in = true;
            // interface, TDS version, program name (B_VARCHAR), version
            if let Some(&chars) = body.get(5) {
                let name = utf16(body.get(6..6 + usize::from(chars) * 2).unwrap_or_default());
                let at = 6 + usize::from(chars) * 2;
                if let Some(v) = body.get(at..at + 4) {
                    seen.server = Some(format!(
                        "{} {}.{}.{}",
                        shown(&name),
                        v[0],
                        v[1],
                        u16::from_be_bytes([v[2], v[3]])
                    ));
                }
            }
        }
        0xE3 => {
            let n = usize::from(rd.u16().await?);
            let body = rd.bytes(n).await?.to_vec();
            // Type 4 is the packet size the server settled on.
            if body.first() == Some(&4)
                && let Some(&chars) = body.get(1)
                && let Ok(size) = utf16(body.get(2..2 + usize::from(chars) * 2).unwrap_or_default())
                    .parse::<usize>()
            {
                seen.packet_size = Some(size.clamp(512, 32767));
            }
        }
        0xED => {
            let n = usize::from(rd.u16().await?);
            seen.sspi = Some(rd.bytes(n).await?.to_vec());
        }
        0xAE => loop {
            // FEATUREEXTACK: id, then a length and data, until 0xFF.
            let id = rd.u8().await?;
            if id == 0xFF {
                break;
            }
            let n = rd.u32().await? as usize;
            rd.skip(n).await?;
        },
        // ORDER, TABNAME, COLINFO: a two-byte length and a body.
        0xA9 | 0xA4 | 0xA5 => {
            let n = usize::from(rd.u16().await?);
            rd.skip(n).await?;
        }
        // SESSIONSTATE, FEDAUTHINFO: a four-byte length.
        0xE4 | 0xEE => {
            let n = rd.u32().await? as usize;
            rd.skip(n).await?;
        }
        // RETURNSTATUS
        0x79 => rd.skip(4).await?,
        _ => return Ok(false),
    }
    Ok(true)
}

/// DONE, DONEPROC and DONEINPROC: status, current command, row count. Returns true when the
/// batch is finished.
async fn done<S: AsyncRead + Unpin + ?Sized>(rd: &mut Rd<'_, S>) -> Result<bool, ProtoError> {
    let status = rd.u16().await?;
    rd.skip(2 + 8).await?;
    Ok(status & 0x0001 == 0)
}

async fn read_login_reply<S: AsyncRead + Unpin + ?Sized>(
    s: &mut S,
    seen: &mut Seen,
) -> Result<(), ProtoError> {
    let mut rd = Rd::new(s);
    while !rd.at_end().await? {
        let token = rd.u8().await?;
        if common_token(&mut rd, token, seen).await? {
            continue;
        }
        match token {
            0xFD..=0xFF => {
                if done(&mut rd).await? {
                    break;
                }
            }
            other => {
                return Err(ProtoError::protocol(format!(
                    "the server's login reply has a token {other:#04x} the sensor does not know"
                )));
            }
        }
    }
    Ok(())
}

// --- values ---------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq)]
enum Ty {
    Null,
    Int1,
    Bit,
    Int2,
    Int4,
    Int8,
    Float4,
    Float8,
    Money8,
    Money4,
    DateTime8,
    DateTime4,
    IntN,
    BitN,
    FloatN,
    MoneyN,
    DateTimeN,
    Guid,
    Decimal {
        scale: u8,
    },
    Date,
    Time {
        scale: u8,
    },
    DateTime2 {
        scale: u8,
    },
    DateTimeOffset {
        scale: u8,
    },
    Binary {
        plp: bool,
    },
    Text {
        plp: bool,
        wide: bool,
    },
    Xml,
    /// `text`, `ntext` and `image`: not spoken.
    LegacyLob,
    Variant,
}

struct Column {
    name: String,
    ty: Ty,
}

async fn read_type<S: AsyncRead + Unpin + ?Sized>(rd: &mut Rd<'_, S>) -> Result<Ty, ProtoError> {
    let code = rd.u8().await?;
    Ok(match code {
        0x1F => Ty::Null,
        0x30 => Ty::Int1,
        0x32 => Ty::Bit,
        0x34 => Ty::Int2,
        0x38 => Ty::Int4,
        0x7F => Ty::Int8,
        0x3B => Ty::Float4,
        0x3E => Ty::Float8,
        0x3C => Ty::Money8,
        0x7A => Ty::Money4,
        0x3D => Ty::DateTime8,
        0x3A => Ty::DateTime4,
        0x26 => {
            rd.skip(1).await?;
            Ty::IntN
        }
        0x68 => {
            rd.skip(1).await?;
            Ty::BitN
        }
        0x6D => {
            rd.skip(1).await?;
            Ty::FloatN
        }
        0x6E => {
            rd.skip(1).await?;
            Ty::MoneyN
        }
        0x6F => {
            rd.skip(1).await?;
            Ty::DateTimeN
        }
        0x24 => {
            rd.skip(1).await?;
            Ty::Guid
        }
        0x6A | 0x6C => {
            rd.skip(2).await?; // maximum length, precision
            Ty::Decimal {
                scale: rd.u8().await?,
            }
        }
        0x28 => Ty::Date,
        0x29 => Ty::Time {
            scale: rd.u8().await?,
        },
        0x2A => Ty::DateTime2 {
            scale: rd.u8().await?,
        },
        0x2B => Ty::DateTimeOffset {
            scale: rd.u8().await?,
        },
        0xA5 | 0xAD => Ty::Binary {
            plp: rd.u16().await? == 0xFFFF,
        },
        0xA7 | 0xAF | 0xE7 | 0xEF => {
            let max = rd.u16().await?;
            rd.skip(5).await?; // collation
            Ty::Text {
                plp: max == 0xFFFF,
                wide: code == 0xE7 || code == 0xEF,
            }
        }
        0xF1 => {
            if rd.u8().await? == 1 {
                rd.b_varchar().await?;
                rd.b_varchar().await?;
                rd.us_varchar().await?;
            }
            Ty::Xml
        }
        0xF0 => {
            rd.skip(2).await?;
            rd.b_varchar().await?;
            rd.b_varchar().await?;
            rd.b_varchar().await?;
            rd.us_varchar().await?;
            Ty::Binary { plp: true }
        }
        0x23 | 0x63 | 0x22 => {
            rd.skip(4).await?; // maximum length
            if code != 0x22 {
                rd.skip(5).await?; // collation
            }
            for _ in 0..rd.u8().await? {
                rd.us_varchar().await?;
            }
            Ty::LegacyLob
        }
        0x62 => {
            rd.skip(4).await?;
            Ty::Variant
        }
        other => {
            return Err(ProtoError::protocol(format!(
                "a column has the type {other:#04x}, which the sensor does not know; cast it in the query"
            )));
        }
    })
}

async fn read_columns<S: AsyncRead + Unpin + ?Sized>(
    rd: &mut Rd<'_, S>,
) -> Result<Vec<Column>, ProtoError> {
    let n = usize::from(rd.u16().await?);
    if n == 0xFFFF {
        return Ok(Vec::new());
    }
    let mut cols = Vec::with_capacity(n);
    for _ in 0..n {
        rd.skip(4 + 2).await?; // user type, flags
        let ty = read_type(rd).await?;
        let name = clean(&rd.b_varchar().await?);
        cols.push(Column { name, ty });
    }
    Ok(cols)
}

fn unsupported(name: &str, ty: Ty) -> ProtoError {
    let what = match ty {
        Ty::LegacyLob => "a text, ntext or image column",
        _ => "an sql_variant column",
    };
    ProtoError::config(format!(
        "column {name:?} is {what}, which the sensor cannot read; CAST it to a plain type in the query"
    ))
}

/// Days since 1970-01-01 to year, month and day (proleptic Gregorian).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// `1900-01-01` is day 0 of `datetime`; `0001-01-01` is day 0 of `date`.
const DAYS_1970_FROM_1900: i64 = 25_567;
const DAYS_1970_FROM_0001: i64 = 719_162;

fn date_text(days_from_unix: i64) -> String {
    let (y, m, d) = civil_from_days(days_from_unix);
    format!("{y:04}-{m:02}-{d:02}")
}

fn time_text(seconds: u64, fraction: u64, scale: u8) -> String {
    let (h, m, s) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
    if scale == 0 {
        format!("{h:02}:{m:02}:{s:02}")
    } else {
        format!(
            "{h:02}:{m:02}:{s:02}.{fraction:0width$}",
            width = usize::from(scale)
        )
    }
}

fn le(b: &[u8]) -> u64 {
    b.iter().rev().fold(0u64, |a, x| a << 8 | u64::from(*x))
}

fn time_parts(b: &[u8], scale: u8) -> (u64, u64) {
    let ticks = le(b);
    let unit = 10u64.pow(u32::from(scale.min(7)));
    (ticks / unit, ticks % unit)
}

fn money_text(units: i64) -> String {
    let sign = if units < 0 { "-" } else { "" };
    let a = units.unsigned_abs();
    format!("{sign}{}.{:04}", a / 10_000, a % 10_000)
}

fn decimal_text(negative: bool, magnitude: u128, scale: u8) -> String {
    let mut digits = magnitude.to_string();
    let scale = usize::from(scale);
    if scale > 0 {
        while digits.len() <= scale {
            digits.insert(0, '0');
        }
        digits.insert(digits.len() - scale, '.');
    }
    if negative && magnitude != 0 {
        digits.insert(0, '-');
    }
    digits
}

fn hex(b: &[u8]) -> String {
    let mut s = String::from("0x");
    for x in b.iter().take(MAX_VALUE_CHARS / 2) {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

/// A partially-length-prefixed value: chunks until a zero length. At most [`MAX_VALUE_BYTES`] are
/// kept; the rest is read and thrown away.
async fn read_plp<S: AsyncRead + Unpin + ?Sized>(
    rd: &mut Rd<'_, S>,
    keep: bool,
) -> Result<Option<Vec<u8>>, ProtoError> {
    let total = rd.u64().await?;
    if total == u64::MAX {
        return Ok(None);
    }
    let mut out = Vec::new();
    loop {
        let n = rd.u32().await? as usize;
        if n == 0 {
            break;
        }
        if keep && out.len() < MAX_VALUE_BYTES {
            let take = n.min(MAX_VALUE_BYTES - out.len());
            out.extend_from_slice(rd.bytes(take).await?);
            rd.skip(n - take).await?;
        } else {
            rd.skip(n).await?;
        }
    }
    Ok(Some(out))
}

fn text_of(bytes: &[u8], wide: bool) -> String {
    clean(&if wide {
        utf16(bytes)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    })
}

async fn read_value<S: AsyncRead + Unpin + ?Sized>(
    rd: &mut Rd<'_, S>,
    col: &Column,
    keep: bool,
) -> Result<Option<String>, ProtoError> {
    let n = match col.ty {
        Ty::Null => return Ok(None),
        Ty::Int1 | Ty::Bit => 1,
        Ty::Int2 => 2,
        Ty::Int4 | Ty::Float4 | Ty::Money4 | Ty::DateTime4 => 4,
        Ty::Int8 | Ty::Float8 | Ty::Money8 | Ty::DateTime8 => 8,
        Ty::IntN
        | Ty::BitN
        | Ty::FloatN
        | Ty::MoneyN
        | Ty::DateTimeN
        | Ty::Guid
        | Ty::Decimal { .. }
        | Ty::Date
        | Ty::Time { .. }
        | Ty::DateTime2 { .. }
        | Ty::DateTimeOffset { .. } => {
            let n = usize::from(rd.u8().await?);
            if n == 0 {
                return Ok(None);
            }
            n
        }
        Ty::Binary { plp: true } | Ty::Text { plp: true, .. } | Ty::Xml => {
            let wide = matches!(col.ty, Ty::Text { wide: true, .. } | Ty::Xml);
            let v = read_plp(rd, keep).await?;
            return Ok(v.map(|b| match col.ty {
                Ty::Binary { .. } => hex(&b),
                _ => text_of(&b, wide),
            }));
        }
        Ty::Binary { .. } | Ty::Text { .. } => {
            let n = rd.u16().await?;
            if n == 0xFFFF {
                return Ok(None);
            }
            let n = usize::from(n);
            if !keep {
                rd.skip(n).await?;
                return Ok(None);
            }
            let b = rd.bytes(n).await?.to_vec();
            return Ok(Some(match col.ty {
                Ty::Text { wide, .. } => text_of(&b, wide),
                _ => hex(&b),
            }));
        }
        Ty::LegacyLob | Ty::Variant => return Err(unsupported(&col.name, col.ty)),
    };
    let b = rd.bytes(n).await?.to_vec();
    if !keep {
        return Ok(None);
    }
    let short = || ProtoError::protocol("the server sent a value of an impossible length");
    Ok(Some(match col.ty {
        Ty::Int1 => b[0].to_string(),
        Ty::Bit => u8::from(b[0] != 0).to_string(),
        Ty::Int2 => i16::from_le_bytes([b[0], b[1]]).to_string(),
        Ty::Int4 => i32::from_le_bytes([b[0], b[1], b[2], b[3]]).to_string(),
        Ty::Int8 => (le(&b) as i64).to_string(),
        Ty::IntN => match n {
            1 => b[0].to_string(),
            2 => i16::from_le_bytes([b[0], b[1]]).to_string(),
            4 => i32::from_le_bytes([b[0], b[1], b[2], b[3]]).to_string(),
            8 => (le(&b) as i64).to_string(),
            _ => return Err(short()),
        },
        Ty::BitN => u8::from(b[0] != 0).to_string(),
        Ty::Float4 => f32::from_le_bytes([b[0], b[1], b[2], b[3]]).to_string(),
        Ty::Float8 => f64::from_bits(le(&b)).to_string(),
        Ty::FloatN => match n {
            4 => f32::from_le_bytes([b[0], b[1], b[2], b[3]]).to_string(),
            8 => f64::from_bits(le(&b)).to_string(),
            _ => return Err(short()),
        },
        Ty::Money4 => money_text(i64::from(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))),
        Ty::Money8 | Ty::MoneyN if n == 8 => {
            // The high half comes first, each half little-endian.
            let hi = i64::from(i32::from_le_bytes([b[0], b[1], b[2], b[3]]));
            let lo = i64::from(u32::from_le_bytes([b[4], b[5], b[6], b[7]]));
            money_text(hi << 32 | lo)
        }
        Ty::MoneyN if n == 4 => money_text(i64::from(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))),
        Ty::Money8 | Ty::MoneyN => return Err(short()),
        Ty::DateTime8 | Ty::DateTimeN if n == 8 => {
            let days = i64::from(i32::from_le_bytes([b[0], b[1], b[2], b[3]]));
            let ticks = u64::from(u32::from_le_bytes([b[4], b[5], b[6], b[7]]));
            let ms = (ticks * 10 + 1) / 3; // 1/300 s to milliseconds, rounded as SQL Server does
            format!(
                "{} {}",
                date_text(days - DAYS_1970_FROM_1900),
                time_text(ms / 1000, ms % 1000, 3)
            )
        }
        Ty::DateTime4 | Ty::DateTimeN if n == 4 => {
            let days = i64::from(u16::from_le_bytes([b[0], b[1]]));
            let minutes = u64::from(u16::from_le_bytes([b[2], b[3]]));
            format!(
                "{} {}",
                date_text(days - DAYS_1970_FROM_1900),
                time_text(minutes * 60, 0, 0)
            )
        }
        Ty::DateTime8 | Ty::DateTime4 | Ty::DateTimeN => return Err(short()),
        Ty::Guid if n == 16 => {
            format!(
                "{:08x}-{:04x}-{:04x}-{}-{}",
                u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
                u16::from_le_bytes([b[4], b[5]]),
                u16::from_le_bytes([b[6], b[7]]),
                b[8..10]
                    .iter()
                    .map(|x| format!("{x:02x}"))
                    .collect::<String>(),
                b[10..16]
                    .iter()
                    .map(|x| format!("{x:02x}"))
                    .collect::<String>(),
            )
        }
        Ty::Guid => return Err(short()),
        Ty::Decimal { scale } => {
            if !(2..=17).contains(&n) {
                return Err(short());
            }
            let magnitude = b[1..]
                .iter()
                .rev()
                .fold(0u128, |a, x| a << 8 | u128::from(*x));
            decimal_text(b[0] == 0, magnitude, scale)
        }
        Ty::Date if n == 3 => date_text(le(&b) as i64 - DAYS_1970_FROM_0001),
        Ty::Time { scale } if n >= 3 => {
            let (s, f) = time_parts(&b, scale);
            time_text(s, f, scale)
        }
        Ty::DateTime2 { scale } if n >= 6 => {
            let (t, d) = b.split_at(n - 3);
            let (s, f) = time_parts(t, scale);
            format!(
                "{} {}",
                date_text(le(d) as i64 - DAYS_1970_FROM_0001),
                time_text(s, f, scale)
            )
        }
        Ty::DateTimeOffset { scale } if n >= 8 => {
            let (rest, off) = b.split_at(n - 2);
            let (t, d) = rest.split_at(rest.len() - 3);
            let minutes = i64::from(i16::from_le_bytes([off[0], off[1]]));
            let (s, f) = time_parts(t, scale);
            // Stored in UTC; shown where the offset puts it.
            let local = le(d) as i64 * 86_400 + s as i64 + minutes * 60;
            let days = local.div_euclid(86_400);
            let secs = local.rem_euclid(86_400) as u64;
            format!(
                "{} {} {}{:02}:{:02}",
                date_text(days - DAYS_1970_FROM_0001),
                time_text(secs, f, scale),
                if minutes < 0 { '-' } else { '+' },
                minutes.abs() / 60,
                minutes.abs() % 60
            )
        }
        Ty::Date | Ty::Time { .. } | Ty::DateTime2 { .. } | Ty::DateTimeOffset { .. } => {
            return Err(short());
        }
        Ty::Null | Ty::Binary { .. } | Ty::Text { .. } | Ty::Xml | Ty::LegacyLob | Ty::Variant => {
            return Err(short());
        }
    }))
}

// --- the poll -------------------------------------------------------------------------------

pub(super) async fn run(req: &DbRequest, query: &str) -> Result<DbResult, ProtoError> {
    let started = Instant::now();
    let mut tcp = tcp_connect(req.addr).await?;

    // Prelogin: what the client can encrypt, and what the server decides.
    let wish = match req.tls {
        TlsMode::Off => ENCRYPT_NOT_SUP,
        TlsMode::Optional | TlsMode::Required => ENCRYPT_ON,
    };
    send(&mut tcp, PRELOGIN, &prelogin(wish), PACKET_SIZE).await?;
    let reply = {
        let mut rd = Rd::new(&mut tcp);
        while !rd.eom {
            rd.packet().await?;
        }
        rd.buf
    };
    let chosen = server_encryption(&reply)?;
    let (use_tls, whole) = match (chosen, req.tls) {
        (ENCRYPT_NOT_SUP, TlsMode::Required) => {
            return Err(ProtoError::config(
                "the server does not support encryption; set tls to optional or off for this \
                 sensor, or install a certificate on the server",
            ));
        }
        (ENCRYPT_NOT_SUP, _) => (false, false),
        (ENCRYPT_OFF, TlsMode::Required) => {
            return Err(ProtoError::config(
                "the server encrypts only the login, not the queries; set tls to optional, or \
                 turn on Force Encryption on the server",
            ));
        }
        (ENCRYPT_OFF, _) => (true, false),
        (ENCRYPT_ON | ENCRYPT_REQ, TlsMode::Off) => {
            return Err(ProtoError::config(
                "the server requires encryption; set tls to optional or required for this sensor",
            ));
        }
        (ENCRYPT_ON | ENCRYPT_REQ, _) => (true, true),
        (other, _) => {
            return Err(ProtoError::protocol(format!(
                "the server answered the prelogin with encryption {other}, which is not defined"
            )));
        }
    };

    let mut link = if use_tls {
        let handshaking = Arc::new(AtomicBool::new(true));
        let wrapped = Wrapped::new(tcp, handshaking.clone());
        let (connector, slot) = tls_connector(req, true)?;
        let mut tls = connector
            .connect(tls_name(req)?, wrapped)
            .await
            .map_err(|e| tls_error("TLS handshake failed", &error_chain(&e), &slot, req))?;
        tls.flush()
            .await
            .map_err(|e| io_error("write to the server", &e))?;
        handshaking.store(false, Ordering::Release);
        Link::Tls(Box::new(tls))
    } else {
        Link::Plain(tcp)
    };

    // Login.
    let host = req
        .server_name
        .clone()
        .unwrap_or_else(|| req.addr.ip().to_string());
    let (user, password, database) = (
        req.user.as_str(),
        req.password.0.as_str(),
        req.database.as_deref(),
    );
    let mut seen = Seen::default();
    let mut packet_size = PACKET_SIZE;
    match &req.login {
        Login::Password => {
            let body = login7(&Credentials {
                host: &host,
                user,
                password,
                database,
                sspi: None,
            });
            send(&mut link, LOGIN7, &body, packet_size).await?;
            link = finish_login(link, whole)?;
            read_login_reply(&mut link, &mut seen).await?;
        }
        Login::Ntlm { domain } => {
            let negotiate = ntlm::negotiate_message();
            let body = login7(&Credentials {
                host: &host,
                user,
                password,
                database,
                sspi: Some(&negotiate),
            });
            send(&mut link, LOGIN7, &body, packet_size).await?;
            link = finish_login(link, whole)?;
            read_login_reply(&mut link, &mut seen).await?;
            if let Some(challenge_bytes) = seen.sspi.take() {
                let challenge = ntlm::Challenge::parse(&challenge_bytes)
                    .map_err(|e| ProtoError::protocol(format!("NTLM: {e}")))?;
                let inputs = ntlm::AuthInputs {
                    client_challenge: crate::proto::winrm::random_bytes()?,
                    exported_session_key: crate::proto::winrm::random_bytes()?,
                    filetime_now: crate::proto::winrm::filetime_now(),
                    target_spn: None,
                    channel_bindings: [0; 16],
                };
                let auth = ntlm::authenticate(
                    &negotiate,
                    &challenge_bytes,
                    &challenge,
                    user,
                    domain,
                    password,
                    &inputs,
                )
                .map_err(|e| ProtoError::protocol(format!("NTLM: {e}")))?;
                send(&mut link, SSPI_MESSAGE, &auth.message, packet_size).await?;
                seen.errors.clear();
                read_login_reply(&mut link, &mut seen).await?;
            }
        }
    }
    if let Some(e) = seen.errors.first() {
        return Err(explain(e, req));
    }
    if !seen.logged_in {
        return Err(ProtoError::auth(
            "the server did not accept the login and gave no reason",
        ));
    }
    if let Some(size) = seen.packet_size {
        packet_size = size;
    }
    let connect = started.elapsed();

    // The batch: a transaction that is always rolled back, and an error that ends the batch.
    let ms = req.timeout.as_millis().max(1);
    let sql = format!(
        "SET NOCOUNT ON; SET XACT_ABORT ON; SET LOCK_TIMEOUT {ms}; BEGIN TRANSACTION;\n{query}\n;\
         IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;"
    );
    let mut message = Vec::new();
    message.extend_from_slice(&22u32.to_le_bytes());
    message.extend_from_slice(&18u32.to_le_bytes());
    message.extend_from_slice(&2u16.to_le_bytes());
    message.extend_from_slice(&[0; 8]);
    message.extend_from_slice(&1u32.to_le_bytes());
    message.extend_from_slice(&to_utf16(&sql));
    let sent = Instant::now();
    send(&mut link, BATCH, &message, packet_size).await?;

    let mut result = DbResult {
        connect,
        server: seen.server.clone(),
        encrypted: whole,
        ..DbResult::default()
    };
    let mut seen = Seen::default();
    let mut columns: Option<Vec<Column>> = None;
    let mut rd = Rd::new(&mut link);
    while !rd.at_end().await? {
        let token = rd.u8().await?;
        if common_token(&mut rd, token, &mut seen).await? {
            continue;
        }
        match token {
            0x81 => {
                let cols = read_columns(&mut rd).await?;
                if columns.is_none() && !cols.is_empty() {
                    result.columns = cols.iter().map(|c| c.name.clone()).collect();
                    columns = Some(cols);
                }
            }
            0xD1 | 0xD2 => {
                let Some(cols) = &columns else {
                    return Err(ProtoError::protocol(
                        "the server sent a row before its columns",
                    ));
                };
                let nulls = if token == 0xD2 {
                    rd.bytes(cols.len().div_ceil(8)).await?.to_vec()
                } else {
                    Vec::new()
                };
                result.rows += 1;
                if result.rows > req.max_rows {
                    return Err(too_many_rows(req.max_rows));
                }
                let keep = result.first_row.is_none();
                let mut values = Vec::with_capacity(if keep { cols.len() } else { 0 });
                for (i, col) in cols.iter().enumerate() {
                    let null = nulls.get(i / 8).is_some_and(|b| b & (1 << (i % 8)) != 0);
                    let v = if null {
                        None
                    } else {
                        read_value(&mut rd, col, keep).await?
                    };
                    if keep {
                        values.push(v);
                    }
                }
                if keep {
                    result.first_row = Some(values);
                }
            }
            0xFD..=0xFF => {
                if done(&mut rd).await? {
                    break;
                }
            }
            other => {
                return Err(ProtoError::protocol(format!(
                    "the server's reply has a token {other:#04x} the sensor does not know"
                )));
            }
        }
    }
    if let Some(e) = seen.errors.first() {
        return Err(explain(e, req));
    }
    result.query = sent.elapsed();
    Ok(result)
}

/// After the login packet: when the server encrypts only the login, the channel goes back to
/// plain TCP for everything else.
fn finish_login(link: Link, whole: bool) -> Result<Link, ProtoError> {
    match link {
        Link::Tls(tls) if !whole => {
            let (wrapped, _) = (*tls).into_inner();
            Ok(Link::Plain(wrapped.tcp))
        }
        other => Ok(other),
    }
}

fn explain(e: &ServerMessage, req: &DbRequest) -> ProtoError {
    let said = format!("SQL Server said: {} (error {})", e.text, e.number);
    match e.number {
        // Login failed, untrusted domain, the account is locked or disabled.
        18456 | 18452 | 18451 | 18486 | 18487 | 18488 | 18470 => ProtoError::auth(format!(
            "the server refused the login ({}); the reason is in the server's error log",
            e.text
        )),
        // Cannot open the database, no access to it.
        4060 | 916 => {
            ProtoError::config(format!("the account cannot open the database ({})", e.text))
        }
        // Permission denied.
        229 | 230 | 262 | 297 | 300 => ProtoError::config(format!(
            "the account may not read what the query reads ({})",
            e.text
        )),
        // Lock timeout.
        1222 => ProtoError::timeout(format!(
            "the query waited longer than {} ms for a lock",
            req.timeout.as_millis()
        )),
        // Syntax, unknown object or column, conversion, divide by zero and the like.
        102 | 105 | 156 | 170 | 207 | 208 | 245 | 241 | 8114 | 8115 | 8134 | 195 | 4104 | 2812 => {
            ProtoError::config(said)
        }
        _ => ProtoError::protocol(said),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One packet of a reply.
    fn reply(payload: &[u8]) -> Vec<u8> {
        let mut p = vec![REPLY, EOM];
        p.extend_from_slice(&((payload.len() + HEADER) as u16).to_be_bytes());
        p.extend_from_slice(&[0, 0, 1, 0]);
        p.extend_from_slice(payload);
        p
    }

    fn col(name: &str, ty: Ty) -> Column {
        Column {
            name: name.to_owned(),
            ty,
        }
    }

    async fn value(ty: Ty, bytes: &[u8]) -> Option<String> {
        let wire = reply(bytes);
        let mut s: &[u8] = &wire;
        let mut rd = Rd::new(&mut s);
        read_value(&mut rd, &col("c", ty), true).await.unwrap()
    }

    #[tokio::test]
    async fn numbers_are_read_as_text() {
        assert_eq!(
            value(Ty::IntN, &[4, 42, 0, 0, 0]).await.as_deref(),
            Some("42")
        );
        assert_eq!(value(Ty::IntN, &[0]).await, None);
        assert_eq!(
            value(
                Ty::IntN,
                &[8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]
            )
            .await
            .as_deref(),
            Some("-1")
        );
        assert_eq!(value(Ty::Int2, &[0xFE, 0xFF]).await.as_deref(), Some("-2"));
        assert_eq!(value(Ty::BitN, &[1, 1]).await.as_deref(), Some("1"));
        let mut f = vec![8];
        f.extend_from_slice(&1.5f64.to_le_bytes());
        assert_eq!(value(Ty::FloatN, &f).await.as_deref(), Some("1.5"));
        // numeric(10,2) -123.45: sign byte 0 (negative), 12345 as four bytes.
        assert_eq!(
            value(Ty::Decimal { scale: 2 }, &[5, 0, 0x39, 0x30, 0, 0])
                .await
                .as_deref(),
            Some("-123.45")
        );
        assert_eq!(
            value(Ty::Decimal { scale: 3 }, &[5, 1, 5, 0, 0, 0])
                .await
                .as_deref(),
            Some("0.005")
        );
        // money 12.3456 is 123456 in ten thousandths.
        let mut m = vec![8];
        m.extend_from_slice(&0i32.to_le_bytes());
        m.extend_from_slice(&123_456u32.to_le_bytes());
        assert_eq!(value(Ty::MoneyN, &m).await.as_deref(), Some("12.3456"));
    }

    #[tokio::test]
    async fn text_binary_and_guids_are_read() {
        let mut s = vec![4, 0];
        s.extend_from_slice(&to_utf16("hi"));
        assert_eq!(
            value(
                Ty::Text {
                    plp: false,
                    wide: true
                },
                &s
            )
            .await
            .as_deref(),
            Some("hi")
        );
        assert_eq!(
            value(
                Ty::Text {
                    plp: false,
                    wide: false
                },
                &[2, 0, b'o', b'k']
            )
            .await
            .as_deref(),
            Some("ok")
        );
        assert_eq!(
            value(
                Ty::Text {
                    plp: false,
                    wide: false
                },
                &[0xFF, 0xFF]
            )
            .await,
            None
        );
        assert_eq!(
            value(Ty::Binary { plp: false }, &[2, 0, 0xDE, 0xAD])
                .await
                .as_deref(),
            Some("0xdead")
        );
        // A max-length string comes in chunks.
        let mut plp = Vec::new();
        plp.extend_from_slice(&6u64.to_le_bytes());
        for chunk in [&to_utf16("ab")[..], &to_utf16("c")[..]] {
            plp.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
            plp.extend_from_slice(chunk);
        }
        plp.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            value(
                Ty::Text {
                    plp: true,
                    wide: true
                },
                &plp
            )
            .await
            .as_deref(),
            Some("abc")
        );
        let mut g = vec![16];
        g.extend_from_slice(&[
            0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
            0xEE, 0xFF,
        ]);
        assert_eq!(
            value(Ty::Guid, &g).await.as_deref(),
            Some("00112233-4455-6677-8899-aabbccddeeff")
        );
    }

    #[tokio::test]
    async fn dates_and_times_are_read() {
        // date 2024-03-01 is 738_945 days after 0001-01-01.
        let days = 738_945u32.to_le_bytes();
        assert_eq!(
            value(Ty::Date, &[3, days[0], days[1], days[2]])
                .await
                .as_deref(),
            Some("2024-03-01")
        );
        // datetime 1900-01-02 00:00:01 (300 ticks).
        let mut dt = vec![8];
        dt.extend_from_slice(&1i32.to_le_bytes());
        dt.extend_from_slice(&300u32.to_le_bytes());
        assert_eq!(
            value(Ty::DateTimeN, &dt).await.as_deref(),
            Some("1900-01-02 00:00:01.000")
        );
        // time(3) 01:02:03.456 is 3_723_456 ms; stored in 4 bytes at scale 3.
        let t = 3_723_456u32.to_le_bytes();
        assert_eq!(
            value(Ty::Time { scale: 3 }, &[4, t[0], t[1], t[2], t[3]])
                .await
                .as_deref(),
            Some("01:02:03.456")
        );
        // datetime2(0) 2024-03-01 12:00:00: 43200 s in 3 bytes then the date.
        let secs = 43_200u32.to_le_bytes();
        assert_eq!(
            value(
                Ty::DateTime2 { scale: 0 },
                &[6, secs[0], secs[1], secs[2], days[0], days[1], days[2]]
            )
            .await
            .as_deref(),
            Some("2024-03-01 12:00:00")
        );
        // datetimeoffset(0) 2024-03-01 23:00:00 UTC at +02:00 is 01:00 on the next day.
        let secs = 82_800u32.to_le_bytes();
        let off = 120i16.to_le_bytes();
        assert_eq!(
            value(
                Ty::DateTimeOffset { scale: 0 },
                &[
                    8, secs[0], secs[1], secs[2], days[0], days[1], days[2], off[0], off[1]
                ]
            )
            .await
            .as_deref(),
            Some("2024-03-02 01:00:00 +02:00")
        );
    }

    #[tokio::test]
    async fn text_columns_that_are_not_read_are_refused_by_name() {
        let wire = reply(&[1, 2, 3]);
        let mut s: &[u8] = &wire;
        let mut rd = Rd::new(&mut s);
        let e = read_value(&mut rd, &col("notes", Ty::LegacyLob), true)
            .await
            .unwrap_err();
        assert!(e.message.contains("notes") && e.message.contains("CAST"));
    }

    #[test]
    fn the_prelogin_carries_the_encryption_wish_and_reads_back() {
        let p = prelogin(ENCRYPT_ON);
        assert_eq!(p[0], 0); // version first
        assert_eq!(server_encryption(&p).unwrap(), ENCRYPT_ON);
        assert_eq!(
            server_encryption(&prelogin(ENCRYPT_NOT_SUP)).unwrap(),
            ENCRYPT_NOT_SUP
        );
        assert!(server_encryption(&[0xFF]).is_err());
    }

    #[test]
    fn the_login_packet_hides_the_password_and_points_at_its_parts() {
        let m = login7(&Credentials {
            host: "h",
            user: "usr",
            password: "secret",
            database: Some("d"),
            sspi: None,
        });
        // Length field equals the packet.
        assert_eq!(
            u32::from_le_bytes([m[0], m[1], m[2], m[3]]) as usize,
            m.len()
        );
        // The password is UTF-16, each byte with its nibbles swapped and XOR 0xA5.
        let hidden: Vec<u8> = to_utf16("secret")
            .into_iter()
            .map(|b| b.rotate_right(4) ^ 0xA5)
            .collect();
        assert!(m.windows(hidden.len()).any(|w| w == hidden));
        assert!(!m.windows(12).any(|w| w == to_utf16("secret")));
        // The user name is plain UTF-16.
        assert!(m.windows(6).any(|w| w == to_utf16("usr")));
    }

    #[test]
    fn dates_convert_across_the_calendar() {
        assert_eq!(date_text(0), "1970-01-01");
        assert_eq!(date_text(-DAYS_1970_FROM_1900), "1900-01-01");
        assert_eq!(date_text(-DAYS_1970_FROM_0001), "0001-01-01");
        assert_eq!(date_text(19_782), "2024-02-29");
    }

    #[test]
    fn server_errors_map_to_the_failure_the_engine_wants() {
        use probeward_model::FailureKind::*;
        let req = test_request();
        let m = |number| ServerMessage {
            number,
            text: "x".into(),
        };
        assert_eq!(explain(&m(18456), &req).kind, AuthFailed);
        assert_eq!(explain(&m(4060), &req).kind, Config);
        assert_eq!(explain(&m(207), &req).kind, Config);
        assert_eq!(explain(&m(1222), &req).kind, Timeout);
        assert_eq!(explain(&m(9999), &req).kind, Protocol);
    }

    fn test_request() -> DbRequest {
        DbRequest {
            engine: super::super::Engine::MsSql,
            addr: "127.0.0.1:1433".parse().unwrap(),
            server_name: None,
            user: "u".into(),
            password: super::super::Password("p".into()),
            login: Login::Password,
            database: None,
            query: "select 1".into(),
            max_rows: 10,
            tls: TlsMode::Optional,
            verify_tls: false,
            tls_fingerprint: None,
            timeout: std::time::Duration::from_secs(5),
        }
    }
}
