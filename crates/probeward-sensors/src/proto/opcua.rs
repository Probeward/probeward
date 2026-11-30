//! OPC UA client for security policy None: connect, open a secure channel and an anonymous
//! session, read attributes of nodes, close.
//!
//! This is the UA TCP binary protocol of OPC UA Part 6, the subset a read needs: HEL/ACK,
//! OpenSecureChannel, CreateSession, ActivateSession (anonymous), Read, CloseSession and CLO.
//! There is no signing and no encryption, so there is no key or certificate handling; see the
//! sensor's page for why the secured policies are not offered.

use crate::error::{ProtoError, io_error};
use crate::proto::winrm::random_bytes;
use async_trait::async_trait;
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The longest message that is put together from chunks. Reads of a handful of values are far
/// smaller; the session's endpoint list is the biggest thing a server sends.
const MAX_MESSAGE: usize = 4 * 1024 * 1024;
const RECEIVE_BUFFER: u32 = 256 * 1024;
const NONE_POLICY: &str = "http://opcfoundation.org/UA/SecurityPolicy#None";

// Numeric ids of the binary encodings of the messages used, in namespace 0.
const ID_SERVICE_FAULT: u32 = 397;
const ID_OPEN_REQUEST: u32 = 446;
const ID_OPEN_RESPONSE: u32 = 449;
const ID_CLOSE_CHANNEL_REQUEST: u32 = 452;
const ID_CREATE_SESSION_REQUEST: u32 = 461;
const ID_CREATE_SESSION_RESPONSE: u32 = 464;
const ID_ACTIVATE_REQUEST: u32 = 467;
const ID_ACTIVATE_RESPONSE: u32 = 470;
const ID_CLOSE_SESSION_REQUEST: u32 = 473;
const ID_READ_REQUEST: u32 = 631;
const ID_READ_RESPONSE: u32 = 634;
const ID_ANONYMOUS_TOKEN: u32 = 321;

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Identifier {
    Numeric(u32),
    Text(String),
    Guid([u8; 16]),
}

/// The address of a node: a namespace index and an identifier.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NodeId {
    pub namespace: u16,
    pub id: Identifier,
}

impl NodeId {
    pub fn numeric(namespace: u16, id: u32) -> Self {
        NodeId {
            namespace,
            id: Identifier::Numeric(id),
        }
    }

    /// Read the usual text form: `i=2259`, `ns=2;s=Boiler/Temperature`, `ns=3;g=<guid>`. The
    /// namespace is 0 when left out. Opaque (`b=`) identifiers are not supported.
    pub fn parse(text: &str) -> Result<NodeId, String> {
        let text = text.trim();
        let (ns, rest) = match text.strip_prefix("ns=") {
            Some(r) => {
                let (n, rest) = r
                    .split_once(';')
                    .ok_or("`ns=` must be followed by `;` and the identifier")?;
                let n = n
                    .parse::<u16>()
                    .map_err(|_| "the namespace index must be a number from 0 to 65535")?;
                (n, rest)
            }
            None => (0, text),
        };
        let (kind, value) = rest
            .split_once('=')
            .ok_or("must look like i=2259 or ns=2;s=Name")?;
        let id = match kind {
            "i" => Identifier::Numeric(
                value
                    .parse::<u32>()
                    .map_err(|_| "the numeric identifier must be a whole number")?,
            ),
            "s" if !value.is_empty() && value.len() <= 4096 && !value.contains('\0') => {
                Identifier::Text(value.to_owned())
            }
            "s" => return Err("the string identifier must be 1 to 4096 characters".into()),
            "g" => Identifier::Guid(parse_guid(value)?),
            "b" => return Err("opaque (b=) identifiers are not supported".into()),
            _ => return Err("the identifier type must be i, s or g".into()),
        };
        Ok(NodeId { namespace: ns, id })
    }

    pub fn text(&self) -> String {
        let id = match &self.id {
            Identifier::Numeric(n) => format!("i={n}"),
            Identifier::Text(s) => format!("s={s}"),
            Identifier::Guid(g) => format!("g={}", guid_text(g)),
        };
        if self.namespace == 0 {
            id
        } else {
            format!("ns={};{id}", self.namespace)
        }
    }
}

fn parse_guid(text: &str) -> Result<[u8; 16], String> {
    let bad = || "a GUID is written 8-4-4-4-12 hexadecimal digits".to_owned();
    let parts: Vec<&str> = text.split('-').collect();
    if parts.iter().map(|p| p.len()).collect::<Vec<_>>() != [8, 4, 4, 4, 12] {
        return Err(bad());
    }
    let hex = parts.concat();
    let mut raw = [0u8; 16];
    for (i, b) in raw.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
    }
    // Data1 to Data3 are little-endian on the wire.
    let mut g = raw;
    g[0..4].copy_from_slice(&[raw[3], raw[2], raw[1], raw[0]]);
    g[4..6].copy_from_slice(&[raw[5], raw[4]]);
    g[6..8].copy_from_slice(&[raw[7], raw[6]]);
    Ok(g)
}

fn guid_text(g: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{}",
        g[3],
        g[2],
        g[1],
        g[0],
        g[5],
        g[4],
        g[7],
        g[6],
        g[8],
        g[9],
        g[10..]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

/// What a node's value was, as far as a channel can use it.
#[derive(Clone, PartialEq, Debug)]
pub enum OpcValue {
    Bool(bool),
    Int(i64),
    UInt(u64),
    Float(f64),
    Text(String),
    /// A value of a kind a channel cannot hold (a date, a structure), by the name of its type.
    Other(&'static str),
    /// An array, by the name of its element type.
    Array(&'static str),
}

impl OpcValue {
    pub fn as_number(&self) -> Option<f64> {
        match self {
            OpcValue::Bool(b) => Some(f64::from(u8::from(*b))),
            OpcValue::Int(i) => Some(*i as f64),
            OpcValue::UInt(u) => Some(*u as f64),
            OpcValue::Float(f) if f.is_finite() => Some(*f),
            _ => None,
        }
    }
}

/// One attribute value as the server sent it.
#[derive(Clone, PartialEq, Debug)]
pub struct OpcReading {
    /// The OPC UA status code; 0 is good, and the top two bits say bad (`0x80..`) or uncertain
    /// (`0x40..`).
    pub status: u32,
    pub value: Option<OpcValue>,
}

#[derive(Clone, Debug)]
pub struct OpcUaRequest {
    pub addr: SocketAddr,
    /// What goes into the endpoint URL of the handshake: `opc.tcp://<host>:<port>`. Servers
    /// compare its host with their own names.
    pub endpoint_url: String,
    /// The value attribute of each of these is read, in one request.
    pub nodes: Vec<NodeId>,
    pub timeout: Duration,
}

#[derive(Clone, Debug, PartialEq)]
pub struct OpcUaReply {
    /// Until the TCP connection was open.
    pub connect: Duration,
    /// From the first message until the session was active.
    pub session: Duration,
    /// The Read request and its answer.
    pub read: Duration,
    /// One per node asked for, in the same order.
    pub readings: Vec<OpcReading>,
}

#[async_trait]
pub trait OpcUaClient: Send + Sync {
    async fn read(&self, req: &OpcUaRequest) -> Result<OpcUaReply, ProtoError>;
}

pub struct SystemOpcUa;

/// A name for the status codes a monitoring check meets; the number for the rest.
pub fn status_text(code: u32) -> String {
    let name = match code {
        0 => "Good",
        0x8001_0000 => "BadUnexpectedError",
        0x8002_0000 => "BadInternalError",
        0x8005_0000 => "BadCommunicationError",
        0x800A_0000 => "BadTimeout",
        0x800B_0000 => "BadServiceUnsupported",
        0x8012_0000 => "BadCertificateInvalid",
        0x8013_0000 => "BadSecurityChecksFailed",
        0x801F_0000 => "BadUserAccessDenied",
        0x8020_0000 => "BadIdentityTokenInvalid",
        0x8021_0000 => "BadIdentityTokenRejected",
        0x8022_0000 => "BadSecureChannelIdInvalid",
        0x8025_0000 => "BadSessionIdInvalid",
        0x8026_0000 => "BadSessionClosed",
        0x8027_0000 => "BadSessionNotActivated",
        0x8033_0000 => "BadNodeIdInvalid",
        0x8034_0000 => "BadNodeIdUnknown",
        0x8035_0000 => "BadAttributeIdInvalid",
        0x803A_0000 => "BadNotReadable",
        0x8054_0000 => "BadSecurityModeRejected",
        0x8055_0000 => "BadSecurityPolicyRejected",
        0x8056_0000 => "BadTooManySessions",
        0x8083_0000 => "BadTcpEndpointUrlInvalid",
        0x808A_0000 => "BadNotConnected",
        0x808B_0000 => "BadDeviceFailure",
        0x808C_0000 => "BadSensorFailure",
        0x808D_0000 => "BadOutOfService",
        0x4000_0000 => "Uncertain",
        _ => "",
    };
    if name.is_empty() {
        format!("0x{code:08X}")
    } else {
        format!("{name} (0x{code:08X})")
    }
}

// ---------------------------------------------------------------- encoding

#[derive(Default)]
struct Enc(Vec<u8>);

impl Enc {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn i32(&mut self, v: i32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn i64(&mut self, v: i64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn f64(&mut self, v: f64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn string(&mut self, s: Option<&str>) {
        match s {
            None => self.i32(-1),
            Some(s) => {
                self.i32(s.len() as i32);
                self.0.extend_from_slice(s.as_bytes());
            }
        }
    }
    fn bytes(&mut self, b: Option<&[u8]>) {
        match b {
            None => self.i32(-1),
            Some(b) => {
                self.i32(b.len() as i32);
                self.0.extend_from_slice(b);
            }
        }
    }
    fn node_id(&mut self, n: &NodeId) {
        match &n.id {
            Identifier::Numeric(i) if n.namespace == 0 && *i < 256 => {
                self.u8(0);
                self.u8(*i as u8);
            }
            Identifier::Numeric(i) if n.namespace < 256 && *i < 65_536 => {
                self.u8(1);
                self.u8(n.namespace as u8);
                self.u16(*i as u16);
            }
            Identifier::Numeric(i) => {
                self.u8(2);
                self.u16(n.namespace);
                self.u32(*i);
            }
            Identifier::Text(s) => {
                self.u8(3);
                self.u16(n.namespace);
                self.string(Some(s));
            }
            Identifier::Guid(g) => {
                self.u8(4);
                self.u16(n.namespace);
                self.0.extend_from_slice(g);
            }
        }
    }
    fn null_node_id(&mut self) {
        self.u8(0);
        self.u8(0);
    }
}

/// The OPC UA time of now: 100 ns steps since 1601-01-01.
fn ua_now() -> i64 {
    let since_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    (since_unix.as_secs() as i64 + 11_644_473_600) * 10_000_000
        + i64::from(since_unix.subsec_nanos() / 100)
}

struct Channel {
    id: u32,
    token: u32,
    sequence: u32,
    request: u32,
    timeout_ms: u32,
}

impl Channel {
    /// A request header; `token` is the session's authentication token, null before one exists.
    fn header(&mut self, e: &mut Enc, token: Option<&[u8]>) {
        self.request += 1;
        match token {
            Some(t) => e.0.extend_from_slice(t),
            None => e.null_node_id(),
        }
        e.i64(ua_now());
        e.u32(self.request);
        e.u32(0);
        e.string(None);
        e.u32(self.timeout_ms);
        // No additional header: a null node id and no body.
        e.null_node_id();
        e.u8(0);
    }

    /// A MSG chunk carrying `body`, which starts with the node id of the request type.
    fn message(&mut self, kind: &[u8; 3], body: &[u8]) -> Vec<u8> {
        self.sequence += 1;
        let mut e = Enc::default();
        e.0.extend_from_slice(kind);
        e.u8(b'F');
        e.u32((24 + body.len()) as u32);
        e.u32(self.id);
        e.u32(self.token);
        e.u32(self.sequence);
        e.u32(self.request);
        e.0.extend_from_slice(body);
        e.0
    }
}

fn hello(endpoint_url: &str) -> Vec<u8> {
    let mut e = Enc::default();
    e.u32(0);
    e.u32(RECEIVE_BUFFER);
    e.u32(RECEIVE_BUFFER);
    e.u32(0);
    e.u32(0);
    e.string(Some(endpoint_url));
    let mut m = b"HELF".to_vec();
    m.extend_from_slice(&((8 + e.0.len()) as u32).to_le_bytes());
    m.extend_from_slice(&e.0);
    m
}

// ---------------------------------------------------------------- decoding

struct Dec<'a> {
    buf: &'a [u8],
    pos: usize,
}

fn short() -> ProtoError {
    ProtoError::protocol("the server sent a message that ends too soon to be OPC UA")
}

impl<'a> Dec<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Dec { buf, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], ProtoError> {
        let end = self.pos.checked_add(n).ok_or_else(short)?;
        let s = self.buf.get(self.pos..end).ok_or_else(short)?;
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, ProtoError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, ProtoError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, ProtoError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn i32(&mut self) -> Result<i32, ProtoError> {
        Ok(self.u32()? as i32)
    }
    fn u64(&mut self) -> Result<u64, ProtoError> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }
    fn skip(&mut self, n: usize) -> Result<(), ProtoError> {
        self.take(n).map(|_| ())
    }
    fn string(&mut self) -> Result<Option<String>, ProtoError> {
        let n = self.i32()?;
        if n < 0 {
            return Ok(None);
        }
        let b = self.take(n as usize)?;
        Ok(Some(String::from_utf8_lossy(b).into_owned()))
    }
    fn byte_string(&mut self) -> Result<Option<Vec<u8>>, ProtoError> {
        let n = self.i32()?;
        if n < 0 {
            return Ok(None);
        }
        Ok(Some(self.take(n as usize)?.to_vec()))
    }
    /// The count of an array. A count that cannot be backed by the bytes left is rejected, so a
    /// hostile count does not make an allocation.
    fn count(&mut self) -> Result<usize, ProtoError> {
        let n = self.i32()?;
        if n <= 0 {
            return Ok(0);
        }
        let n = n as usize;
        if n > self.buf.len() - self.pos {
            return Err(short());
        }
        Ok(n)
    }
    fn node_id(&mut self) -> Result<NodeId, ProtoError> {
        let enc = self.u8()? & 0x3f;
        Ok(match enc {
            0 => NodeId::numeric(0, u32::from(self.u8()?)),
            1 => {
                let ns = u16::from(self.u8()?);
                NodeId::numeric(ns, u32::from(self.u16()?))
            }
            2 => {
                let ns = self.u16()?;
                NodeId::numeric(ns, self.u32()?)
            }
            3 => {
                let ns = self.u16()?;
                NodeId {
                    namespace: ns,
                    id: Identifier::Text(self.string()?.unwrap_or_default()),
                }
            }
            4 => {
                let ns = self.u16()?;
                let mut g = [0u8; 16];
                g.copy_from_slice(self.take(16)?);
                NodeId {
                    namespace: ns,
                    id: Identifier::Guid(g),
                }
            }
            5 => {
                let ns = self.u16()?;
                let b = self.byte_string()?.unwrap_or_default();
                NodeId {
                    namespace: ns,
                    id: Identifier::Text(format!("{} opaque bytes", b.len())),
                }
            }
            n => {
                return Err(ProtoError::protocol(format!(
                    "the server sent a node id of an unknown encoding ({n})"
                )));
            }
        })
    }
    fn localized_text(&mut self) -> Result<Option<String>, ProtoError> {
        let mask = self.u8()?;
        if mask & 1 != 0 {
            self.string()?;
        }
        if mask & 2 != 0 {
            return self.string();
        }
        Ok(None)
    }
    fn extension_object(&mut self) -> Result<(), ProtoError> {
        self.node_id()?;
        match self.u8()? {
            0 => {}
            1 | 2 => {
                self.byte_string()?;
            }
            n => {
                return Err(ProtoError::protocol(format!(
                    "the server sent an extension object of an unknown encoding ({n})"
                )));
            }
        }
        Ok(())
    }
    fn diagnostic_info(&mut self, depth: u8) -> Result<(), ProtoError> {
        let mask = self.u8()?;
        for bit in [0x01, 0x02, 0x04, 0x08] {
            if mask & bit != 0 {
                self.skip(4)?;
            }
        }
        if mask & 0x10 != 0 {
            self.string()?;
        }
        if mask & 0x20 != 0 {
            self.skip(4)?;
        }
        if mask & 0x40 != 0 {
            if depth > 8 {
                return Err(ProtoError::protocol(
                    "the server sent diagnostics nested too deeply",
                ));
            }
            self.diagnostic_info(depth + 1)?;
        }
        Ok(())
    }

    /// The response header; returns the service result.
    fn response_header(&mut self) -> Result<u32, ProtoError> {
        self.skip(8)?; // timestamp
        self.skip(4)?; // request handle
        let result = self.u32()?;
        self.diagnostic_info(0)?;
        for _ in 0..self.count()? {
            self.string()?;
        }
        self.extension_object()?;
        Ok(result)
    }

    fn scalar(&mut self, ty: u8) -> Result<OpcValue, ProtoError> {
        Ok(match ty {
            1 => OpcValue::Bool(self.u8()? != 0),
            2 => OpcValue::Int(i64::from(self.u8()? as i8)),
            3 => OpcValue::UInt(u64::from(self.u8()?)),
            4 => OpcValue::Int(i64::from(self.u16()? as i16)),
            5 => OpcValue::UInt(u64::from(self.u16()?)),
            6 => OpcValue::Int(i64::from(self.i32()?)),
            7 => OpcValue::UInt(u64::from(self.u32()?)),
            8 => OpcValue::Int(self.u64()? as i64),
            9 => OpcValue::UInt(self.u64()?),
            10 => OpcValue::Float(f64::from(f32::from_bits(self.u32()?))),
            11 => OpcValue::Float(f64::from_bits(self.u64()?)),
            12 => OpcValue::Text(self.string()?.unwrap_or_default()),
            13 => {
                self.skip(8)?;
                OpcValue::Other("DateTime")
            }
            14 => {
                self.skip(16)?;
                OpcValue::Other("Guid")
            }
            15 | 16 => {
                self.byte_string()?;
                OpcValue::Other("ByteString")
            }
            17 => {
                self.node_id()?;
                OpcValue::Other("NodeId")
            }
            18 => {
                let flags = self.peek()?;
                self.node_id()?;
                if flags & 0x80 != 0 {
                    self.string()?;
                }
                if flags & 0x40 != 0 {
                    self.skip(4)?;
                }
                OpcValue::Other("ExpandedNodeId")
            }
            19 => OpcValue::UInt(u64::from(self.u32()?)),
            20 => {
                self.skip(2)?;
                OpcValue::Text(self.string()?.unwrap_or_default())
            }
            21 => OpcValue::Text(self.localized_text()?.unwrap_or_default()),
            22 => {
                self.extension_object()?;
                OpcValue::Other("structure")
            }
            n => {
                return Err(ProtoError::protocol(format!(
                    "the server sent a value of a type this sensor cannot read (type {n})"
                )));
            }
        })
    }

    fn peek(&self) -> Result<u8, ProtoError> {
        self.buf.get(self.pos).copied().ok_or_else(short)
    }

    fn variant(&mut self) -> Result<Option<OpcValue>, ProtoError> {
        let mask = self.u8()?;
        let ty = mask & 0x3f;
        if ty == 0 {
            return Ok(None);
        }
        if mask & 0x80 != 0 {
            let n = self.count()?;
            let mut first = None;
            for _ in 0..n {
                let v = self.scalar(ty)?;
                first = first.or(Some(v));
            }
            if mask & 0x40 != 0 {
                for _ in 0..self.count()? {
                    self.skip(4)?;
                }
            }
            let name = match first {
                Some(OpcValue::Bool(_)) => "Boolean",
                Some(OpcValue::Int(_)) => "integer",
                Some(OpcValue::UInt(_)) => "unsigned integer",
                Some(OpcValue::Float(_)) => "floating point",
                Some(OpcValue::Text(_)) => "text",
                _ => "values",
            };
            return Ok(Some(OpcValue::Array(name)));
        }
        self.scalar(ty).map(Some)
    }

    fn data_value(&mut self) -> Result<OpcReading, ProtoError> {
        let mask = self.u8()?;
        let value = if mask & 0x01 != 0 {
            self.variant()?
        } else {
            None
        };
        let status = if mask & 0x02 != 0 { self.u32()? } else { 0 };
        if mask & 0x04 != 0 {
            self.skip(8)?;
        }
        if mask & 0x10 != 0 {
            self.skip(2)?;
        }
        if mask & 0x08 != 0 {
            self.skip(8)?;
        }
        if mask & 0x20 != 0 {
            self.skip(2)?;
        }
        Ok(OpcReading { status, value })
    }
}

// ---------------------------------------------------------------- messages

/// Read one message from the stream and return its type, and for MSG and OPN its chunks put
/// together. For MSG the result starts at the sequence header's end, that is at the node id of the
/// body; for OPN likewise.
async fn read_message<S: AsyncRead + Unpin>(s: &mut S) -> Result<([u8; 3], Vec<u8>), ProtoError> {
    let mut body = Vec::new();
    let mut kind = [0u8; 3];
    loop {
        let mut head = [0u8; 8];
        s.read_exact(&mut head).await.map_err(|e| match e.kind() {
            std::io::ErrorKind::UnexpectedEof => ProtoError::protocol(
                "the server closed the connection; is this an OPC UA port (opc.tcp)?",
            ),
            _ => io_error("read from the OPC UA server", &e),
        })?;
        kind.copy_from_slice(&head[0..3]);
        let chunk = head[3];
        let size = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as usize;
        if !matches!(&kind, b"ACK" | b"ERR" | b"OPN" | b"MSG" | b"CLO") || size < 8 {
            return Err(ProtoError::protocol(
                "the server answered with something that is not OPC UA binary; is this an OPC UA \
                 port (opc.tcp), and not HTTPS or a gateway?",
            ));
        }
        if body.len() + size > MAX_MESSAGE {
            return Err(ProtoError::protocol(format!(
                "the server's answer is larger than the {MAX_MESSAGE} bytes this sensor reads"
            )));
        }
        let mut part = vec![0u8; size - 8];
        s.read_exact(&mut part)
            .await
            .map_err(|e| io_error("read from the OPC UA server", &e))?;
        if &kind == b"ERR" {
            let mut d = Dec::new(&part);
            let code = d.u32()?;
            let reason = d.string()?.unwrap_or_default();
            return Err(ProtoError::protocol(format!(
                "the server refused the connection: {}{}",
                status_text(code),
                if reason.is_empty() {
                    String::new()
                } else {
                    format!(" ({reason})")
                }
            )));
        }
        match chunk {
            b'A' => {
                return Err(ProtoError::protocol(
                    "the server aborted its answer part way",
                ));
            }
            b'C' | b'F' => {}
            _ => {
                return Err(ProtoError::protocol(
                    "the server sent an unknown chunk type",
                ));
            }
        }
        // A MSG chunk carries its channel id, token id, sequence number and request id (16 bytes)
        // before the body; later chunks of one message repeat them.
        if &kind == b"MSG" {
            if part.len() < 16 {
                return Err(short());
            }
            body.extend_from_slice(&part[16..]);
        } else {
            body.extend_from_slice(&part);
        }
        if chunk == b'F' {
            return Ok((kind, body));
        }
    }
}

async fn send<S: AsyncWrite + Unpin>(s: &mut S, bytes: &[u8]) -> Result<(), ProtoError> {
    s.write_all(bytes)
        .await
        .map_err(|e| io_error("send to the OPC UA server", &e))?;
    s.flush()
        .await
        .map_err(|e| io_error("send to the OPC UA server", &e))
}

/// The response to a service call: its body checked to be of the type expected, or the service
/// fault the server sent in its place.
fn expect(body: &[u8], id: u32, what: &str) -> Result<usize, ProtoError> {
    let mut d = Dec::new(body);
    let got = d.node_id()?;
    if got == NodeId::numeric(0, id) {
        return Ok(d.pos);
    }
    if got == NodeId::numeric(0, ID_SERVICE_FAULT) {
        let result = d.response_header()?;
        return Err(fault(result, what));
    }
    Err(ProtoError::protocol(format!(
        "the server answered {what} with a message of another type ({})",
        got.text()
    )))
}

fn fault(code: u32, what: &str) -> ProtoError {
    let text = format!("the server refused {what}: {}", status_text(code));
    match code {
        0x801F_0000 | 0x8020_0000 | 0x8021_0000 => ProtoError::auth(text),
        _ => ProtoError::protocol(text),
    }
}

struct Endpoint {
    none_mode: bool,
    anonymous_policy: Option<String>,
}

fn parse_endpoints(d: &mut Dec<'_>) -> Result<Vec<Endpoint>, ProtoError> {
    let mut out = Vec::new();
    for _ in 0..d.count()? {
        d.string()?; // endpoint url
        // The server's application description.
        d.string()?;
        d.string()?;
        d.localized_text()?;
        d.skip(4)?;
        d.string()?;
        d.string()?;
        for _ in 0..d.count()? {
            d.string()?;
        }
        d.byte_string()?; // certificate
        let mode = d.u32()?;
        let policy = d.string()?.unwrap_or_default();
        let mut anonymous = None;
        for _ in 0..d.count()? {
            let id = d.string()?.unwrap_or_default();
            let kind = d.u32()?;
            d.string()?;
            d.string()?;
            d.string()?;
            if kind == 0 && anonymous.is_none() {
                anonymous = Some(id);
            }
        }
        d.string()?; // transport profile
        d.skip(1)?; // security level
        out.push(Endpoint {
            none_mode: mode == 1 && policy == NONE_POLICY,
            anonymous_policy: anonymous,
        });
    }
    Ok(out)
}

async fn converse<S>(
    s: &mut S,
    req: &OpcUaRequest,
    connect: Duration,
) -> Result<OpcUaReply, ProtoError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let started = Instant::now();
    send(s, &hello(&req.endpoint_url)).await?;
    let (kind, _) = read_message(s).await?;
    if &kind != b"ACK" {
        return Err(ProtoError::protocol(
            "the server did not acknowledge the handshake",
        ));
    }

    // OpenSecureChannel with security None.
    let mut ch = Channel {
        id: 0,
        token: 0,
        sequence: 0,
        request: 0,
        timeout_ms: req.timeout.as_millis().min(u128::from(u32::MAX)) as u32,
    };
    let mut e = Enc::default();
    e.node_id(&NodeId::numeric(0, ID_OPEN_REQUEST));
    ch.header(&mut e, None);
    e.u32(0); // client protocol version
    e.u32(0); // issue a new token
    e.u32(1); // security mode None
    e.bytes(None);
    e.u32(600_000);
    let mut open = Enc::default();
    open.0.extend_from_slice(b"OPNF");
    let mut inner = Enc::default();
    inner.u32(0);
    inner.string(Some(NONE_POLICY));
    inner.bytes(None);
    inner.bytes(None);
    ch.sequence += 1;
    inner.u32(ch.sequence);
    inner.u32(ch.request);
    inner.0.extend_from_slice(&e.0);
    open.u32((8 + inner.0.len()) as u32);
    open.0.extend_from_slice(&inner.0);
    send(s, &open.0).await?;
    let (kind, body) = read_message(s).await?;
    if &kind != b"OPN" {
        return Err(ProtoError::protocol(
            "the server did not answer OpenSecureChannel",
        ));
    }
    // The asymmetric security header and the sequence header come before the body.
    let mut d = Dec::new(&body);
    let channel_id = d.u32()?;
    d.string()?;
    d.byte_string()?;
    d.byte_string()?;
    d.skip(8)?;
    let at = d.pos;
    let used = expect(&body[at..], ID_OPEN_RESPONSE, "OpenSecureChannel")?;
    let mut d = Dec::new(&body[at + used..]);
    let result = d.response_header()?;
    if result != 0 {
        return Err(fault(result, "to open a secure channel"));
    }
    d.skip(4)?; // server protocol version
    let _channel = d.u32()?;
    ch.id = channel_id;
    ch.token = d.u32()?;

    // CreateSession.
    let nonce = random_bytes::<32>()?;
    let mut e = Enc::default();
    e.node_id(&NodeId::numeric(0, ID_CREATE_SESSION_REQUEST));
    ch.header(&mut e, None);
    e.string(Some("urn:probeward:monitor"));
    e.string(Some("urn:probeward"));
    e.u8(2);
    e.string(Some("Probeward"));
    e.u32(1); // client application
    e.string(None);
    e.string(None);
    e.i32(-1);
    e.string(None); // server uri
    e.string(Some(&req.endpoint_url));
    e.string(Some("probeward"));
    e.bytes(Some(&nonce));
    e.bytes(None);
    e.f64(30_000.0);
    e.u32(0);
    send(s, &ch.message(b"MSG", &e.0)).await?;
    let (kind, body) = read_message(s).await?;
    if &kind != b"MSG" {
        return Err(ProtoError::protocol(
            "the server did not answer CreateSession",
        ));
    }
    let used = expect(&body, ID_CREATE_SESSION_RESPONSE, "CreateSession")?;
    let mut d = Dec::new(&body[used..]);
    let result = d.response_header()?;
    if result != 0 {
        return Err(fault(result, "to create a session"));
    }
    d.node_id()?; // session id
    // The token goes back exactly as it came: it may be an opaque identifier that a NodeId here
    // would not hold.
    let at = d.pos;
    d.node_id()?;
    let auth_token = body[used + at..used + d.pos].to_vec();
    d.skip(8)?; // revised timeout
    d.byte_string()?;
    d.byte_string()?;
    let endpoints = parse_endpoints(&mut d)?;
    let policy = endpoints
        .iter()
        .filter(|e| e.none_mode)
        .find_map(|e| e.anonymous_policy.clone());
    let Some(policy) = policy else {
        return Err(ProtoError::auth(
            "the server does not offer anonymous access with security None; this sensor needs \
             an endpoint with security mode None that allows anonymous users",
        ));
    };

    // ActivateSession as the anonymous user.
    let mut e = Enc::default();
    e.node_id(&NodeId::numeric(0, ID_ACTIVATE_REQUEST));
    ch.header(&mut e, Some(&auth_token));
    e.string(None);
    e.bytes(None);
    e.i32(-1);
    e.i32(-1);
    e.node_id(&NodeId::numeric(0, ID_ANONYMOUS_TOKEN));
    e.u8(1);
    let mut token = Enc::default();
    token.string(Some(&policy));
    e.i32(token.0.len() as i32);
    e.0.extend_from_slice(&token.0);
    e.string(None);
    e.bytes(None);
    send(s, &ch.message(b"MSG", &e.0)).await?;
    let (_, body) = read_message(s).await?;
    let used = expect(&body, ID_ACTIVATE_RESPONSE, "ActivateSession")?;
    let result = Dec::new(&body[used..]).response_header()?;
    if result != 0 {
        return Err(fault(result, "to activate the session"));
    }
    let session = started.elapsed();

    // Read the Value attribute of every node.
    let read_started = Instant::now();
    let mut e = Enc::default();
    e.node_id(&NodeId::numeric(0, ID_READ_REQUEST));
    ch.header(&mut e, Some(&auth_token));
    e.f64(0.0);
    e.u32(3); // return no timestamps
    e.i32(req.nodes.len() as i32);
    for n in &req.nodes {
        e.node_id(n);
        e.u32(13); // the Value attribute
        e.string(None);
        e.u16(0);
        e.string(None);
    }
    send(s, &ch.message(b"MSG", &e.0)).await?;
    let (_, body) = read_message(s).await?;
    let used = expect(&body, ID_READ_RESPONSE, "the read")?;
    let mut d = Dec::new(&body[used..]);
    let result = d.response_header()?;
    if result != 0 {
        return Err(fault(result, "the read"));
    }
    let n = d.count()?;
    if n != req.nodes.len() {
        return Err(ProtoError::protocol(format!(
            "asked for {} values and the server sent {n}",
            req.nodes.len()
        )));
    }
    let mut readings = Vec::with_capacity(n);
    for _ in 0..n {
        readings.push(d.data_value()?);
    }
    let read = read_started.elapsed();

    // Close politely so that the server frees the session now and not when it times out.
    let mut e = Enc::default();
    e.node_id(&NodeId::numeric(0, ID_CLOSE_SESSION_REQUEST));
    ch.header(&mut e, Some(&auth_token));
    e.u8(1);
    if send(s, &ch.message(b"MSG", &e.0)).await.is_ok() {
        let _ = tokio::time::timeout(Duration::from_millis(300), read_message(s)).await;
        let mut e = Enc::default();
        e.node_id(&NodeId::numeric(0, ID_CLOSE_CHANNEL_REQUEST));
        ch.header(&mut e, None);
        let _ = send(s, &ch.message(b"CLO", &e.0)).await;
    }
    Ok(OpcUaReply {
        connect,
        session,
        read,
        readings,
    })
}

#[async_trait]
impl OpcUaClient for SystemOpcUa {
    async fn read(&self, req: &OpcUaRequest) -> Result<OpcUaReply, ProtoError> {
        let started = Instant::now();
        let work = async {
            let mut tcp = tokio::net::TcpStream::connect(req.addr)
                .await
                .map_err(|e| io_error(&format!("connect to {}", req.addr), &e))?;
            let _ = tcp.set_nodelay(true);
            converse(&mut tcp, req, started.elapsed()).await
        };
        match tokio::time::timeout(req.timeout, work).await {
            Ok(r) => r,
            Err(_) => Err(ProtoError::timeout(format!(
                "the OPC UA server at {} did not finish within {} ms",
                req.addr,
                req.timeout.as_millis()
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_ids_in_text() {
        assert_eq!(NodeId::parse("i=2259").unwrap(), NodeId::numeric(0, 2259));
        assert_eq!(
            NodeId::parse("ns=2;s=Boiler/Temp").unwrap(),
            NodeId {
                namespace: 2,
                id: Identifier::Text("Boiler/Temp".into())
            }
        );
        assert_eq!(NodeId::parse("ns=3;i=7").unwrap().text(), "ns=3;i=7");
        let g = "72962b91-fa75-4ae6-8d28-b404dc7daf63";
        assert_eq!(
            NodeId::parse(&format!("ns=1;g={g}")).unwrap().text(),
            format!("ns=1;g={g}")
        );
        for bad in [
            "",
            "2259",
            "ns=x;i=1",
            "ns=1",
            "i=-1",
            "s=",
            "b=AAAA",
            "q=1",
            "ns=70000;i=1",
        ] {
            assert!(NodeId::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn node_ids_encode_compactly() {
        let enc = |n: &NodeId| {
            let mut e = Enc::default();
            e.node_id(n);
            e.0
        };
        assert_eq!(enc(&NodeId::numeric(0, 85)), [0, 85]);
        assert_eq!(enc(&NodeId::numeric(2, 1001)), [1, 2, 0xe9, 0x03]);
        assert_eq!(
            enc(&NodeId::numeric(2, 100_000)),
            [2, 2, 0, 0xa0, 0x86, 1, 0]
        );
        let mut d = Dec::new(&[3, 2, 0, 3, 0, 0, 0, b'a', b'b', b'c']);
        assert_eq!(d.node_id().unwrap().text(), "ns=2;s=abc");
    }

    #[test]
    fn variants_decode() {
        // Double 21.5, little endian.
        let mut b = vec![11u8];
        b.extend_from_slice(&21.5f64.to_le_bytes());
        assert_eq!(Dec::new(&b).variant().unwrap(), Some(OpcValue::Float(21.5)));
        // A data value with a value and a bad status: mask 0b11.
        let b = [3u8, 6, 0x2a, 0, 0, 0, 0, 0, 0x34, 0x80];
        let r = Dec::new(&b).data_value().unwrap();
        assert_eq!(r.value, Some(OpcValue::Int(42)));
        assert_eq!(r.status, 0x8034_0000);
        // Int32 array of two.
        let b = [6u8 | 0x80, 2, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0];
        assert_eq!(
            Dec::new(&b).variant().unwrap(),
            Some(OpcValue::Array("integer"))
        );
        // A count that the bytes cannot hold.
        let b = [6u8 | 0x80, 0xff, 0xff, 0xff, 0x7f];
        assert!(Dec::new(&b).variant().is_err());
        assert!(status_text(0x8034_0000).starts_with("BadNodeIdUnknown"));
    }
}
