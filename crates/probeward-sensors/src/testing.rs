//! Scripted protocol clients for tests, here and in the crates that drive sensors.
//!
//! Nothing in this module touches the network.

use crate::error::ProtoError;
use crate::proto::Clients;
use crate::proto::db::{DbClient, DbRequest, DbResult};
use crate::proto::dhcp::{DhcpClient, DhcpDiscover, DhcpOffer};
use crate::proto::dns::{DnsAnswer, DnsClient, DnsQuery};
use crate::proto::exec::{ExecClient, ExecRequest, ExecResult};
use crate::proto::flow::{FlowBatch, FlowClient, FlowQuery};
use crate::proto::ftp::{FtpClient, FtpOutcome, FtpRequest};
use crate::proto::http::{HttpClient, HttpRequest, HttpResponse};
use crate::proto::icmp::{IcmpClient, PingRequest};
use crate::proto::kube::{KubeClient, KubeEndpoint, KubeResponse};
use crate::proto::ldap::{LdapClient, LdapRequest, LdapResponse};
use crate::proto::mail::{
    FoundMessage, MailCheck, MailCheckRequest, MailClient, MailSession, MailboxRequest, Receipt,
    SubmitRequest,
};
use crate::proto::modbus::{ModbusClient, ModbusReply, ModbusRequest};
use crate::proto::mqtt::{MqttClient, MqttReply, MqttRequest};
use crate::proto::ntp::{NtpClient, NtpQuery, NtpReply};
use crate::proto::opcua::{OpcUaClient, OpcUaReply, OpcUaRequest};
use crate::proto::qos::{QosClient, QosRequest, QosResult};
use crate::proto::radius::{RadiusClient, RadiusReply, RadiusRequest};
use crate::proto::receiver::{Received, ReceiverBatch, ReceiverClient, ReceiverQuery};
use crate::proto::remote::RemoteItem;
use crate::proto::sftp::{SftpClient, SftpOutcome, SftpRequest};
use crate::proto::sip::{SipClient, SipReply, SipRequest};
use crate::proto::snmp::{Oid, SnmpClient, SnmpSession, SnmpValue, SnmpVarbind, SnmpVersion};
use crate::proto::ssh::{HOST_KEY_CHANGED, SshClient, SshExecRequest, SshExecResult};
use crate::proto::tcp::{BannerRead, TcpClient, TcpConnection};
use crate::proto::tls::{TlsClient, TlsPeer};
use crate::proto::traceroute::{TraceRequest, TraceResult, TracerouteClient};
use crate::proto::web::{WebClient, WebRequest, WebResponse};
use crate::proto::winrm::{
    QueryResults, WinrmClient, WinrmProbe, WinrmTarget, WmiObject, WqlQuery,
};
use crate::sensor::PollContext;
use async_trait::async_trait;
use probeward_model::{Credential, PollTarget, Timestamp};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// A queue of scripted answers. Once only one is left it repeats.
pub struct Script<T: Clone>(Mutex<VecDeque<T>>);

impl<T: Clone> Script<T> {
    pub fn new(items: impl IntoIterator<Item = T>) -> Self {
        Script(Mutex::new(items.into_iter().collect()))
    }
    pub fn next(&self) -> Option<T> {
        let mut q = lock(&self.0);
        if q.len() > 1 {
            q.pop_front()
        } else {
            q.front().cloned()
        }
    }
    pub fn push(&self, item: T) {
        lock(&self.0).push_back(item);
    }
}

pub struct FakeIcmp {
    pub script: Script<Result<Vec<Option<Duration>>, ProtoError>>,
    pub requests: Mutex<Vec<PingRequest>>,
}

impl FakeIcmp {
    pub fn new(items: impl IntoIterator<Item = Result<Vec<Option<Duration>>, ProtoError>>) -> Self {
        Self {
            script: Script::new(items),
            requests: Mutex::default(),
        }
    }
}

#[async_trait]
impl IcmpClient for FakeIcmp {
    async fn ping(&self, req: &PingRequest) -> Result<Vec<Option<Duration>>, ProtoError> {
        lock(&self.requests).push(req.clone());
        self.script
            .next()
            .unwrap_or_else(|| Err(ProtoError::internal("no scripted ICMP answer")))
    }
}

/// Answers per port; an unscripted port refuses the connection.
#[derive(Default)]
pub struct FakeTcp {
    pub ports: Mutex<HashMap<u16, Result<TcpConnection, ProtoError>>>,
}

impl FakeTcp {
    pub fn open(self, port: u16, connect: Duration, banner: Option<&str>) -> Self {
        lock(&self.ports).insert(
            port,
            Ok(TcpConnection {
                connect_time: connect,
                banner: banner.map(|b| b.as_bytes().to_vec()),
            }),
        );
        self
    }
    pub fn fail(self, port: u16, e: ProtoError) -> Self {
        lock(&self.ports).insert(port, Err(e));
        self
    }
}

#[async_trait]
impl TcpClient for FakeTcp {
    async fn connect(
        &self,
        addr: SocketAddr,
        _timeout: Duration,
        banner: Option<BannerRead>,
    ) -> Result<TcpConnection, ProtoError> {
        match lock(&self.ports).get(&addr.port()) {
            Some(Ok(c)) => Ok(TcpConnection {
                connect_time: c.connect_time,
                banner: banner.map(|_| c.banner.clone().unwrap_or_default()),
            }),
            Some(Err(e)) => Err(e.clone()),
            None => Err(ProtoError::unreachable(format!(
                "connect to {addr}: connection refused"
            ))),
        }
    }
}

/// Answers per URL, in order; records every request it saw.
#[derive(Default)]
pub struct FakeHttp {
    pub routes: Mutex<HashMap<String, VecDeque<Result<HttpResponse, ProtoError>>>>,
    pub seen: Mutex<Vec<HttpRequest>>,
}

impl FakeHttp {
    pub fn route(self, url: &str, answer: Result<HttpResponse, ProtoError>) -> Self {
        lock(&self.routes)
            .entry(url.to_owned())
            .or_default()
            .push_back(answer);
        self
    }
}

pub fn http_response(status: u16, ms: u64) -> HttpResponse {
    HttpResponse {
        status,
        location: None,
        body_bytes: None,
        elapsed: Duration::from_millis(ms),
        peer_certificates: Vec::new(),
    }
}

#[async_trait]
impl HttpClient for FakeHttp {
    async fn request(&self, req: &HttpRequest) -> Result<HttpResponse, ProtoError> {
        lock(&self.seen).push(req.clone());
        let mut routes = lock(&self.routes);
        match routes.get_mut(&req.url) {
            Some(q) if q.len() > 1 => q
                .pop_front()
                .unwrap_or_else(|| Err(ProtoError::internal("empty"))),
            Some(q) => q
                .front()
                .cloned()
                .unwrap_or_else(|| Err(ProtoError::internal("empty"))),
            None => Err(ProtoError::unreachable(format!(
                "no scripted route for {}",
                req.url
            ))),
        }
    }
}

pub struct FakeTls(pub Mutex<Result<TlsPeer, ProtoError>>);

impl FakeTls {
    pub fn chain(der: Vec<Vec<u8>>) -> Self {
        FakeTls(Mutex::new(Ok(TlsPeer {
            chain_der: der,
            protocol: Some("TLSv1_3".into()),
        })))
    }
    pub fn failing(e: ProtoError) -> Self {
        FakeTls(Mutex::new(Err(e)))
    }
}

#[async_trait]
impl TlsClient for FakeTls {
    async fn peer_chain(
        &self,
        _addr: SocketAddr,
        _server_name: Option<&str>,
        _timeout: Duration,
    ) -> Result<TlsPeer, ProtoError> {
        lock(&self.0).clone()
    }
}

/// An in-memory agent. Edit `data` between polls to simulate counters moving or an
/// interface disappearing.
#[derive(Clone)]
pub struct FakeSnmp {
    pub data: Arc<Mutex<BTreeMap<Oid, SnmpValue>>>,
    /// When set, `open` and every request fail with this.
    pub failure: Arc<Mutex<Option<ProtoError>>>,
    pub version: SnmpVersion,
    /// Credentials the agent accepts, as `Credential::kind()` plus a secret check is out of
    /// scope here: when set, any other credential kind is a timeout, as a wrong community is.
    pub accepts: Option<&'static str>,
}

impl FakeSnmp {
    pub fn new(rows: impl IntoIterator<Item = (Oid, SnmpValue)>) -> Self {
        Self {
            data: Arc::new(Mutex::new(rows.into_iter().collect())),
            failure: Arc::default(),
            version: SnmpVersion::V2c,
            accepts: None,
        }
    }

    /// Replay an `snmpwalk -On` recording.
    pub fn from_walk(text: &str) -> Self {
        Self::new(parse_walk(text))
    }

    pub fn set(&self, oid: &str, value: SnmpValue) {
        if let Some(o) = Oid::parse(oid) {
            lock(&self.data).insert(o, value);
        }
    }

    pub fn remove(&self, oid: &str) {
        if let Some(o) = Oid::parse(oid) {
            lock(&self.data).remove(&o);
        }
    }

    pub fn remove_subtree(&self, prefix: &str) {
        if let Some(p) = Oid::parse(prefix) {
            lock(&self.data).retain(|o, _| !o.starts_with(&p));
        }
    }

    pub fn get_value(&self, oid: &str) -> Option<SnmpValue> {
        Oid::parse(oid).and_then(|o| lock(&self.data).get(&o).cloned())
    }

    pub fn fail_with(&self, e: Option<ProtoError>) {
        *lock(&self.failure) = e;
    }
}

struct FakeSession(FakeSnmp);

#[async_trait]
impl SnmpClient for FakeSnmp {
    async fn open(
        &self,
        _addr: SocketAddr,
        credential: &Credential,
        _timeout: Duration,
    ) -> Result<Box<dyn SnmpSession>, ProtoError> {
        if let Some(e) = lock(&self.failure).clone() {
            return Err(e);
        }
        if let Some(kind) = self.accepts
            && credential.kind() != kind
        {
            return Err(ProtoError::timeout("no SNMP answer"));
        }
        let mut s = self.clone();
        s.version = match credential {
            Credential::SnmpV3 { .. } => SnmpVersion::V3,
            _ => SnmpVersion::V2c,
        };
        Ok(Box::new(FakeSession(s)))
    }
}

#[async_trait]
impl SnmpSession for FakeSession {
    fn version(&self) -> SnmpVersion {
        self.0.version
    }
    async fn get(&self, oids: &[Oid]) -> Result<Vec<SnmpVarbind>, ProtoError> {
        if let Some(e) = lock(&self.0.failure).clone() {
            return Err(e);
        }
        let data = lock(&self.0.data);
        Ok(oids
            .iter()
            .map(|o| {
                let value = data.get(o).cloned().unwrap_or_else(|| {
                    // An unknown instance below a known column is noSuchInstance; a column
                    // the agent has nothing under is noSuchObject.
                    if data
                        .keys()
                        .any(|k| k.starts_with(&Oid(o.0[..o.0.len().saturating_sub(1)].to_vec())))
                    {
                        SnmpValue::NoSuchInstance
                    } else {
                        SnmpValue::NoSuchObject
                    }
                });
                SnmpVarbind {
                    oid: o.clone(),
                    value,
                }
            })
            .collect())
    }
    async fn walk(&self, root: &Oid) -> Result<Vec<SnmpVarbind>, ProtoError> {
        if let Some(e) = lock(&self.0.failure).clone() {
            return Err(e);
        }
        let data = lock(&self.0.data);
        Ok(data
            .range(root.clone()..)
            .take_while(|(o, _)| o.starts_with(root))
            .map(|(o, v)| SnmpVarbind {
                oid: o.clone(),
                value: v.clone(),
            })
            .collect())
    }
}

/// What a [`CountingSnmp`] saw.
#[derive(Clone, Default, Debug, PartialEq)]
pub struct SnmpRequests {
    pub sessions: usize,
    /// GET requests, and the objects they asked for in order.
    pub gets: usize,
    pub objects: Vec<Oid>,
    /// Walked subtrees, in order.
    pub walks: Vec<Oid>,
}

/// Wraps an SNMP client and records every request, to test what discovery costs a device.
#[derive(Clone)]
pub struct CountingSnmp {
    inner: Arc<dyn SnmpClient>,
    seen: Arc<Mutex<SnmpRequests>>,
}

impl CountingSnmp {
    pub fn new(inner: Arc<dyn SnmpClient>) -> Self {
        Self {
            inner,
            seen: Arc::default(),
        }
    }
    pub fn requests(&self) -> SnmpRequests {
        lock(&self.seen).clone()
    }
    pub fn reset(&self) {
        *lock(&self.seen) = SnmpRequests::default();
    }
}

struct CountingSession {
    inner: Box<dyn SnmpSession>,
    seen: Arc<Mutex<SnmpRequests>>,
}

#[async_trait]
impl SnmpClient for CountingSnmp {
    async fn open(
        &self,
        addr: SocketAddr,
        credential: &Credential,
        timeout: Duration,
    ) -> Result<Box<dyn SnmpSession>, ProtoError> {
        lock(&self.seen).sessions += 1;
        let inner = self.inner.open(addr, credential, timeout).await?;
        Ok(Box::new(CountingSession {
            inner,
            seen: self.seen.clone(),
        }))
    }
}

#[async_trait]
impl SnmpSession for CountingSession {
    fn version(&self) -> SnmpVersion {
        self.inner.version()
    }
    async fn get(&self, oids: &[Oid]) -> Result<Vec<SnmpVarbind>, ProtoError> {
        {
            let mut s = lock(&self.seen);
            s.gets += 1;
            s.objects.extend(oids.iter().cloned());
        }
        self.inner.get(oids).await
    }
    async fn walk(&self, root: &Oid) -> Result<Vec<SnmpVarbind>, ProtoError> {
        lock(&self.seen).walks.push(root.clone());
        self.inner.walk(root).await
    }
}

/// Parse an `snmprec` recording (`oid|type|value` per line, the format of the SNMP simulator
/// used by many monitoring projects for their device fixtures). Types: 2 integer, 4 text, 4x
/// hex text, 5 null, 6 object identifier, 64 IP address, 65 counter, 66 gauge, 67 time ticks,
/// 68 opaque, 70 64-bit counter. Lines it does not understand are skipped.
pub fn parse_snmprec(text: &str) -> Vec<(Oid, SnmpValue)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut parts = line.splitn(3, '|');
        let (Some(oid), Some(ty), Some(raw)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        let Some(oid) = Oid::parse(oid.trim()) else {
            continue;
        };
        let hex = |s: &str| -> Option<Vec<u8>> {
            let s = s.trim();
            if !s.len().is_multiple_of(2) {
                return None;
            }
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
                .collect()
        };
        let value = match ty.trim() {
            "2" => raw.trim().parse().ok().map(SnmpValue::Integer),
            "4" => Some(SnmpValue::OctetString(raw.as_bytes().to_vec())),
            "4x" => hex(raw).map(SnmpValue::OctetString),
            "5" => Some(SnmpValue::Null),
            "6" => Oid::parse(raw.trim()).map(SnmpValue::ObjectId),
            "64" => raw
                .trim()
                .parse::<Ipv4Addr>()
                .ok()
                .map(|a| SnmpValue::IpAddress(a.octets()))
                .or_else(|| {
                    hex(raw)
                        .and_then(|b| <[u8; 4]>::try_from(b).ok())
                        .map(SnmpValue::IpAddress)
                }),
            "64x" => hex(raw)
                .and_then(|b| <[u8; 4]>::try_from(b).ok())
                .map(SnmpValue::IpAddress),
            "65" => raw.trim().parse().ok().map(SnmpValue::Counter32),
            "66" => raw.trim().parse().ok().map(SnmpValue::Gauge32),
            "67" => raw.trim().parse().ok().map(SnmpValue::TimeTicks),
            "68" => Some(SnmpValue::Opaque(raw.as_bytes().to_vec())),
            "68x" => hex(raw).map(SnmpValue::Opaque),
            "70" => raw.trim().parse().ok().map(SnmpValue::Counter64),
            _ => None,
        };
        if let Some(v) = value {
            out.push((oid, v));
        }
    }
    out
}

/// Parse `snmpwalk -On -Oe -OU -Ot` output (the format the fixtures are recorded in).
/// Lines it does not understand are skipped, like a real walk's trailing "No more variables".
pub fn parse_walk(text: &str) -> Vec<(Oid, SnmpValue)> {
    let mut out: Vec<(Oid, SnmpValue)> = Vec::new();
    let mut current: Option<(Oid, String)> = None;
    let flush = |cur: &mut Option<(Oid, String)>, out: &mut Vec<(Oid, SnmpValue)>| {
        if let Some((oid, raw)) = cur.take()
            && let Some(v) = parse_value(&raw)
        {
            out.push((oid, v));
        }
    };
    for line in text.lines() {
        if line.starts_with('.')
            && let Some((o, v)) = line.split_once(" = ")
            && let Some(oid) = Oid::parse(o)
        {
            flush(&mut current, &mut out);
            current = Some((oid, v.to_owned()));
        } else if let Some((_, raw)) = current.as_mut() {
            // A string value that contains a newline.
            raw.push('\n');
            raw.push_str(line);
        }
    }
    flush(&mut current, &mut out);
    out
}

fn parse_value(raw: &str) -> Option<SnmpValue> {
    if raw.starts_with("No Such Object") {
        return Some(SnmpValue::NoSuchObject);
    }
    if raw.starts_with("No Such Instance") {
        return Some(SnmpValue::NoSuchInstance);
    }
    if raw.starts_with("No more variables") {
        return Some(SnmpValue::EndOfMibView);
    }
    let (ty, val) = raw
        .split_once(": ")
        .unwrap_or((raw.trim_end_matches(':'), ""));
    let num = |s: &str| {
        s.split_whitespace()
            .next()
            .and_then(|t| t.trim_matches(|c| c == '(' || c == ')').parse::<i64>().ok())
    };
    Some(match ty {
        "INTEGER" => SnmpValue::Integer(num(val)?),
        "Counter32" => SnmpValue::Counter32(u32::try_from(num(val)?).ok()?),
        "Counter64" => SnmpValue::Counter64(val.split_whitespace().next()?.parse().ok()?),
        "Gauge32" | "Unsigned32" => SnmpValue::Gauge32(u32::try_from(num(val)?).ok()?),
        "Timeticks" => SnmpValue::TimeTicks(u32::try_from(num(val)?).ok()?),
        "STRING" => SnmpValue::OctetString(unquote(val).into_bytes()),
        "Hex-STRING" => SnmpValue::OctetString(
            val.split_whitespace()
                .filter_map(|h| u8::from_str_radix(h, 16).ok())
                .collect(),
        ),
        "OID" => SnmpValue::ObjectId(Oid::parse(val.trim())?),
        "IpAddress" => {
            let ip: Ipv4Addr = val.trim().parse().ok()?;
            SnmpValue::IpAddress(ip.octets())
        }
        "Opaque" => SnmpValue::Opaque(Vec::new()),
        _ => return None,
    })
}

fn unquote(s: &str) -> String {
    let t = s.trim_end();
    t.strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .unwrap_or(t)
        .to_owned()
}

/// A scripted SSH host. Commands are matched by prefix. Like the real client it refuses
/// a host key that differs from the one the caller expects before running anything.
pub struct FakeSsh {
    pub host_key: Mutex<String>,
    pub commands: Mutex<Vec<(String, Result<SshExecResult, ProtoError>)>>,
    pub auth_ok: Mutex<bool>,
    pub executed: Mutex<Vec<String>>,
}

impl FakeSsh {
    pub fn new(host_key: &str) -> Self {
        Self {
            host_key: Mutex::new(host_key.to_owned()),
            commands: Mutex::default(),
            auth_ok: Mutex::new(true),
            executed: Mutex::default(),
        }
    }
    pub fn on(self, prefix: &str, stdout: &str) -> Self {
        let r = SshExecResult {
            stdout: stdout.to_owned(),
            stderr: String::new(),
            exit_status: Some(0),
            host_key: lock(&self.host_key).clone(),
        };
        lock(&self.commands).push((prefix.to_owned(), Ok(r)));
        self
    }
    pub fn on_result(self, prefix: &str, r: Result<SshExecResult, ProtoError>) -> Self {
        lock(&self.commands).push((prefix.to_owned(), r));
        self
    }
    pub fn set_host_key(&self, key: &str) {
        *lock(&self.host_key) = key.to_owned();
    }
}

#[async_trait]
impl SshClient for FakeSsh {
    async fn exec(&self, req: &SshExecRequest) -> Result<SshExecResult, ProtoError> {
        let key = lock(&self.host_key).clone();
        if let Some(expected) = &req.expected_host_key
            && *expected != key
        {
            return Err(ProtoError::protocol(format!(
                "{HOST_KEY_CHANGED}: {} now presents {key} but {expected} was recorded",
                req.addr
            )));
        }
        if !*lock(&self.auth_ok) {
            return Err(ProtoError::auth(format!(
                "{} rejected the SSH credential",
                req.addr
            )));
        }
        lock(&self.executed).push(req.command.clone());
        let commands = lock(&self.commands);
        match commands
            .iter()
            .find(|(p, _)| req.command.contains(p.as_str()))
        {
            Some((_, Ok(r))) => Ok(SshExecResult {
                host_key: key,
                ..r.clone()
            }),
            Some((_, Err(e))) => Err(e.clone()),
            None => Ok(SshExecResult {
                stdout: String::new(),
                stderr: format!("sh: {}: not found", req.command),
                exit_status: Some(127),
                host_key: key,
            }),
        }
    }
}

/// Web answers per URL, in order (the last one repeats); records every request it saw.
#[derive(Default)]
pub struct FakeWeb {
    pub routes: Mutex<HashMap<String, VecDeque<Result<WebResponse, ProtoError>>>>,
    pub seen: Mutex<Vec<WebRequest>>,
}

impl FakeWeb {
    pub fn route(self, url: &str, answer: Result<WebResponse, ProtoError>) -> Self {
        lock(&self.routes)
            .entry(url.to_owned())
            .or_default()
            .push_back(answer);
        self
    }
    /// A 200 answer with a body.
    pub fn ok(self, url: &str, body: &str) -> Self {
        self.route(url, Ok(web_response(200, body)))
    }
    pub fn requests(&self) -> Vec<WebRequest> {
        lock(&self.seen).clone()
    }
}

pub fn web_response(status: u16, body: &str) -> WebResponse {
    WebResponse {
        status,
        headers: Vec::new(),
        body: body.as_bytes().to_vec(),
        body_len: body.len() as u64,
        truncated: false,
        elapsed: Duration::from_millis(12),
        peer_certificates: Vec::new(),
    }
}

/// The needles a request must contain, and the answers, in order.
type SoapRoute = (Vec<String>, VecDeque<Result<WebResponse, ProtoError>>);

/// A vSphere API on one URL, scripted by what each request asks for: the first route whose
/// needles all occur in the SOAP body answers. Every request is recorded, with its body.
#[derive(Default)]
pub struct FakeSoap {
    routes: Mutex<Vec<SoapRoute>>,
    pub seen: Mutex<Vec<WebRequest>>,
}

impl FakeSoap {
    /// Answer requests whose body contains every needle with HTTP 200 and this body.
    pub fn on(self, needles: &[&str], body: &str) -> Self {
        self.on_status(needles, 200, body)
    }
    /// The same with another status: a SOAP fault comes with 500.
    pub fn on_status(self, needles: &[&str], status: u16, body: &str) -> Self {
        self.on_result(needles, Ok(web_response(status, body)))
    }
    /// The login, which hands out the session cookie.
    pub fn on_login(self, body: &str) -> Self {
        let mut r = web_response(200, body);
        r.headers.push((
            "set-cookie".into(),
            "vmware_soap_session=\"52000000-0000-4000-8000-000000000004\"; Path=/; HttpOnly; Secure"
                .into(),
        ));
        self.on_result(&["<Login "], Ok(r))
    }
    pub fn on_result(self, needles: &[&str], answer: Result<WebResponse, ProtoError>) -> Self {
        let needles: Vec<String> = needles.iter().map(|n| (*n).to_owned()).collect();
        let mut routes = lock(&self.routes);
        if let Some((_, q)) = routes.iter_mut().find(|(n, _)| *n == needles) {
            q.push_back(answer);
        } else {
            routes.push((needles, VecDeque::from([answer])));
        }
        drop(routes);
        self
    }
    /// Answer these requests with this body instead of what was scripted before: the route goes
    /// first. For a test that needs one answer of a recording changed by hand.
    pub fn over(self, needles: &[&str], body: &str) -> Self {
        self.over_status(needles, 200, body)
    }
    pub fn over_status(self, needles: &[&str], status: u16, body: &str) -> Self {
        let needles: Vec<String> = needles.iter().map(|n| (*n).to_owned()).collect();
        lock(&self.routes).insert(
            0,
            (needles, VecDeque::from([Ok(web_response(status, body))])),
        );
        self
    }
    pub fn requests(&self) -> Vec<WebRequest> {
        lock(&self.seen).clone()
    }
    /// The SOAP bodies sent, in order.
    pub fn bodies(&self) -> Vec<String> {
        self.requests()
            .into_iter()
            .map(|r| r.xml_body.unwrap_or_default())
            .collect()
    }
}

#[async_trait]
impl WebClient for FakeSoap {
    async fn request(&self, req: &WebRequest) -> Result<WebResponse, ProtoError> {
        lock(&self.seen).push(req.clone());
        let body = req.xml_body.clone().unwrap_or_default();
        let mut routes = lock(&self.routes);
        let found = routes
            .iter_mut()
            .find(|(needles, _)| needles.iter().all(|n| body.contains(n.as_str())));
        match found {
            Some((_, q)) if q.len() > 1 => q.pop_front(),
            Some((_, q)) => q.front().cloned(),
            None => None,
        }
        .unwrap_or_else(|| {
            Err(ProtoError::unreachable(format!(
                "no scripted answer for {}",
                body.chars().take(120).collect::<String>()
            )))
        })
    }
}

#[async_trait]
impl WebClient for FakeWeb {
    async fn request(&self, req: &WebRequest) -> Result<WebResponse, ProtoError> {
        lock(&self.seen).push(req.clone());
        let mut routes = lock(&self.routes);
        let answer = match routes.get_mut(&req.url) {
            Some(q) if q.len() > 1 => q.pop_front(),
            Some(q) => q.front().cloned(),
            None => None,
        };
        let mut answer = answer.unwrap_or_else(|| {
            Err(ProtoError::unreachable(format!(
                "no scripted route for {}",
                req.url
            )))
        });
        // Like the real client, keep only as much body as was asked for.
        if let Ok(r) = answer.as_mut()
            && r.body.len() > req.max_body
        {
            r.body.truncate(req.max_body);
            r.truncated = true;
        }
        answer
    }
}

/// A Kubernetes API server scripted per path, query included (`/api/v1/nodes?limit=500`): the
/// answers for a path come in order and the last one repeats. Every answer carries the
/// certificate chain given to [`FakeKube::certificates`]. A path nobody scripted fails as if the
/// server could not be reached, so a test cannot rely on a request it did not mean to make.
/// Records every path asked for, with the endpoint it was asked of.
#[derive(Default)]
pub struct FakeKube {
    routes: Mutex<HashMap<String, VecDeque<Result<KubeResponse, ProtoError>>>>,
    chain: Mutex<Vec<Vec<u8>>>,
    pub seen: Mutex<Vec<(String, KubeEndpoint)>>,
}

impl FakeKube {
    pub fn route(self, path: &str, answer: Result<KubeResponse, ProtoError>) -> Self {
        lock(&self.routes)
            .entry(path.to_owned())
            .or_default()
            .push_back(answer);
        self
    }
    /// HTTP 200 with this body.
    pub fn ok(self, path: &str, body: &str) -> Self {
        self.route(path, Ok(kube_response(200, body)))
    }
    /// Another status, such as 403 with a [`kube_status`] body, or 500 from `/readyz`.
    pub fn status(self, path: &str, status: u16, body: &str) -> Self {
        self.route(path, Ok(kube_response(status, body)))
    }
    pub fn fail(self, path: &str, e: ProtoError) -> Self {
        self.route(path, Err(e))
    }
    /// The chain every answer presents, leaf first, DER encoded.
    pub fn certificates(self, chain: Vec<Vec<u8>>) -> Self {
        *lock(&self.chain) = chain;
        self
    }
    /// Replace what a path answers from now on, for a test that changes the cluster between
    /// polls.
    pub fn set(&self, path: &str, answer: Result<KubeResponse, ProtoError>) {
        lock(&self.routes).insert(path.to_owned(), VecDeque::from([answer]));
    }
    /// Every path asked for, in order.
    pub fn paths(&self) -> Vec<String> {
        lock(&self.seen).iter().map(|(p, _)| p.clone()).collect()
    }
    pub fn endpoints(&self) -> Vec<KubeEndpoint> {
        lock(&self.seen).iter().map(|(_, e)| e.clone()).collect()
    }
}

#[async_trait]
impl KubeClient for FakeKube {
    async fn get(
        &self,
        endpoint: &KubeEndpoint,
        path_and_query: &str,
    ) -> Result<KubeResponse, ProtoError> {
        lock(&self.seen).push((path_and_query.to_owned(), endpoint.clone()));
        let answer = match lock(&self.routes).get_mut(path_and_query) {
            Some(q) if q.len() > 1 => q.pop_front(),
            Some(q) => q.front().cloned(),
            None => None,
        };
        let mut answer = answer.unwrap_or_else(|| {
            Err(ProtoError::unreachable(format!(
                "no scripted answer for {path_and_query}"
            )))
        });
        if let Ok(r) = answer.as_mut()
            && r.peer_certificates.is_empty()
        {
            r.peer_certificates = lock(&self.chain).clone();
        }
        answer
    }
}

pub fn kube_response(status: u16, body: &str) -> KubeResponse {
    KubeResponse {
        status,
        body: body.as_bytes().to_vec(),
        truncated: false,
        elapsed: Duration::from_millis(8),
        peer_certificates: Vec::new(),
    }
}

/// The `Status` object the API server refuses or fails with.
pub fn kube_status(code: u16, reason: &str, message: &str) -> String {
    serde_json::json!({
        "kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure",
        "message": message, "reason": reason, "code": code,
    })
    .to_string()
}

/// A `kubernetes` credential with a made-up token and no authority.
pub fn kubernetes() -> Credential {
    Credential::Kubernetes {
        token: "test-service-account-token".into(),
        ca_certificate: None,
    }
}

/// Database answers in order (the last one repeats); records every request.
pub struct FakeDb {
    pub answers: Script<Result<DbResult, ProtoError>>,
    pub seen: Mutex<Vec<DbRequest>>,
}

impl FakeDb {
    pub fn new(answers: impl IntoIterator<Item = Result<DbResult, ProtoError>>) -> Self {
        Self {
            answers: Script::new(answers),
            seen: Mutex::new(Vec::new()),
        }
    }
    pub fn requests(&self) -> Vec<DbRequest> {
        lock(&self.seen).clone()
    }
}

#[async_trait]
impl DbClient for FakeDb {
    async fn run(&self, req: &DbRequest) -> Result<DbResult, ProtoError> {
        lock(&self.seen).push(req.clone());
        self.answers
            .next()
            .unwrap_or_else(|| Err(ProtoError::unreachable("no scripted database answer")))
    }
}

/// A result of one row, for scripting a [`FakeDb`].
pub fn db_result(columns: &[&str], row: &[Option<&str>], rows: usize) -> DbResult {
    DbResult {
        connect: Duration::from_millis(30),
        query: Duration::from_millis(12),
        rows,
        columns: columns.iter().map(|c| (*c).to_owned()).collect(),
        first_row: (rows > 0).then(|| row.iter().map(|v| v.map(str::to_owned)).collect()),
        server: Some("Fake 1.0".to_owned()),
        encrypted: true,
    }
}

/// Scripted programs by file name; records every request.
#[derive(Default)]
pub struct FakeExec {
    pub programs: Mutex<HashMap<String, Result<ExecResult, ProtoError>>>,
    pub seen: Mutex<Vec<ExecRequest>>,
}

impl FakeExec {
    pub fn program(self, file: &str, stdout: &str, exit_code: i32) -> Self {
        lock(&self.programs).insert(
            file.to_owned(),
            Ok(ExecResult {
                stdout: stdout.to_owned(),
                stderr: String::new(),
                exit_code: Some(exit_code),
                elapsed: Duration::from_millis(20),
            }),
        );
        self
    }
    pub fn fail(self, file: &str, e: ProtoError) -> Self {
        lock(&self.programs).insert(file.to_owned(), Err(e));
        self
    }
    pub fn requests(&self) -> Vec<ExecRequest> {
        lock(&self.seen).clone()
    }
}

#[async_trait]
impl ExecClient for FakeExec {
    async fn run(&self, req: &ExecRequest) -> Result<ExecResult, ProtoError> {
        lock(&self.seen).push(req.clone());
        lock(&self.programs)
            .get(&req.file)
            .cloned()
            .unwrap_or_else(|| {
                Err(ProtoError::config(format!(
                    "there is no file named {} in the script directory",
                    req.file
                )))
            })
    }
}

/// A scripted WinRM target. Queries are answered by the first rule whose text the WQL
/// contains (case-insensitively); an unanswered query is an invalid-class fault, as Windows
/// gives for a class that does not exist. Every target and query is recorded.
#[derive(Default)]
pub struct FakeWinrm {
    pub rules: Mutex<Vec<WinrmRule>>,
    /// When set, connecting or logging in fails with this.
    pub failure: Mutex<Option<ProtoError>>,
    pub seen: Mutex<Vec<(WinrmTarget, WqlQuery)>>,
    /// Listeners by port for unauthenticated probes; any other port is refused.
    pub listeners: Mutex<Vec<(u16, WinrmProbe)>>,
    /// When set, only a credential with this password logs in.
    pub password: Mutex<Option<String>>,
}

/// The text a query must contain (lower-cased) and the scripted answer.
pub type WinrmRule = (String, Result<Vec<WmiObject>, ProtoError>);

impl FakeWinrm {
    pub fn on(self, wql_contains: &str, objects: Vec<WmiObject>) -> Self {
        lock(&self.rules).push((wql_contains.to_ascii_lowercase(), Ok(objects)));
        self
    }
    /// Answer with the objects of a recorded WS-Man response (see `fixtures/winrm`).
    pub fn on_fixture(self, wql_contains: &str, recorded: &str) -> Self {
        let objects = crate::proto::winrm::parse_recording(recorded)
            .unwrap_or_else(|e| panic!("bad WinRM fixture for {wql_contains}: {e}"));
        self.on(wql_contains, objects)
    }
    pub fn on_error(self, wql_contains: &str, e: ProtoError) -> Self {
        lock(&self.rules).push((wql_contains.to_ascii_lowercase(), Err(e)));
        self
    }
    pub fn fail_with(&self, e: Option<ProtoError>) {
        *lock(&self.failure) = e;
    }
    /// Replace the answer of an existing rule, for state that changes between polls.
    pub fn set(&self, wql_contains: &str, objects: Vec<WmiObject>) {
        let key = wql_contains.to_ascii_lowercase();
        let mut rules = lock(&self.rules);
        rules.retain(|(k, _)| *k != key);
        rules.insert(0, (key, Ok(objects)));
    }
    pub fn queries(&self) -> Vec<String> {
        lock(&self.seen)
            .iter()
            .map(|(_, q)| q.wql.clone())
            .collect()
    }
    /// A listener on this port that offers Negotiate.
    pub fn listen(self, port: u16) -> Self {
        lock(&self.listeners).push((
            port,
            WinrmProbe {
                auth_schemes: vec!["Negotiate".into()],
                server: Some("Microsoft-HTTPAPI/2.0".into()),
            },
        ));
        self
    }
    pub fn accept_only_password(self, password: &str) -> Self {
        *lock(&self.password) = Some(password.to_owned());
        self
    }
}

#[async_trait]
impl WinrmClient for FakeWinrm {
    async fn query(
        &self,
        target: &WinrmTarget,
        queries: &[WqlQuery],
    ) -> Result<QueryResults, ProtoError> {
        if let Some(e) = lock(&self.failure).clone() {
            return Err(e);
        }
        if let Some(want) = lock(&self.password).clone()
            && !matches!(&target.credential, Credential::Windows { password, .. } if *password == want)
        {
            return Err(ProtoError::auth(format!(
                "{} rejected the Windows credential (NTLM)",
                target.addr
            )));
        }
        let rules = lock(&self.rules);
        let mut out = Vec::new();
        for q in queries {
            lock(&self.seen).push((target.clone(), q.clone()));
            let wql = q.wql.to_ascii_lowercase();
            out.push(
                rules
                    .iter()
                    .find(|(k, _)| wql.contains(k.as_str()))
                    .map(|(_, r)| r.clone())
                    .unwrap_or_else(|| {
                        Err(ProtoError::config(format!(
                            "the WMI class does not exist: no scripted answer for {}",
                            q.wql
                        )))
                    }),
            );
        }
        Ok(out)
    }

    async fn probe(
        &self,
        addr: SocketAddr,
        _https: bool,
        _timeout: Duration,
    ) -> Result<WinrmProbe, ProtoError> {
        lock(&self.listeners)
            .iter()
            .find(|(p, _)| *p == addr.port())
            .map(|(_, l)| l.clone())
            .ok_or_else(|| {
                ProtoError::unreachable(format!("connect to {addr}: connection refused"))
            })
    }
}

/// Build a WMI object from `(property, value)` pairs, for tests.
pub fn wmi(class: &str, props: &[(&str, &str)]) -> WmiObject {
    WmiObject {
        class: class.to_owned(),
        props: props
            .iter()
            .map(|(k, v)| {
                (
                    (*k).to_owned(),
                    crate::proto::winrm::WmiValue::Text((*v).to_owned()),
                )
            })
            .collect(),
    }
}

pub fn windows_ntlm() -> Credential {
    Credential::Windows {
        username: "monitor".into(),
        password: "test-password".into(),
        domain: None,
        realm: None,
        kdc: None,
        auth: probeward_model::WindowsAuth::Negotiate,
        tls_accept_self_signed: false,
    }
}

/// Scripted DNS answers by name and type name (`example.org/A`).
pub struct FakeDns {
    pub answers: Mutex<HashMap<String, Result<DnsAnswer, ProtoError>>>,
    pub resolvers: Mutex<Vec<SocketAddr>>,
    pub seen: Mutex<Vec<DnsQuery>>,
}

impl FakeDns {
    pub fn new(resolvers: Vec<SocketAddr>) -> Self {
        Self {
            answers: Mutex::default(),
            resolvers: Mutex::new(resolvers),
            seen: Mutex::default(),
        }
    }
    pub fn answer(self, name: &str, rtype: &str, a: Result<DnsAnswer, ProtoError>) -> Self {
        lock(&self.answers).insert(format!("{name}/{rtype}"), a);
        self
    }
    pub fn queries(&self) -> Vec<DnsQuery> {
        lock(&self.seen).clone()
    }
}

#[async_trait]
impl DnsClient for FakeDns {
    async fn query(&self, q: &DnsQuery) -> Result<DnsAnswer, ProtoError> {
        lock(&self.seen).push(q.clone());
        lock(&self.answers)
            .get(&format!("{}/{}", q.name, q.rtype.name()))
            .cloned()
            .unwrap_or_else(|| Err(ProtoError::timeout("no scripted DNS answer")))
    }
    fn system_resolvers(&self) -> Vec<SocketAddr> {
        lock(&self.resolvers).clone()
    }
}

/// One scripted answer that repeats, and a record of every request it was asked.
pub struct Scripted<Req: Clone, Rep: Clone> {
    pub answer: Mutex<Result<Rep, ProtoError>>,
    pub seen: Mutex<Vec<Req>>,
}

impl<Req: Clone, Rep: Clone> Scripted<Req, Rep> {
    pub fn new(answer: Result<Rep, ProtoError>) -> Self {
        Self {
            answer: Mutex::new(answer),
            seen: Mutex::default(),
        }
    }
    pub fn set(&self, answer: Result<Rep, ProtoError>) {
        *lock(&self.answer) = answer;
    }
    pub fn requests(&self) -> Vec<Req> {
        lock(&self.seen).clone()
    }
    fn ask(&self, req: &Req) -> Result<Rep, ProtoError> {
        lock(&self.seen).push(req.clone());
        lock(&self.answer).clone()
    }
}

pub type FakeLdap = Scripted<LdapRequest, LdapResponse>;
pub type FakeRadius = Scripted<RadiusRequest, RadiusReply>;
pub type FakeNtp = Scripted<NtpQuery, NtpReply>;
pub type FakeSip = Scripted<SipRequest, SipReply>;
pub type FakeDhcp = Scripted<DhcpDiscover, Vec<DhcpOffer>>;
pub type FakeTraceroute = Scripted<TraceRequest, TraceResult>;
pub type FakeQos = Scripted<QosRequest, QosResult>;

#[async_trait]
impl TracerouteClient for FakeTraceroute {
    async fn trace(&self, req: &TraceRequest) -> Result<TraceResult, ProtoError> {
        self.ask(req)
    }
}

#[async_trait]
impl QosClient for FakeQos {
    async fn run(&self, req: &QosRequest) -> Result<QosResult, ProtoError> {
        self.ask(req)
    }
}
pub type FakeModbus = Scripted<ModbusRequest, ModbusReply>;
pub type FakeMqtt = Scripted<MqttRequest, MqttReply>;
pub type FakeOpcUa = Scripted<OpcUaRequest, OpcUaReply>;

#[async_trait]
impl LdapClient for FakeLdap {
    async fn search(&self, req: &LdapRequest) -> Result<LdapResponse, ProtoError> {
        self.ask(req)
    }
}

#[async_trait]
impl RadiusClient for FakeRadius {
    async fn authenticate(&self, req: &RadiusRequest) -> Result<RadiusReply, ProtoError> {
        self.ask(req)
    }
}

#[async_trait]
impl NtpClient for FakeNtp {
    async fn query(&self, q: &NtpQuery) -> Result<NtpReply, ProtoError> {
        self.ask(q)
    }
}

#[async_trait]
impl ModbusClient for FakeModbus {
    async fn read(&self, req: &ModbusRequest) -> Result<ModbusReply, ProtoError> {
        self.ask(req)
    }
}

#[async_trait]
impl MqttClient for FakeMqtt {
    async fn run(&self, req: &MqttRequest) -> Result<MqttReply, ProtoError> {
        self.ask(req)
    }
}

#[async_trait]
impl OpcUaClient for FakeOpcUa {
    async fn read(&self, req: &OpcUaRequest) -> Result<OpcUaReply, ProtoError> {
        self.ask(req)
    }
}

#[async_trait]
impl SipClient for FakeSip {
    async fn options(&self, req: &SipRequest) -> Result<SipReply, ProtoError> {
        self.ask(req)
    }
}

#[async_trait]
impl DhcpClient for FakeDhcp {
    async fn discover(&self, d: &DhcpDiscover) -> Result<Vec<DhcpOffer>, ProtoError> {
        self.ask(d)
    }
}

/// A receiver that has been sent some messages. Like the real one it answers only for the
/// sources asked about and only for the window, so a test moves the clock to age a message out.
pub struct FakeReceivers {
    pub messages: Mutex<Vec<Received>>,
    /// Fails every fetch, as a port that cannot be opened does.
    pub error: Mutex<Option<ProtoError>>,
    pub rate_limited: Mutex<u32>,
    pub rejected: Mutex<u32>,
    pub incomplete: Mutex<bool>,
    pub notice: Mutex<Option<String>>,
    pub boot: Mutex<u64>,
    pub seen: Mutex<Vec<ReceiverQuery>>,
}

impl FakeReceivers {
    pub fn new() -> Self {
        Self {
            messages: Mutex::default(),
            error: Mutex::default(),
            rate_limited: Mutex::default(),
            rejected: Mutex::default(),
            incomplete: Mutex::default(),
            notice: Mutex::default(),
            boot: Mutex::new(1),
            seen: Mutex::default(),
        }
    }
    pub fn add(&self, m: Received) {
        lock(&self.messages).push(m);
    }
    pub fn requests(&self) -> Vec<ReceiverQuery> {
        lock(&self.seen).clone()
    }
}

impl Default for FakeReceivers {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ReceiverClient for FakeReceivers {
    async fn fetch(&self, q: &ReceiverQuery) -> Result<ReceiverBatch, ProtoError> {
        lock(&self.seen).push(q.clone());
        if let Some(e) = lock(&self.error).clone() {
            return Err(e);
        }
        let since = q.now - chrono::TimeDelta::seconds(i64::from(q.window_secs));
        let mut messages: Vec<Received> = lock(&self.messages)
            .iter()
            .filter(|m| m.at >= since && m.at <= q.now && q.sources.contains(&m.source))
            .cloned()
            .collect();
        messages.sort_by_key(|m| (m.at, m.seq));
        Ok(ReceiverBatch {
            boot: *lock(&self.boot),
            messages,
            rate_limited: *lock(&self.rate_limited),
            rejected: *lock(&self.rejected),
            incomplete: *lock(&self.incomplete),
            retention_secs: 3600,
            listening: vec!["udp 0.0.0.0:162".to_owned()],
            notice: lock(&self.notice).clone(),
        })
    }
}

/// A flow collector that has been sent some intervals. Like the real one it answers only for
/// the exporters asked about, and it does not look at the clock: a test sets what it holds.
pub struct FakeFlows {
    pub batch: Mutex<Option<FlowBatch>>,
    /// Fails every fetch, as a port that cannot be opened does.
    pub error: Mutex<Option<ProtoError>>,
    pub seen: Mutex<Vec<FlowQuery>>,
}

impl FakeFlows {
    pub fn new() -> Self {
        Self {
            batch: Mutex::default(),
            error: Mutex::default(),
            seen: Mutex::default(),
        }
    }
    pub fn set(&self, b: FlowBatch) {
        *lock(&self.batch) = Some(b);
    }
    pub fn requests(&self) -> Vec<FlowQuery> {
        lock(&self.seen).clone()
    }
}

impl Default for FakeFlows {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl FlowClient for FakeFlows {
    async fn fetch(&self, q: &FlowQuery) -> Result<FlowBatch, ProtoError> {
        lock(&self.seen).push(q.clone());
        if let Some(e) = lock(&self.error).clone() {
            return Err(e);
        }
        lock(&self.batch)
            .clone()
            .ok_or_else(|| ProtoError::config("no scripted flow batch"))
    }
}

/// A scripted mail server. `check` and `submit` answer as set; the mailbox keeps what was sent,
/// and shows it once `deliver_after_finds` looks have been made, so a test can have a message
/// that arrives at once, late or never. Old messages left by earlier runs are put in
/// `mailbox` by the test.
pub struct FakeMail {
    pub check: Mutex<Result<MailCheck, ProtoError>>,
    pub submit_error: Mutex<Option<ProtoError>>,
    pub open_error: Mutex<Option<ProtoError>>,
    /// `Some(n)`: the message sent shows after n looks (0 is at the first). `None`: never.
    pub deliver_after_finds: Mutex<Option<usize>>,
    pub mailbox: Arc<Mutex<FakeMailboxState>>,
    pub checks: Mutex<Vec<MailCheckRequest>>,
    pub submits: Mutex<Vec<SubmitRequest>>,
    pub opens: Mutex<Vec<MailboxRequest>>,
}

#[derive(Default)]
pub struct FakeMailboxState {
    pub messages: Vec<FoundMessage>,
    /// The subject of the message that was sent and has not appeared yet.
    pub pending: Option<String>,
    pub finds: usize,
    pub deleted: Vec<String>,
    pub closed: usize,
    next_id: u32,
}

/// A successful check with a greeting and no TLS.
pub fn mail_check(greeting: &str, total_ms: u64) -> MailCheck {
    MailCheck {
        greeting: greeting.to_owned(),
        connect: Duration::from_millis(2),
        total: Duration::from_millis(total_ms),
        chain: Vec::new(),
        tls_protocol: None,
        authenticated: false,
        messages: None,
    }
}

impl FakeMail {
    pub fn new(check: Result<MailCheck, ProtoError>) -> Self {
        Self {
            check: Mutex::new(check),
            submit_error: Mutex::new(None),
            open_error: Mutex::new(None),
            deliver_after_finds: Mutex::new(Some(0)),
            mailbox: Arc::default(),
            checks: Mutex::default(),
            submits: Mutex::default(),
            opens: Mutex::default(),
        }
    }
    pub fn leave(&self, subject: &str) {
        let mut m = lock(&self.mailbox);
        m.next_id += 1;
        let id = m.next_id.to_string();
        m.messages.push(FoundMessage {
            id,
            subject: subject.to_owned(),
        });
    }
    pub fn subjects(&self) -> Vec<String> {
        lock(&self.mailbox)
            .messages
            .iter()
            .map(|m| m.subject.clone())
            .collect()
    }
}

struct FakeMailSession {
    state: Arc<Mutex<FakeMailboxState>>,
    deliver_after: Option<usize>,
}

#[async_trait]
impl MailSession for FakeMailSession {
    async fn find(&mut self, subject: &str) -> Result<Vec<FoundMessage>, ProtoError> {
        let mut s = lock(&self.state);
        s.finds += 1;
        if let (Some(after), Some(_)) = (self.deliver_after, &s.pending)
            && s.finds > after
            && let Some(pending) = s.pending.take()
        {
            s.next_id += 1;
            let id = s.next_id.to_string();
            s.messages.push(FoundMessage {
                id,
                subject: pending,
            });
        }
        Ok(s.messages
            .iter()
            .filter(|m| m.subject.contains(subject))
            .cloned()
            .collect())
    }
    async fn delete(&mut self, ids: &[String]) -> Result<(), ProtoError> {
        let mut s = lock(&self.state);
        s.messages.retain(|m| !ids.contains(&m.id));
        s.deleted.extend(ids.iter().cloned());
        Ok(())
    }
    async fn close(self: Box<Self>) -> Result<(), ProtoError> {
        lock(&self.state).closed += 1;
        Ok(())
    }
}

#[async_trait]
impl MailClient for FakeMail {
    async fn check(&self, req: &MailCheckRequest) -> Result<MailCheck, ProtoError> {
        lock(&self.checks).push(req.clone());
        lock(&self.check).clone()
    }
    async fn submit(&self, req: &SubmitRequest) -> Result<Receipt, ProtoError> {
        lock(&self.submits).push(req.clone());
        if let Some(e) = lock(&self.submit_error).clone() {
            return Err(e);
        }
        let text = String::from_utf8_lossy(&req.message).into_owned();
        let subject = text
            .lines()
            .find_map(|l| l.strip_prefix("Subject: "))
            .unwrap_or_default()
            .trim()
            .to_owned();
        lock(&self.mailbox).pending = Some(subject);
        Ok(Receipt {
            reply: "2.0.0 Ok: queued".to_owned(),
            total: Duration::from_millis(30),
        })
    }
    async fn open(&self, req: &MailboxRequest) -> Result<Box<dyn MailSession>, ProtoError> {
        lock(&self.opens).push(req.clone());
        if let Some(e) = lock(&self.open_error).clone() {
            return Err(e);
        }
        Ok(Box::new(FakeMailSession {
            state: self.mailbox.clone(),
            deliver_after: *lock(&self.deliver_after_finds),
        }))
    }
}

/// A scripted FTP server: one answer for every request, and the requests it saw.
pub struct FakeFtp {
    pub outcome: Mutex<Result<FtpOutcome, ProtoError>>,
    pub seen: Mutex<Vec<FtpRequest>>,
}

pub fn ftp_outcome(item: RemoteItem) -> FtpOutcome {
    FtpOutcome {
        greeting: "ready".to_owned(),
        connect: Duration::from_millis(2),
        login: Duration::from_millis(12),
        total: Duration::from_millis(40),
        chain: Vec::new(),
        item,
    }
}

impl FakeFtp {
    pub fn new(outcome: Result<FtpOutcome, ProtoError>) -> Self {
        Self {
            outcome: Mutex::new(outcome),
            seen: Mutex::default(),
        }
    }
}

#[async_trait]
impl FtpClient for FakeFtp {
    async fn run(&self, req: &FtpRequest) -> Result<FtpOutcome, ProtoError> {
        lock(&self.seen).push(req.clone());
        lock(&self.outcome).clone()
    }
}

/// A scripted SFTP server. Like the real client it refuses a host key that differs from the one
/// the caller expects before anything is looked at.
pub struct FakeSftp {
    pub host_key: Mutex<String>,
    pub item: Mutex<Result<RemoteItem, ProtoError>>,
    pub seen: Mutex<Vec<SftpRequest>>,
}

impl FakeSftp {
    pub fn new(host_key: &str, item: Result<RemoteItem, ProtoError>) -> Self {
        Self {
            host_key: Mutex::new(host_key.to_owned()),
            item: Mutex::new(item),
            seen: Mutex::default(),
        }
    }
    pub fn set_host_key(&self, key: &str) {
        *lock(&self.host_key) = key.to_owned();
    }
}

#[async_trait]
impl SftpClient for FakeSftp {
    async fn run(&self, req: &SftpRequest) -> Result<SftpOutcome, ProtoError> {
        lock(&self.seen).push(req.clone());
        let key = lock(&self.host_key).clone();
        if let Some(expected) = &req.expected_host_key
            && *expected != key
        {
            return Err(ProtoError::protocol(format!(
                "{HOST_KEY_CHANGED}: {} now presents {key} but {expected} was recorded",
                req.addr
            )));
        }
        let item = lock(&self.item).clone()?;
        Ok(SftpOutcome {
            host_key: key,
            connect: Duration::from_millis(5),
            login: Duration::from_millis(25),
            total: Duration::from_millis(50),
            item,
        })
    }
}

/// Builder for a [`PollContext`] over fakes.
pub struct Fakes {
    pub icmp: Arc<FakeIcmp>,
    pub tcp: Arc<FakeTcp>,
    pub http: Arc<FakeHttp>,
    pub tls: Arc<FakeTls>,
    pub snmp: Arc<FakeSnmp>,
    pub ssh: Arc<FakeSsh>,
    pub winrm: Arc<FakeWinrm>,
    pub dns: Arc<FakeDns>,
    pub db: Arc<FakeDb>,
    pub exec: Arc<FakeExec>,
    pub web: Arc<FakeWeb>,
    pub kube: Arc<FakeKube>,
    pub mail: Arc<FakeMail>,
    pub ftp: Arc<FakeFtp>,
    pub sftp: Arc<FakeSftp>,
    pub ldap: Arc<FakeLdap>,
    pub radius: Arc<FakeRadius>,
    pub ntp: Arc<FakeNtp>,
    pub sip: Arc<FakeSip>,
    pub dhcp: Arc<FakeDhcp>,
    pub traceroute: Arc<FakeTraceroute>,
    pub qos: Arc<FakeQos>,
    pub receivers: Arc<FakeReceivers>,
    pub flows: Arc<FakeFlows>,
    pub modbus: Arc<FakeModbus>,
    pub mqtt: Arc<FakeMqtt>,
    pub opcua: Arc<FakeOpcUa>,
    /// Native WMI, scripted the same way as WinRM.
    pub wmi: Arc<FakeWinrm>,
}

impl Fakes {
    /// A set of fakes that answer nothing: every protocol fails until a test scripts it.
    // No `Default` on purpose: tests replace fields after construction, and a `Default`
    // impl would make clippy ask for a struct-update literal at every one of those places.
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            icmp: Arc::new(FakeIcmp::new([])),
            tcp: Arc::new(FakeTcp::default()),
            http: Arc::new(FakeHttp::default()),
            tls: Arc::new(FakeTls::failing(ProtoError::unreachable("no scripted TLS"))),
            snmp: Arc::new(FakeSnmp::new([])),
            ssh: Arc::new(FakeSsh::new("SHA256:fake")),
            winrm: Arc::new(FakeWinrm::default()),
            dns: Arc::new(FakeDns::new(Vec::new())),
            db: Arc::new(FakeDb::new([])),
            exec: Arc::new(FakeExec::default()),
            web: Arc::new(FakeWeb::default()),
            kube: Arc::new(FakeKube::default()),
            mail: Arc::new(FakeMail::new(Err(ProtoError::unreachable(
                "no scripted mail server",
            )))),
            ftp: Arc::new(FakeFtp::new(Err(ProtoError::unreachable(
                "no scripted FTP server",
            )))),
            sftp: Arc::new(FakeSftp::new(
                "SHA256:fake",
                Err(ProtoError::unreachable("no scripted SFTP server")),
            )),
            ldap: Arc::new(FakeLdap::new(Err(ProtoError::unreachable(
                "no scripted LDAP answer",
            )))),
            radius: Arc::new(FakeRadius::new(Err(ProtoError::timeout(
                "no scripted RADIUS answer",
            )))),
            ntp: Arc::new(FakeNtp::new(Err(ProtoError::timeout(
                "no scripted NTP answer",
            )))),
            sip: Arc::new(FakeSip::new(Err(ProtoError::timeout(
                "no scripted SIP answer",
            )))),
            dhcp: Arc::new(FakeDhcp::new(Err(ProtoError::config(
                "no scripted DHCP answer",
            )))),
            traceroute: Arc::new(FakeTraceroute::new(Err(ProtoError::unreachable(
                "no scripted traceroute answer",
            )))),
            qos: Arc::new(FakeQos::new(Err(ProtoError::timeout(
                "no scripted QoS answer",
            )))),
            receivers: Arc::new(FakeReceivers::new()),
            flows: Arc::new(FakeFlows::new()),
            modbus: Arc::new(FakeModbus::new(Err(ProtoError::unreachable(
                "no scripted Modbus device",
            )))),
            mqtt: Arc::new(FakeMqtt::new(Err(ProtoError::unreachable(
                "no scripted MQTT broker",
            )))),
            opcua: Arc::new(FakeOpcUa::new(Err(ProtoError::unreachable(
                "no scripted OPC UA server",
            )))),
            wmi: Arc::new(FakeWinrm::default()),
        }
    }

    pub fn clients(&self) -> Clients {
        Clients {
            icmp: self.icmp.clone(),
            tcp: self.tcp.clone(),
            http: self.http.clone(),
            tls: self.tls.clone(),
            snmp: self.snmp.clone(),
            ssh: self.ssh.clone(),
            winrm: self.winrm.clone(),
            dns: self.dns.clone(),
            db: self.db.clone(),
            exec: self.exec.clone(),
            web: self.web.clone(),
            kube: self.kube.clone(),
            mail: self.mail.clone(),
            ftp: self.ftp.clone(),
            sftp: self.sftp.clone(),
            ldap: self.ldap.clone(),
            radius: self.radius.clone(),
            ntp: self.ntp.clone(),
            dhcp: self.dhcp.clone(),
            sip: self.sip.clone(),
            traceroute: self.traceroute.clone(),
            qos: self.qos.clone(),
            receivers: self.receivers.clone(),
            flows: self.flows.clone(),
            modbus: self.modbus.clone(),
            mqtt: self.mqtt.clone(),
            opcua: self.opcua.clone(),
            wmi: self.wmi.clone(),
        }
    }

    pub fn ctx(&self, credential: Option<Credential>, now: Timestamp) -> PollContext {
        PollContext {
            target: PollTarget {
                address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                hostname: None,
            },
            credential,
            timeout: Duration::from_secs(5),
            now,
            clients: self.clients(),
        }
    }
}

pub fn snmp_v2c() -> Credential {
    Credential::SnmpV2c {
        community: "test-community".into(),
    }
}

pub fn ssh_password() -> Credential {
    Credential::SshPassword {
        username: "monitor".into(),
        password: "test-password".into(),
    }
}

pub fn login() -> Credential {
    Credential::Login {
        username: "monitor".into(),
        password: "test-password".into(),
    }
}
