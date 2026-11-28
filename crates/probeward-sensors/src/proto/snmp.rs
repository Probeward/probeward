use crate::error::ProtoError;
use async_trait::async_trait;
use probeward_model::{Credential, FailureKind, SnmpAuthProtocol, SnmpPrivProtocol, SnmpV3Level};
use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;
use std::time::Duration;

/// An object identifier. Kept as plain arcs so fakes and fixtures need no SNMP library.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Oid(pub Vec<u32>);

impl Oid {
    pub fn new(arcs: &[u32]) -> Self {
        Oid(arcs.to_vec())
    }
    /// Parse dotted notation, with or without a leading dot.
    pub fn parse(s: &str) -> Option<Oid> {
        let s = s.trim().trim_start_matches('.');
        if s.is_empty() {
            return None;
        }
        s.split('.')
            .map(|p| p.parse::<u32>().ok())
            .collect::<Option<Vec<_>>>()
            .map(Oid)
    }
    pub fn starts_with(&self, prefix: &Oid) -> bool {
        self.0.starts_with(&prefix.0)
    }
    /// The arcs after `prefix`, if this OID lies below it.
    pub fn suffix(&self, prefix: &Oid) -> Option<&[u32]> {
        self.0.strip_prefix(prefix.0.as_slice())
    }
    pub fn child(&self, arcs: &[u32]) -> Oid {
        let mut v = self.0.clone();
        v.extend_from_slice(arcs);
        Oid(v)
    }
}

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, a) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            write!(f, "{a}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Oid({self})")
    }
}

impl FromStr for Oid {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        Oid::parse(s).ok_or(())
    }
}

/// Build an [`Oid`] from a constant dotted string. Only for literals in this crate.
pub(crate) fn oid(s: &str) -> Oid {
    Oid::parse(s).unwrap_or_default()
}

#[derive(Clone, PartialEq, Debug)]
pub enum SnmpValue {
    Integer(i64),
    Counter32(u32),
    Counter64(u64),
    Gauge32(u32),
    TimeTicks(u32),
    OctetString(Vec<u8>),
    ObjectId(Oid),
    IpAddress([u8; 4]),
    Opaque(Vec<u8>),
    Null,
    NoSuchObject,
    NoSuchInstance,
    EndOfMibView,
}

impl SnmpValue {
    /// True for the three "this is not here" exceptions.
    pub fn is_missing(&self) -> bool {
        matches!(
            self,
            SnmpValue::NoSuchObject | SnmpValue::NoSuchInstance | SnmpValue::EndOfMibView
        )
    }
    /// Any integer-like value as a signed number.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            SnmpValue::Integer(v) => Some(*v),
            SnmpValue::Counter32(v) | SnmpValue::Gauge32(v) | SnmpValue::TimeTicks(v) => {
                Some(i64::from(*v))
            }
            SnmpValue::Counter64(v) => i64::try_from(*v).ok(),
            _ => None,
        }
    }
    /// Any non-negative integer-like value as an unsigned number.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            SnmpValue::Counter64(v) => Some(*v),
            other => other.as_i64().and_then(|v| u64::try_from(v).ok()),
        }
    }
    pub fn as_text(&self) -> Option<String> {
        match self {
            SnmpValue::OctetString(b) => Some(String::from_utf8_lossy(b).into_owned()),
            _ => None,
        }
    }
    pub fn as_oid(&self) -> Option<&Oid> {
        match self {
            SnmpValue::ObjectId(o) => Some(o),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct SnmpVarbind {
    pub oid: Oid,
    pub value: SnmpValue,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SnmpVersion {
    V2c,
    V3,
}

impl fmt::Display for SnmpVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SnmpVersion::V2c => "v2c",
            SnmpVersion::V3 => "v3",
        })
    }
}

#[async_trait]
pub trait SnmpClient: Send + Sync {
    /// Prepare a session. `timeout` is the whole-operation budget the session may spend;
    /// a session never blocks longer than that on one request.
    async fn open(
        &self,
        addr: SocketAddr,
        credential: &Credential,
        timeout: Duration,
    ) -> Result<Box<dyn SnmpSession>, ProtoError>;
}

#[async_trait]
pub trait SnmpSession: Send + Sync {
    fn version(&self) -> SnmpVersion;
    /// GET the given instances. The result has one varbind per requested OID, in order;
    /// absent objects come back as `NoSuchObject` or `NoSuchInstance`.
    async fn get(&self, oids: &[Oid]) -> Result<Vec<SnmpVarbind>, ProtoError>;
    /// Walk the subtree below `root`, in OID order. An empty subtree gives an empty list.
    async fn walk(&self, root: &Oid) -> Result<Vec<SnmpVarbind>, ProtoError>;
}

/// SNMP v2c and v3 (authNoPriv, authPriv) through a pure-Rust client.
pub struct SystemSnmp;

const MAX_WALK_ROWS: usize = 50_000;

#[async_trait]
impl SnmpClient for SystemSnmp {
    async fn open(
        &self,
        addr: SocketAddr,
        credential: &Credential,
        timeout: Duration,
    ) -> Result<Box<dyn SnmpSession>, ProtoError> {
        use async_snmp::{Auth, Client, Retry, WalkOptions};
        let (auth, version, v3_user) = match credential {
            Credential::SnmpV2c { community } => {
                (Auth::v2c(community.as_str()), SnmpVersion::V2c, None)
            }
            Credential::SnmpV3 {
                username,
                level,
                auth_protocol,
                auth_password,
                priv_protocol,
                priv_password,
            } => (
                usm_auth(
                    username,
                    *level,
                    *auth_protocol,
                    auth_password.as_deref(),
                    *priv_protocol,
                    priv_password.as_deref(),
                )?,
                SnmpVersion::V3,
                Some(username.clone()),
            ),
            other => {
                return Err(ProtoError::config(format!(
                    "a {} credential cannot be used for SNMP",
                    other.kind()
                )));
            }
        };
        // Two attempts inside the budget: UDP loses packets, but one retry is enough and
        // keeps a dead target from eating the whole poll several times over.
        // For v3, leave a quarter of the budget for working out why an agent stayed silent.
        let share = if v3_user.is_some() { 0.3 } else { 0.5 };
        let per_request = timeout.mul_f64(share).max(Duration::from_millis(200));
        let client = Client::builder(addr, auth)
            .request_timeout(per_request)
            .retry(
                Retry::fixed(1, Duration::ZERO).map_err(|e| ProtoError::internal(e.to_string()))?,
            )
            .walk_options(WalkOptions {
                result_limit: Some(MAX_WALK_ROWS),
                ..WalkOptions::default()
            })
            .connect()
            .await
            .map_err(map_error)?;
        Ok(Box::new(SystemSession {
            client,
            version,
            probe: v3_user.map(|user| SilentAgentProbe {
                addr,
                user,
                timeout: timeout.mul_f64(0.25).max(Duration::from_millis(200)),
            }),
        }))
    }
}

fn usm_auth(
    username: &str,
    level: SnmpV3Level,
    auth_protocol: Option<SnmpAuthProtocol>,
    auth_password: Option<&str>,
    priv_protocol: Option<SnmpPrivProtocol>,
    priv_password: Option<&str>,
) -> Result<async_snmp::Auth, ProtoError> {
    use async_snmp::{Auth, AuthProtocol, PrivProtocol, UsmConfig};
    let cfg_err = |what: &str| ProtoError::config(format!("SNMPv3 credential: {what}"));
    let auth_of =
        |p: Option<SnmpAuthProtocol>| match p.ok_or_else(|| cfg_err("auth protocol missing"))? {
            SnmpAuthProtocol::Md5 => Ok(AuthProtocol::Md5),
            SnmpAuthProtocol::Sha1 => Ok(AuthProtocol::Sha1),
            SnmpAuthProtocol::Sha256 => Ok(AuthProtocol::Sha256),
            SnmpAuthProtocol::Sha512 => Ok(AuthProtocol::Sha512),
        };
    let pass_err = |_| cfg_err("password rejected (too short for the protocol?)");
    match level {
        SnmpV3Level::NoAuthNoPriv => Ok(Auth::usm(username)),
        SnmpV3Level::AuthNoPriv => {
            let ap = auth_of(auth_protocol)?;
            let pw = auth_password.ok_or_else(|| cfg_err("auth password missing"))?;
            Ok(UsmConfig::new(username.to_owned())
                .auth(ap, pw)
                .map_err(pass_err)?
                .into())
        }
        SnmpV3Level::AuthPriv => {
            let ap = auth_of(auth_protocol)?;
            let pw = auth_password.ok_or_else(|| cfg_err("auth password missing"))?;
            let pp = match priv_protocol.ok_or_else(|| cfg_err("privacy protocol missing"))? {
                SnmpPrivProtocol::Des => PrivProtocol::Des,
                SnmpPrivProtocol::Aes128 => PrivProtocol::Aes128,
                SnmpPrivProtocol::Aes256 => PrivProtocol::Aes256Blumenthal,
            };
            let ppw = priv_password.ok_or_else(|| cfg_err("privacy password missing"))?;
            Ok(UsmConfig::new(username.to_owned())
                .auth_priv(ap, pw, pp, ppw)
                .map_err(pass_err)?
                .into())
        }
    }
}

fn map_error(e: Box<async_snmp::Error>) -> ProtoError {
    use async_snmp::ErrorKind as K;
    match e.kind() {
        K::Timeout | K::ConstructionTimeout => ProtoError::timeout(format!("no SNMP answer ({e})")),
        K::Network | K::Closed => ProtoError::unreachable(format!("SNMP transport error: {e}")),
        K::Auth | K::Report => ProtoError::auth(format!("SNMPv3 authentication failed: {e}")),
        K::Config => ProtoError::config(e.to_string()),
        _ => ProtoError::protocol(format!("SNMP error: {e}")),
    }
}

struct SystemSession {
    client: async_snmp::Client<async_snmp::UdpHandle>,
    version: SnmpVersion,
    probe: Option<SilentAgentProbe>,
}

/// SNMPv3 agents drop requests that fail authentication or decryption, and a client that
/// ignores unauthenticated Reports (as it should) cannot tell that from a dead agent. So
/// after a v3 timeout we ask the agent something it must answer: a request without
/// credentials. A live agent replies with a Report (unknown engine, unsupported security
/// level); only a dead one stays silent.
struct SilentAgentProbe {
    addr: SocketAddr,
    user: String,
    timeout: Duration,
}

impl SilentAgentProbe {
    async fn agent_is_alive(&self) -> bool {
        use async_snmp::{Auth, Client, ErrorKind, Retry};
        let Ok(client) = Client::builder(self.addr, Auth::usm(self.user.clone()))
            .request_timeout(self.timeout)
            .retry(Retry::none())
            .connect()
            .await
        else {
            return false;
        };
        let probe = async_snmp::Oid::new([1, 3, 6, 1, 2, 1, 1, 3, 0]);
        match client.get(&probe).await {
            Ok(_) => true,
            Err(e) => !matches!(
                e.kind(),
                ErrorKind::Timeout
                    | ErrorKind::ConstructionTimeout
                    | ErrorKind::Network
                    | ErrorKind::Closed
            ),
        }
    }
}

impl SystemSession {
    async fn fail(&self, e: Box<async_snmp::Error>) -> ProtoError {
        let mapped = map_error(e);
        if mapped.kind == FailureKind::Timeout
            && let Some(p) = &self.probe
            && p.agent_is_alive().await
        {
            return ProtoError::auth(
                "the agent answers but ignores every SNMPv3 request: the user name, the \
                 authentication password or the privacy password is wrong",
            );
        }
        mapped
    }
}

fn from_value(v: &async_snmp::Value) -> SnmpValue {
    use async_snmp::Value as V;
    match v {
        V::Integer(i) => SnmpValue::Integer(i64::from(*i)),
        V::OctetString(b) => SnmpValue::OctetString(b.to_vec()),
        V::Null => SnmpValue::Null,
        V::ObjectIdentifier(o) => SnmpValue::ObjectId(Oid(o.arcs().to_vec())),
        V::IpAddress(a) => SnmpValue::IpAddress(*a),
        V::Counter32(c) => SnmpValue::Counter32(*c),
        V::Gauge32(g) | V::UInteger32(g) => SnmpValue::Gauge32(*g),
        V::TimeTicks(t) => SnmpValue::TimeTicks(*t),
        V::Opaque(b) | V::Nsap(b) => SnmpValue::Opaque(b.to_vec()),
        V::Counter64(c) => SnmpValue::Counter64(*c),
        V::NoSuchObject => SnmpValue::NoSuchObject,
        V::NoSuchInstance => SnmpValue::NoSuchInstance,
        V::EndOfMibView => SnmpValue::EndOfMibView,
        _ => SnmpValue::Null,
    }
}

fn to_oid(o: &Oid) -> async_snmp::Oid {
    async_snmp::Oid::new(o.0.iter().copied())
}

#[async_trait]
impl SnmpSession for SystemSession {
    fn version(&self) -> SnmpVersion {
        self.version
    }

    async fn get(&self, oids: &[Oid]) -> Result<Vec<SnmpVarbind>, ProtoError> {
        let wire: Vec<async_snmp::Oid> = oids.iter().map(to_oid).collect();
        let resp = match self.client.get_many(&wire).await {
            Ok(r) => r,
            Err(e) => return Err(self.fail(e).await),
        };
        // Answer in request order whatever the agent's order, and mark anything it left
        // out as missing instead of shifting values onto the wrong OID.
        Ok(oids
            .iter()
            .map(|want| {
                let w = to_oid(want);
                let value = resp
                    .varbinds
                    .iter()
                    .find(|vb| vb.oid == w)
                    .map(|vb| from_value(&vb.value))
                    .unwrap_or(SnmpValue::NoSuchInstance);
                SnmpVarbind {
                    oid: want.clone(),
                    value,
                }
            })
            .collect())
    }

    async fn walk(&self, root: &Oid) -> Result<Vec<SnmpVarbind>, ProtoError> {
        let stream = self.client.walk(to_oid(root)).map_err(map_error)?;
        let rows = match stream.collect().await {
            Ok(r) => r,
            Err(e) => return Err(self.fail(e).await),
        };
        Ok(rows
            .iter()
            .map(|vb| SnmpVarbind {
                oid: Oid(vb.oid.arcs().to_vec()),
                value: from_value(&vb.value),
            })
            .collect())
    }
}
