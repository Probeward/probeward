//! Reading SNMP notifications: v1 and v2c traps and informs for everyone, and v3 for a source
//! whose sensor gave the receiver its credential.
//!
//! The protocol work (BER, USM authentication and decryption, the informs' acknowledgements) is
//! the SNMP library's socketless notification processor; this module chooses which processor
//! reads a datagram and turns what it accepted into Probeward's own bounded message type.
//!
//! A v1 or v2c community is read and thrown away: it is a credential, it proves nothing about the
//! sender (it travels in clear), and a message is matched to a device by its source address
//! alone. A v3 message is read only with the credential of the sensor watching its source, and
//! only at the security level that credential names or better, so a sensor that was given an
//! `authPriv` user never counts a message that was not authenticated and encrypted.

use super::{Body, TrapMessage, Varbind};
use async_snmp::{
    AuthProtocol, AuthoritativeEngine, DecodeConfig, EndpointId, LocalEngine,
    NotificationAdmissionDecision, NotificationProcessResult, NotificationProcessor, PrivProtocol,
    ProcessingInput, ProcessingLimits, ReceivedMessageInfo, ReceivedPacket, SecurityLevel,
    UsmSecurityContext, UsmUser, UsmUserEntry, Value, notification::Notification,
};
use bytes::Bytes;
use probeward_model::{Credential, SnmpAuthProtocol, SnmpPrivProtocol, SnmpV3Level};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;

/// The most variable bindings kept from one notification.
pub const MAX_VARBINDS: usize = 32;
const MAX_VALUE_CHARS: usize = 256;

/// What reading one datagram came to.
#[derive(Debug)]
pub enum Decoded {
    /// A notification, and the acknowledgement an inform needs to be sent back, if any.
    Message { body: Body, reply: Option<Bytes> },
    /// Nothing to keep. `reply` is a v3 report that lets the sender recover (an unknown engine
    /// or a stale clock); `rejected` is set when the sender should be held to account for it:
    /// the datagram was damaged, or failed authentication or decryption.
    Nothing {
        reply: Option<Bytes>,
        rejected: bool,
    },
}

struct V3Reader {
    credential: Credential,
    processor: NotificationProcessor,
}

pub struct TrapDecoder {
    /// v1 and v2c, whoever sends them.
    community: NotificationProcessor,
    /// v3, by source address: the credential of the sensor that watches it.
    v3: Mutex<HashMap<IpAddr, V3Reader>>,
    endpoint: EndpointId,
}

impl TrapDecoder {
    pub fn new() -> Result<Self, String> {
        let community = NotificationProcessor::builder()
            .admit_all_notifications()
            .build()
            .map_err(|e| format!("could not prepare the SNMP notification reader: {e}"))?;
        Ok(TrapDecoder {
            community,
            v3: Mutex::new(HashMap::new()),
            endpoint: EndpointId::new(),
        })
    }

    /// Use `credential` to read the v3 notifications of `source` from now on. `None` stops
    /// reading them. A credential that is not SNMPv3 is ignored: the sensor says so itself.
    pub fn set_v3(&self, source: IpAddr, credential: Option<&Credential>) -> Result<(), String> {
        let Ok(mut map) = self.v3.lock() else {
            return Ok(());
        };
        let Some(c @ Credential::SnmpV3 { .. }) = credential else {
            map.remove(&source);
            return Ok(());
        };
        if map.get(&source).is_some_and(|r| &r.credential == c) {
            return Ok(());
        }
        let processor = v3_processor(c)?;
        map.insert(
            source,
            V3Reader {
                credential: c.clone(),
                processor,
            },
        );
        Ok(())
    }

    /// Read one datagram that arrived from `peer` on the local address `local`.
    pub fn decode(&self, local: SocketAddr, peer: SocketAddr, data: &[u8]) -> Decoded {
        let info = ReceivedMessageInfo::udp(
            self.endpoint,
            local,
            peer,
            None,
            tokio::time::Instant::now(),
            data.len(),
        );
        let limits = ProcessingLimits::UDP;
        let Ok(input) = ProcessingInput::new(
            ReceivedPacket::new(Bytes::copy_from_slice(data), info),
            limits,
        ) else {
            return Decoded::Nothing {
                reply: None,
                rejected: true,
            };
        };
        let processor = match version_of(data) {
            Some(3) => {
                let Ok(map) = self.v3.lock() else {
                    return rejected();
                };
                match map.get(&peer.ip().to_canonical()) {
                    Some(r) => r.processor.clone(),
                    // A v3 message from a source whose sensor has no v3 credential: nothing
                    // can be said about it.
                    None => return rejected(),
                }
            }
            Some(0 | 1) => self.community.clone(),
            _ => return rejected(),
        };
        match processor.process(input) {
            Ok(NotificationProcessResult::Accepted(accepted)) => {
                let reply = accepted
                    .inform_response
                    .and_then(|r| r.encode().ok())
                    .and_then(async_snmp::EncodedInformResponse::into_bytes);
                match to_message(&accepted.notification) {
                    Some(body) => Decoded::Message { body, reply },
                    None => Decoded::Nothing {
                        reply,
                        rejected: true,
                    },
                }
            }
            Ok(NotificationProcessResult::InformTooBig { response }) => Decoded::Nothing {
                reply: response,
                rejected: true,
            },
            Ok(NotificationProcessResult::UsmFailed { report, .. }) => Decoded::Nothing {
                reply: report,
                rejected: true,
            },
            // Filtered by the policy (a level below the credential's) or out of the time
            // window: a message that was not accepted, which the sensor should hear about.
            Ok(_) | Err(_) => rejected(),
        }
    }
}

fn rejected() -> Decoded {
    Decoded::Nothing {
        reply: None,
        rejected: true,
    }
}

/// The SNMP version number of a message (0 for v1, 1 for v2c, 3 for v3), read from the first
/// bytes without decoding the rest, to choose the reader.
fn version_of(data: &[u8]) -> Option<u8> {
    let mut i = 0;
    if *data.get(i)? != 0x30 {
        return None;
    }
    i += 1;
    let len_byte = *data.get(i)?;
    i += 1;
    if len_byte & 0x80 != 0 {
        i += usize::from(len_byte & 0x7f);
    }
    if *data.get(i)? != 0x02 || *data.get(i + 1)? != 0x01 {
        return None;
    }
    data.get(i + 2).copied()
}

fn v3_processor(c: &Credential) -> Result<NotificationProcessor, String> {
    let Credential::SnmpV3 {
        username,
        level,
        auth_protocol,
        auth_password,
        priv_protocol,
        priv_password,
    } = c
    else {
        return Err("not an SNMPv3 credential".into());
    };
    let err = |what: &str| format!("SNMPv3 credential: {what}");
    let bad_pass = |_| err("password rejected (too short for the protocol?)");
    let user = UsmUser::new(Bytes::copy_from_slice(username.as_bytes()));
    let user = match level {
        SnmpV3Level::NoAuthNoPriv => user,
        SnmpV3Level::AuthNoPriv | SnmpV3Level::AuthPriv => {
            let ap = match auth_protocol.ok_or_else(|| err("auth protocol missing"))? {
                SnmpAuthProtocol::Md5 => AuthProtocol::Md5,
                SnmpAuthProtocol::Sha1 => AuthProtocol::Sha1,
                SnmpAuthProtocol::Sha256 => AuthProtocol::Sha256,
                SnmpAuthProtocol::Sha512 => AuthProtocol::Sha512,
            };
            let pw = auth_password
                .as_deref()
                .ok_or_else(|| err("auth password missing"))?;
            if *level == SnmpV3Level::AuthNoPriv {
                user.auth(ap, pw.as_bytes()).map_err(bad_pass)?
            } else {
                let pp = match priv_protocol.ok_or_else(|| err("privacy protocol missing"))? {
                    SnmpPrivProtocol::Des => PrivProtocol::Des,
                    SnmpPrivProtocol::Aes128 => PrivProtocol::Aes128,
                    SnmpPrivProtocol::Aes256 => PrivProtocol::Aes256Blumenthal,
                };
                let ppw = priv_password
                    .as_deref()
                    .ok_or_else(|| err("privacy password missing"))?;
                user.auth_priv(ap, pw.as_bytes(), pp, ppw.as_bytes())
                    .map_err(bad_pass)?
            }
        }
    };
    let id = async_snmp::generate_engine_id().map_err(|e| err(&e.to_string()))?;
    // The receiver's own engine lives and dies with the process: it answers informs and
    // discovery, and a restart looks like a new engine, which senders handle.
    let engine = AuthoritativeEngine::install(id, |_| Ok::<(), Infallible>(()))
        .and_then(LocalEngine::new)
        .map_err(|e| err(&e.to_string()))?;
    let context =
        UsmSecurityContext::new([UsmUserEntry::new(user)]).map_err(|e| err(&e.to_string()))?;
    let minimum = match level {
        SnmpV3Level::NoAuthNoPriv => SecurityLevel::NoAuthNoPriv,
        SnmpV3Level::AuthNoPriv => SecurityLevel::AuthNoPriv,
        SnmpV3Level::AuthPriv => SecurityLevel::AuthPriv,
    };
    NotificationProcessor::builder()
        .local_engine(engine)
        .security_context(context)
        .decode_config(DecodeConfig::DEFAULT)
        .admission_policy(move |n| {
            if n.security_level >= Some(minimum) {
                NotificationAdmissionDecision::Admit
            } else {
                NotificationAdmissionDecision::Reject
            }
        })
        .build()
        .map_err(|e| err(&e.to_string()))
}

fn to_message(n: &Notification) -> Option<Body> {
    let oid = n.trap_oid().ok()?;
    let (version, confirmed, user, security) = match n {
        Notification::TrapV1 { .. } => ("1", false, None, None),
        Notification::TrapV2c { .. } => ("2c", false, None, None),
        Notification::InformV2c { .. } => ("2c", true, None, None),
        Notification::TrapV3 {
            username,
            security_level,
            ..
        } => (
            "3",
            false,
            Some(String::from_utf8_lossy(username).into_owned()),
            Some(level_name(*security_level)),
        ),
        Notification::InformV3 {
            username,
            security_level,
            ..
        } => (
            "3",
            true,
            Some(String::from_utf8_lossy(username).into_owned()),
            Some(level_name(*security_level)),
        ),
    };
    let trap_oid = oid.to_string();
    let varbinds: Vec<Varbind> = n
        .varbinds()
        .iter()
        .take(MAX_VARBINDS)
        .map(|v| Varbind {
            name: object_name(&v.oid.to_string()),
            oid: v.oid.to_string(),
            kind: v.value.kind().as_str().to_owned(),
            value: render(&v.value),
        })
        .collect();
    Some(Body::Trap(TrapMessage {
        version: version.to_owned(),
        confirmed,
        trap_name: well_known(&trap_oid).map(str::to_owned),
        trap_oid,
        uptime_ticks: n.uptime(),
        user: user.map(|u| probeward_model::clean_text(&u, 64)),
        security,
        varbinds,
    }))
}

fn level_name(l: SecurityLevel) -> String {
    match l {
        SecurityLevel::NoAuthNoPriv => "noAuthNoPriv",
        SecurityLevel::AuthNoPriv => "authNoPriv",
        _ => "authPriv",
    }
    .to_owned()
}

/// A value as text for the list and for the filters: text when it is text, hex when it is
/// not, the dotted form for an OID, plain numbers otherwise. Bounded, no control characters.
fn render(v: &Value) -> String {
    let s = match v {
        Value::OctetString(b) => match std::str::from_utf8(b) {
            Ok(t) if !t.chars().any(char::is_control) => t.to_owned(),
            _ => format!("0x{}", hex(b)),
        },
        Value::Opaque(b) | Value::Nsap(b) => format!("0x{}", hex(b)),
        other => other.to_string(),
    };
    probeward_model::clean_text(&s, MAX_VALUE_CHARS)
}

fn hex(b: &[u8]) -> String {
    b.iter().take(64).map(|x| format!("{x:02x}")).collect()
}

/// The IF-MIB `ifEntry` columns, by their number.
const IF_COLUMNS: [&str; 22] = [
    "ifIndex",
    "ifDescr",
    "ifType",
    "ifMtu",
    "ifSpeed",
    "ifPhysAddress",
    "ifAdminStatus",
    "ifOperStatus",
    "ifLastChange",
    "ifInOctets",
    "ifInUcastPkts",
    "ifInNUcastPkts",
    "ifInDiscards",
    "ifInErrors",
    "ifInUnknownProtos",
    "ifOutOctets",
    "ifOutUcastPkts",
    "ifOutNUcastPkts",
    "ifOutDiscards",
    "ifOutErrors",
    "ifOutQLen",
    "ifSpecific",
];

/// The name and instance of an object every device has: the system group (`sysName.0`), the
/// `ifTable` (`ifOperStatus.7`), and the names `ifXTable` adds (`ifName.7`, `ifAlias.7`).
/// Anything else has no name here, and the summary shows its last number.
pub fn object_name(oid: &str) -> Option<String> {
    let arcs: Vec<u32> = oid
        .split('.')
        .map(|a| a.parse().ok())
        .collect::<Option<_>>()?;
    let under = |p: &[u32]| arcs.starts_with(p);
    let suffix = |n: usize| {
        arcs[n..]
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(".")
    };
    // 1.3.6.1.2.1.2.2.1.<column>.<ifIndex>
    if under(&[1, 3, 6, 1, 2, 1, 2, 2, 1]) && arcs.len() > 10 {
        let name = IF_COLUMNS.get(usize::try_from(arcs[9]).ok()?.checked_sub(1)?)?;
        return Some(format!("{name}.{}", suffix(10)));
    }
    // 1.3.6.1.2.1.31.1.1.1.<column>.<ifIndex>
    if under(&[1, 3, 6, 1, 2, 1, 31, 1, 1, 1]) && arcs.len() > 11 {
        let name = match arcs[10] {
            1 => "ifName",
            18 => "ifAlias",
            _ => return None,
        };
        return Some(format!("{name}.{}", suffix(11)));
    }
    // 1.3.6.1.2.1.1.<n>.0
    if under(&[1, 3, 6, 1, 2, 1, 1]) && arcs.len() > 8 {
        let name = match arcs[7] {
            1 => "sysDescr",
            2 => "sysObjectID",
            3 => "sysUpTime",
            4 => "sysContact",
            5 => "sysName",
            6 => "sysLocation",
            _ => return None,
        };
        return Some(format!("{name}.{}", suffix(8)));
    }
    None
}

/// The names of the traps every device sends, so that the list says `linkDown` and not an OID.
/// Only the standard ones, from RFC 3418 and RFC 2863; vendor traps keep their numbers.
pub fn well_known(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "1.3.6.1.6.3.1.1.5.1" => "coldStart",
        "1.3.6.1.6.3.1.1.5.2" => "warmStart",
        "1.3.6.1.6.3.1.1.5.3" => "linkDown",
        "1.3.6.1.6.3.1.1.5.4" => "linkUp",
        "1.3.6.1.6.3.1.1.5.5" => "authenticationFailure",
        "1.3.6.1.6.3.1.1.5.6" => "egpNeighborLoss",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_version_is_read_from_the_header() {
        assert_eq!(version_of(&[0x30, 0x10, 0x02, 0x01, 0x01, 0x04]), Some(1));
        assert_eq!(version_of(&[0x30, 0x81, 0x90, 0x02, 0x01, 0x00]), Some(0));
        assert_eq!(
            version_of(&[0x30, 0x82, 0x01, 0x00, 0x02, 0x01, 0x03]),
            Some(3)
        );
        assert_eq!(version_of(&[0x31, 0x10, 0x02, 0x01, 0x01]), None);
        assert_eq!(version_of(&[0x30]), None);
        assert_eq!(version_of(&[]), None);
    }

    #[test]
    fn well_known_objects_are_named_with_their_instance() {
        assert_eq!(
            object_name("1.3.6.1.2.1.2.2.1.8.7").as_deref(),
            Some("ifOperStatus.7")
        );
        assert_eq!(
            object_name("1.3.6.1.2.1.2.2.1.2.12").as_deref(),
            Some("ifDescr.12")
        );
        assert_eq!(
            object_name("1.3.6.1.2.1.31.1.1.1.1.3").as_deref(),
            Some("ifName.3")
        );
        assert_eq!(
            object_name("1.3.6.1.2.1.1.5.0").as_deref(),
            Some("sysName.0")
        );
        assert_eq!(
            object_name("1.3.6.1.2.1.2.2.1.99.1"),
            None,
            "no such column"
        );
        assert_eq!(object_name("1.3.6.1.2.1.2.2.1.8"), None, "no instance");
        assert_eq!(object_name("1.3.6.1.4.1.2021.251.1"), None);
        assert_eq!(object_name("not an oid"), None);
    }

    #[test]
    fn standard_traps_have_names_and_others_do_not() {
        assert_eq!(well_known("1.3.6.1.6.3.1.1.5.3"), Some("linkDown"));
        assert_eq!(well_known("1.3.6.1.4.1.2021.251.1"), None);
    }
}
