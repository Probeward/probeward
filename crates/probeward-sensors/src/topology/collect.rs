//! Reading the tables that say what is plugged into what.
//!
//! Every table is read with a bounded walk, and a table that a device does not offer is a normal
//! answer, not a failure. The agent is hostile input as far as lengths and encodings go: a row
//! that does not parse is skipped, never trusted.

use crate::error::ProtoError;
use crate::proto::snmp::{SnmpSession, SnmpValue, SnmpVarbind, oid};
use probeward_model::FailureKind;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Most rows kept from one table. A forwarding table of a big switch can be larger; what is cut
/// is reported as [`TableState::Capped`].
pub const MAX_ROWS: usize = 20_000;

/// A 48-bit hardware address.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    pub fn from_bytes(b: &[u8]) -> Option<Mac> {
        <[u8; 6]>::try_from(b).ok().map(Mac)
    }

    /// An address that can name one device: not all zeros, not broadcast or multicast.
    pub fn is_unicast(&self) -> bool {
        self.0 != [0; 6] && self.0[0] & 1 == 0
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

impl fmt::Debug for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Mac({self})")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    pub index: u32,
    /// `ifName`, or `ifDescr` where the agent has no `ifName`.
    pub name: String,
    pub mac: Option<Mac>,
}

/// What a neighbour calls itself in its chassis id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NeighbourId {
    Mac(Mac),
    Address(IpAddr),
    Name(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LldpNeighbour {
    /// The local port, by the name the forwarding table uses where that can be worked out.
    pub local_port: String,
    pub chassis: Option<NeighbourId>,
    /// The port on the neighbour.
    pub remote_port: String,
    pub sys_name: Option<String>,
    /// Management addresses the neighbour announced.
    pub addresses: Vec<IpAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CdpNeighbour {
    pub local_port: String,
    pub device_id: String,
    pub remote_port: String,
    pub address: Option<IpAddr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FdbSource {
    Bridge,
    QBridge,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FdbEntry {
    pub mac: Mac,
    pub port: String,
    pub source: FdbSource,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArpEntry {
    pub address: IpAddr,
    pub mac: Mac,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TableState {
    /// Read completely.
    Read { rows: usize },
    /// The device has nothing under it: no such object, or an empty walk.
    NotOffered,
    /// Read up to the cap and cut there.
    Capped { rows: usize },
    /// The walk failed part way, so the table is missing or incomplete.
    Failed { message: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableReport {
    pub table: &'static str,
    pub state: TableState,
}

/// Everything read from one device.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Collected {
    pub sys_name: Option<String>,
    pub interfaces: Vec<Interface>,
    pub lldp: Vec<LldpNeighbour>,
    pub cdp: Vec<CdpNeighbour>,
    pub fdb: Vec<FdbEntry>,
    pub arp: Vec<ArpEntry>,
    pub tables: Vec<TableReport>,
}

impl Collected {
    /// Tables that were cut at the row cap.
    pub fn capped(&self) -> Vec<&'static str> {
        self.tables
            .iter()
            .filter(|t| matches!(t.state, TableState::Capped { .. }))
            .map(|t| t.table)
            .collect()
    }

    /// Whether the device gave any neighbour, forwarding or address-resolution data at all.
    pub fn has_topology_data(&self) -> bool {
        !(self.lldp.is_empty() && self.cdp.is_empty() && self.fdb.is_empty() && self.arp.is_empty())
    }
}

/// Port names that are not cables: VLAN interfaces, bridges, loopbacks, tunnels and the like. A
/// device seen "on" one of these says nothing about where it is plugged in.
pub fn is_logical_port(name: &str) -> bool {
    const LOGICAL: &[&str] = &[
        "vlan", "vl", "bridge", "br", "lo", "loopback", "tunnel", "tu", "tun", "gre", "ipip",
        "eoip", "wg", "pppoe", "l2tp", "ovpn", "sstp", "null", "cpu", "sit", "irb", "vxlan",
        "dhcp",
    ];
    let lower = name.trim().to_ascii_lowercase();
    let prefix: String = lower
        .chars()
        .take_while(|c| c.is_ascii_alphabetic())
        .collect();
    LOGICAL.contains(&prefix.as_str())
}

const SYS_NAME: &str = "1.3.6.1.2.1.1.5.0";
const IF_NAME: &str = "1.3.6.1.2.1.31.1.1.1.1";
const IF_DESCR: &str = "1.3.6.1.2.1.2.2.1.2";
const IF_PHYS: &str = "1.3.6.1.2.1.2.2.1.6";
const LLDP_REM: &str = "1.0.8802.1.1.2.1.4.1.1";
const LLDP_REM_ADDR: &str = "1.0.8802.1.1.2.1.4.2.1";
const LLDP_LOC_PORT: &str = "1.0.8802.1.1.2.1.3.7.1";
const CDP_CACHE: &str = "1.3.6.1.4.1.9.9.23.1.2.1.1";
const BASE_PORT_IF: &str = "1.3.6.1.2.1.17.1.4.1.2";
const FDB_BRIDGE: &str = "1.3.6.1.2.1.17.4.3.1.2";
const FDB_QBRIDGE: &str = "1.3.6.1.2.1.17.7.1.2.2.1.2";
const ARP_PHYSICAL: &str = "1.3.6.1.2.1.4.35.1.4";
const ARP_MEDIA: &str = "1.3.6.1.2.1.4.22.1.2";

/// Read a device with the default row cap.
pub async fn collect(session: &dyn SnmpSession) -> Result<Collected, ProtoError> {
    collect_with_cap(session, MAX_ROWS).await
}

/// Read a device, keeping at most `cap` rows of each table. Fails only when the device does not
/// answer at all (the first request); every later problem is recorded in `tables`.
pub async fn collect_with_cap(
    session: &dyn SnmpSession,
    cap: usize,
) -> Result<Collected, ProtoError> {
    let first = session.get(&[oid(SYS_NAME)]).await?;
    let sys_name = first
        .first()
        .and_then(|v| octets(&v.value))
        .map(text)
        .filter(|s| !s.is_empty());
    let mut out = Collected {
        sys_name,
        ..Collected::default()
    };
    let mut r = Reader {
        session,
        cap,
        reports: Vec::new(),
    };

    let names = r.table("ifName", IF_NAME).await;
    let descrs = r.table("ifDescr", IF_DESCR).await;
    let phys = r.table("ifPhysAddress", IF_PHYS).await;
    out.interfaces = interfaces(&names, &descrs, &phys);
    let if_name: BTreeMap<u32, &str> = out
        .interfaces
        .iter()
        .map(|i| (i.index, i.name.as_str()))
        .collect();

    let rem = r.table("lldpRemTable", LLDP_REM).await;
    let rem_addr = r.table("lldpRemManAddrTable", LLDP_REM_ADDR).await;
    let loc = if rem.is_empty() {
        Vec::new()
    } else {
        r.table("lldpLocPortTable", LLDP_LOC_PORT).await
    };
    out.lldp = lldp(&rem, &rem_addr, &loc, &out.interfaces);

    let cdp = r.table("cdpCacheTable", CDP_CACHE).await;
    out.cdp = cdp_neighbours(&cdp, &if_name);

    let base = r.table("dot1dBasePortIfIndex", BASE_PORT_IF).await;
    let base_map: BTreeMap<u32, u32> = base
        .iter()
        .filter_map(|v| {
            let port = *v.oid.suffix(&oid(BASE_PORT_IF))?.first()?;
            let idx = u32::try_from(v.value.as_u64()?).ok()?;
            Some((port, idx))
        })
        .collect();
    let port_name = |p: u32| -> String {
        base_map
            .get(&p)
            .and_then(|i| if_name.get(i))
            .map_or_else(|| format!("port {p}"), |n| (*n).to_owned())
    };
    let bridge = r.table("dot1dTpFdbPort", FDB_BRIDGE).await;
    out.fdb = fdb(&bridge, FDB_BRIDGE, 0, FdbSource::Bridge, &port_name);
    if out.fdb.is_empty() {
        let q = r.table("dot1qTpFdbPort", FDB_QBRIDGE).await;
        out.fdb = fdb(&q, FDB_QBRIDGE, 1, FdbSource::QBridge, &port_name);
    }

    let arp = r.table("ipNetToPhysicalPhysAddress", ARP_PHYSICAL).await;
    out.arp = arp_physical(&arp);
    if out.arp.is_empty() {
        let old = r.table("ipNetToMediaPhysAddress", ARP_MEDIA).await;
        out.arp = arp_media(&old);
    }
    out.tables = r.reports;
    Ok(out)
}

struct Reader<'a> {
    session: &'a dyn SnmpSession,
    cap: usize,
    reports: Vec<TableReport>,
}

impl Reader<'_> {
    /// Walk one table. A missing table, an empty one and an agent that answers with an SNMP
    /// error for it are all "not offered"; a transport failure is reported as failed.
    async fn table(&mut self, name: &'static str, root: &str) -> Vec<SnmpVarbind> {
        let root = oid(root);
        let (rows, state) = match self.session.walk(&root).await {
            Ok(rows) => {
                let mut rows: Vec<SnmpVarbind> = rows
                    .into_iter()
                    .filter(|r| !r.value.is_missing() && r.oid.starts_with(&root))
                    .collect();
                if rows.is_empty() {
                    (rows, TableState::NotOffered)
                } else if rows.len() > self.cap {
                    rows.truncate(self.cap);
                    let n = rows.len();
                    (rows, TableState::Capped { rows: n })
                } else {
                    let n = rows.len();
                    (rows, TableState::Read { rows: n })
                }
            }
            Err(e) if e.kind == FailureKind::Protocol => (Vec::new(), TableState::NotOffered),
            Err(e) => (
                Vec::new(),
                TableState::Failed {
                    message: e.message.chars().take(200).collect(),
                },
            ),
        };
        self.reports.push(TableReport { table: name, state });
        rows
    }
}

fn octets(v: &SnmpValue) -> Option<&[u8]> {
    match v {
        SnmpValue::OctetString(b) => Some(b),
        _ => None,
    }
}

/// Printable text from an agent: lossy UTF-8, control characters dropped, bounded.
fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b)
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect::<String>()
        .trim()
        .to_owned()
}

fn int(v: &SnmpValue) -> Option<i64> {
    v.as_i64()
}

fn ip_from(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => Some(IpAddr::V4(Ipv4Addr::new(
            bytes[0], bytes[1], bytes[2], bytes[3],
        ))),
        16 => <[u8; 16]>::try_from(bytes)
            .ok()
            .map(|b| IpAddr::V6(Ipv6Addr::from(b))),
        _ => None,
    }
}

/// An IPv4 or IPv6 address that names a host, not the unspecified or a loopback address.
fn usable_ip(a: IpAddr) -> bool {
    !(a.is_unspecified() || a.is_loopback() || a.is_multicast())
}

fn interfaces(
    names: &[SnmpVarbind],
    descrs: &[SnmpVarbind],
    phys: &[SnmpVarbind],
) -> Vec<Interface> {
    let column = |rows: &[SnmpVarbind], root: &str| -> BTreeMap<u32, SnmpValue> {
        let root = oid(root);
        rows.iter()
            .filter_map(|r| match r.oid.suffix(&root)? {
                [i] => Some((*i, r.value.clone())),
                _ => None,
            })
            .collect()
    };
    let names = column(names, IF_NAME);
    let descrs = column(descrs, IF_DESCR);
    let phys = column(phys, IF_PHYS);
    let indexes: BTreeSet<u32> = names.keys().chain(descrs.keys()).copied().collect();
    indexes
        .into_iter()
        .map(|index| {
            let pick = |m: &BTreeMap<u32, SnmpValue>| {
                m.get(&index)
                    .and_then(octets)
                    .map(text)
                    .filter(|s| !s.is_empty())
            };
            let name = pick(&names)
                .or_else(|| pick(&descrs))
                .unwrap_or_else(|| format!("if{index}"));
            let mac = phys
                .get(&index)
                .and_then(octets)
                .and_then(Mac::from_bytes)
                .filter(Mac::is_unicast);
            Interface { index, name, mac }
        })
        .collect()
}

#[derive(Default)]
struct RemRow {
    chassis_subtype: Option<i64>,
    chassis: Vec<u8>,
    port_subtype: Option<i64>,
    port: Vec<u8>,
    port_desc: Vec<u8>,
    sys_name: Vec<u8>,
}

fn lldp(
    rem: &[SnmpVarbind],
    addrs: &[SnmpVarbind],
    loc: &[SnmpVarbind],
    interfaces: &[Interface],
) -> Vec<LldpNeighbour> {
    let root = oid(LLDP_REM);
    // (time mark, local port number, remote index)
    let mut rows: BTreeMap<(u32, u32, u32), RemRow> = BTreeMap::new();
    for r in rem {
        let Some([col, tm, lp, ri]) = r.oid.suffix(&root) else {
            continue;
        };
        let row = rows.entry((*tm, *lp, *ri)).or_default();
        let bytes = octets(&r.value).map(<[u8]>::to_vec).unwrap_or_default();
        match col {
            4 => row.chassis_subtype = int(&r.value),
            5 => row.chassis = bytes,
            6 => row.port_subtype = int(&r.value),
            7 => row.port = bytes,
            8 => row.port_desc = bytes,
            9 => row.sys_name = bytes,
            _ => {}
        }
    }

    let mut man: BTreeMap<(u32, u32, u32), BTreeSet<IpAddr>> = BTreeMap::new();
    let addr_root = oid(LLDP_REM_ADDR);
    for r in addrs {
        let Some(s) = r.oid.suffix(&addr_root) else {
            continue;
        };
        // column, time mark, port, index, address subtype, length, address octets
        let [_, tm, lp, ri, subtype, len, rest @ ..] = s else {
            continue;
        };
        if usize::try_from(*len).ok() != Some(rest.len()) {
            continue;
        }
        let bytes: Vec<u8> = match rest.iter().map(|b| u8::try_from(*b).ok()).collect() {
            Some(b) => b,
            None => continue,
        };
        let ok = matches!((*subtype, bytes.len()), (1, 4) | (2, 16));
        if let (true, Some(ip)) = (ok, ip_from(&bytes))
            && usable_ip(ip)
        {
            man.entry((*tm, *lp, *ri)).or_default().insert(ip);
        }
    }

    let local = LocalPorts::new(loc, interfaces);
    let mut out: Vec<LldpNeighbour> = rows
        .into_iter()
        .map(|((tm, lp, ri), row)| {
            let chassis = chassis_id(row.chassis_subtype, &row.chassis);
            let mut addresses: Vec<IpAddr> = man
                .get(&(tm, lp, ri))
                .map(|s| s.iter().copied().collect())
                .unwrap_or_default();
            if let Some(NeighbourId::Address(a)) = &chassis
                && !addresses.contains(a)
            {
                addresses.push(*a);
            }
            let sys_name = Some(text(&row.sys_name)).filter(|s| !s.is_empty());
            LldpNeighbour {
                local_port: local.name(lp),
                chassis,
                remote_port: remote_port(row.port_subtype, &row.port, &row.port_desc),
                sys_name,
                addresses,
            }
        })
        .collect();
    out.sort_by(|a, b| (&a.local_port, &a.remote_port).cmp(&(&b.local_port, &b.remote_port)));
    out
}

/// Chassis id subtypes of IEEE 802.1AB: 4 is a MAC address, 5 a network address (a family byte
/// and the address), the rest are names. Anything with the wrong length is dropped.
fn chassis_id(subtype: Option<i64>, id: &[u8]) -> Option<NeighbourId> {
    match subtype? {
        4 => Mac::from_bytes(id)
            .filter(Mac::is_unicast)
            .map(NeighbourId::Mac),
        5 => match id {
            [1, rest @ ..] if rest.len() == 4 => ip_from(rest),
            [2, rest @ ..] if rest.len() == 16 => ip_from(rest),
            _ => None,
        }
        .filter(|a| usable_ip(*a))
        .map(NeighbourId::Address),
        1..=3 | 6 | 7 => Some(text(id))
            .filter(|s| !s.is_empty())
            .map(NeighbourId::Name),
        _ => None,
    }
}

fn remote_port(subtype: Option<i64>, id: &[u8], desc: &[u8]) -> String {
    let shown = match subtype {
        Some(3) => Mac::from_bytes(id).map(|m| m.to_string()),
        Some(4) => match id {
            [1, rest @ ..] if rest.len() == 4 => ip_from(rest).map(|a| a.to_string()),
            [2, rest @ ..] if rest.len() == 16 => ip_from(rest).map(|a| a.to_string()),
            _ => None,
        },
        _ => Some(text(id)),
    }
    .filter(|s| !s.is_empty());
    let desc = text(desc);
    match shown {
        // A local port id such as "7" says less than the description does.
        Some(s) if s.chars().all(|c| c.is_ascii_digit()) && !desc.is_empty() => desc,
        Some(s) => s,
        None => desc,
    }
}

/// Maps `lldpLocPortNum` to the name the forwarding table would use for the same port.
struct LocalPorts {
    /// port number -> (id subtype, id, description)
    loc: BTreeMap<u32, (Option<i64>, String, String)>,
    interfaces: Vec<Interface>,
}

impl LocalPorts {
    fn new(rows: &[SnmpVarbind], interfaces: &[Interface]) -> Self {
        let root = oid(LLDP_LOC_PORT);
        let mut loc: BTreeMap<u32, (Option<i64>, String, String)> = BTreeMap::new();
        for r in rows {
            let Some([col, port]) = r.oid.suffix(&root) else {
                continue;
            };
            let e = loc.entry(*port).or_default();
            match col {
                2 => e.0 = int(&r.value),
                3 => e.1 = octets(&r.value).map(text).unwrap_or_default(),
                4 => e.2 = octets(&r.value).map(text).unwrap_or_default(),
                _ => {}
            }
        }
        LocalPorts {
            loc,
            interfaces: interfaces.to_vec(),
        }
    }

    fn interface_named(&self, name: &str) -> Option<&Interface> {
        if name.is_empty() {
            return None;
        }
        self.interfaces
            .iter()
            .find(|i| i.name.eq_ignore_ascii_case(name))
    }

    fn name(&self, port: u32) -> String {
        if let Some((subtype, id, desc)) = self.loc.get(&port) {
            if matches!(subtype, Some(5 | 7))
                && let Some(i) = self.interface_named(id)
            {
                return i.name.clone();
            }
            if let Some(i) = self.interface_named(desc) {
                return i.name.clone();
            }
            if matches!(subtype, Some(5)) && !id.is_empty() {
                return id.clone();
            }
            if !desc.is_empty() {
                return desc.clone();
            }
        }
        // Most agents number LLDP ports like interfaces.
        self.interfaces
            .iter()
            .find(|i| i.index == port)
            .map_or_else(|| format!("port {port}"), |i| i.name.clone())
    }
}

fn cdp_neighbours(rows: &[SnmpVarbind], if_name: &BTreeMap<u32, &str>) -> Vec<CdpNeighbour> {
    #[derive(Default)]
    struct Row {
        addr_type: Option<i64>,
        addr: Vec<u8>,
        device_id: Vec<u8>,
        port: Vec<u8>,
    }
    let root = oid(CDP_CACHE);
    let mut map: BTreeMap<(u32, u32), Row> = BTreeMap::new();
    for r in rows {
        let Some([col, ifi, dev]) = r.oid.suffix(&root) else {
            continue;
        };
        let row = map.entry((*ifi, *dev)).or_default();
        let bytes = octets(&r.value).map(<[u8]>::to_vec).unwrap_or_default();
        match col {
            3 => row.addr_type = int(&r.value),
            4 => row.addr = bytes,
            6 => row.device_id = bytes,
            7 => row.port = bytes,
            _ => {}
        }
    }
    let mut out: Vec<CdpNeighbour> = map
        .into_iter()
        .filter_map(|((ifi, _), row)| {
            let device_id = text(&row.device_id);
            let address = match row.addr_type {
                Some(1) => ip_from(&row.addr).filter(|a| a.is_ipv4() && usable_ip(*a)),
                _ => None,
            };
            if device_id.is_empty() && address.is_none() {
                return None;
            }
            Some(CdpNeighbour {
                local_port: if_name
                    .get(&ifi)
                    .map_or_else(|| format!("if{ifi}"), |n| (*n).to_owned()),
                device_id,
                remote_port: text(&row.port),
                address,
            })
        })
        .collect();
    out.sort_by(|a, b| (&a.local_port, &a.device_id).cmp(&(&b.local_port, &b.device_id)));
    out
}

/// The forwarding table: `skip` arcs (the VLAN, for Q-BRIDGE) and then the six octets of the
/// address are the index, the value is the bridge port.
fn fdb(
    rows: &[SnmpVarbind],
    root: &str,
    skip: usize,
    source: FdbSource,
    port_name: &dyn Fn(u32) -> String,
) -> Vec<FdbEntry> {
    let root = oid(root);
    let mut seen: BTreeSet<(Mac, String)> = BTreeSet::new();
    let mut out = Vec::new();
    for r in rows {
        let Some(s) = r.oid.suffix(&root) else {
            continue;
        };
        if s.len() != skip + 6 {
            continue;
        }
        let Some(bytes) = s[skip..]
            .iter()
            .map(|b| u8::try_from(*b).ok())
            .collect::<Option<Vec<u8>>>()
        else {
            continue;
        };
        let Some(mac) = Mac::from_bytes(&bytes).filter(Mac::is_unicast) else {
            continue;
        };
        // Port 0 is the bridge itself, or an entry the agent cannot place.
        let Some(port) = r
            .value
            .as_u64()
            .and_then(|p| u32::try_from(p).ok())
            .filter(|p| *p > 0)
        else {
            continue;
        };
        let name = port_name(port);
        // The same address in several VLANs is one fact about the port.
        if seen.insert((mac, name.clone())) {
            out.push(FdbEntry {
                mac,
                port: name,
                source,
            });
        }
    }
    out
}

fn arp_physical(rows: &[SnmpVarbind]) -> Vec<ArpEntry> {
    let root = oid(ARP_PHYSICAL);
    rows.iter()
        .filter_map(|r| {
            // interface, address type, length, address octets
            let [_, kind, len, rest @ ..] = r.oid.suffix(&root)? else {
                return None;
            };
            if usize::try_from(*len).ok()? != rest.len() || !matches!(kind, 1 | 2) {
                return None;
            }
            let bytes: Vec<u8> = rest
                .iter()
                .map(|b| u8::try_from(*b).ok())
                .collect::<Option<_>>()?;
            arp_entry(&bytes, &r.value)
        })
        .collect()
}

fn arp_media(rows: &[SnmpVarbind]) -> Vec<ArpEntry> {
    let root = oid(ARP_MEDIA);
    rows.iter()
        .filter_map(|r| {
            let [_, a, b, c, d] = r.oid.suffix(&root)? else {
                return None;
            };
            let bytes = [
                u8::try_from(*a).ok()?,
                u8::try_from(*b).ok()?,
                u8::try_from(*c).ok()?,
                u8::try_from(*d).ok()?,
            ];
            arp_entry(&bytes, &r.value)
        })
        .collect()
}

fn arp_entry(addr: &[u8], value: &SnmpValue) -> Option<ArpEntry> {
    let address = ip_from(addr).filter(|a| usable_ip(*a))?;
    let mac = octets(value)
        .and_then(Mac::from_bytes)
        .filter(Mac::is_unicast)?;
    Some(ArpEntry { address, mac })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::snmp::SnmpClient;
    use crate::testing::FakeSnmp;
    use probeward_model::Credential;
    use std::time::Duration;

    fn s(b: &[u8]) -> SnmpValue {
        SnmpValue::OctetString(b.to_vec())
    }

    fn agent(rows: Vec<(String, SnmpValue)>) -> FakeSnmp {
        FakeSnmp::new(
            rows.into_iter()
                .map(|(o, v)| (oid(&o), v))
                .collect::<Vec<_>>(),
        )
    }

    async fn read(a: &FakeSnmp, cap: usize) -> Result<Collected, ProtoError> {
        let cred = Credential::SnmpV2c {
            community: "public".into(),
        };
        let session = a
            .open(
                "192.0.2.1:161".parse().unwrap(),
                &cred,
                Duration::from_secs(1),
            )
            .await
            .unwrap();
        collect_with_cap(session.as_ref(), cap).await
    }

    fn mac_index(m: [u8; 6]) -> String {
        m.iter().map(u8::to_string).collect::<Vec<_>>().join(".")
    }

    #[tokio::test]
    async fn a_bare_agent_has_no_tables_and_that_is_not_an_error() {
        let a = agent(vec![(SYS_NAME.into(), s(b"edge-1"))]);
        let c = read(&a, MAX_ROWS).await.unwrap();
        assert_eq!(c.sys_name.as_deref(), Some("edge-1"));
        assert!(!c.has_topology_data());
        assert!(c.tables.iter().all(|t| t.state == TableState::NotOffered));
    }

    #[tokio::test]
    async fn interfaces_and_bridge_forwarding_table() {
        let m = [2, 0, 0, 0, 0, 0x22];
        let a = agent(vec![
            (SYS_NAME.into(), s(b"sw1")),
            (format!("{IF_NAME}.1"), s(b"Gi1/0/1")),
            (format!("{IF_NAME}.2"), s(b"Gi1/0/2")),
            (format!("{IF_DESCR}.1"), s(b"GigabitEthernet1/0/1")),
            (format!("{IF_PHYS}.1"), s(&[2, 0, 0, 0, 0, 1])),
            (format!("{BASE_PORT_IF}.10"), SnmpValue::Integer(1)),
            (format!("{BASE_PORT_IF}.11"), SnmpValue::Integer(2)),
            (
                format!("{FDB_BRIDGE}.{}", mac_index(m)),
                SnmpValue::Integer(11),
            ),
            // Port 0 and a multicast address are ignored.
            (
                format!("{FDB_BRIDGE}.{}", mac_index([2, 0, 0, 0, 0, 0x23])),
                SnmpValue::Integer(0),
            ),
            (
                format!("{FDB_BRIDGE}.{}", mac_index([1, 0, 0x5e, 0, 0, 1])),
                SnmpValue::Integer(10),
            ),
        ]);
        let c = read(&a, MAX_ROWS).await.unwrap();
        assert_eq!(c.interfaces.len(), 2);
        assert_eq!(c.interfaces[0].name, "Gi1/0/1");
        assert_eq!(c.interfaces[0].mac, Some(Mac([2, 0, 0, 0, 0, 1])));
        assert_eq!(
            c.fdb,
            vec![FdbEntry {
                mac: Mac(m),
                port: "Gi1/0/2".into(),
                source: FdbSource::Bridge
            }]
        );
    }

    #[tokio::test]
    async fn the_q_bridge_table_is_used_only_when_the_bridge_one_is_empty() {
        let m = [2, 0, 0, 0, 0, 0x30];
        let rows = |with_bridge: bool| {
            let mut r = vec![
                (SYS_NAME.to_string(), s(b"sw")),
                (format!("{IF_NAME}.5"), s(b"Eth5")),
                (format!("{BASE_PORT_IF}.3"), SnmpValue::Integer(5)),
                // The same address in two VLANs counts once.
                (
                    format!("{FDB_QBRIDGE}.10.{}", mac_index(m)),
                    SnmpValue::Integer(3),
                ),
                (
                    format!("{FDB_QBRIDGE}.20.{}", mac_index(m)),
                    SnmpValue::Integer(3),
                ),
            ];
            if with_bridge {
                r.push((
                    format!("{FDB_BRIDGE}.{}", mac_index(m)),
                    SnmpValue::Integer(3),
                ));
            }
            r
        };
        let q = read(&agent(rows(false)), MAX_ROWS).await.unwrap();
        assert_eq!(q.fdb.len(), 1);
        assert_eq!(q.fdb[0].source, FdbSource::QBridge);
        assert_eq!(q.fdb[0].port, "Eth5");
        let both = read(&agent(rows(true)), MAX_ROWS).await.unwrap();
        assert_eq!(both.fdb[0].source, FdbSource::Bridge);
        assert!(both.tables.iter().all(|t| t.table != "dot1qTpFdbPort"));
    }

    #[tokio::test]
    async fn lldp_neighbours_with_addresses_and_local_port_names() {
        let mut rows = vec![
            (SYS_NAME.to_string(), s(b"sw")),
            (format!("{IF_NAME}.1"), s(b"Gi0/1")),
            (format!("{IF_NAME}.2"), s(b"Gi0/2")),
            // local port 7 is "Gi0/2" by interface name
            (format!("{LLDP_LOC_PORT}.2.7"), SnmpValue::Integer(5)),
            (format!("{LLDP_LOC_PORT}.3.7"), s(b"Gi0/2")),
            (format!("{LLDP_LOC_PORT}.4.7"), s(b"GigabitEthernet0/2")),
        ];
        let base = LLDP_REM;
        rows.push((format!("{base}.4.0.7.1"), SnmpValue::Integer(4)));
        rows.push((format!("{base}.5.0.7.1"), s(&[2, 0, 0, 0, 0, 0x55])));
        rows.push((format!("{base}.6.0.7.1"), SnmpValue::Integer(5)));
        rows.push((format!("{base}.7.0.7.1"), s(b"Te1/1")));
        rows.push((format!("{base}.9.0.7.1"), s(b"dist-1")));
        rows.push((
            format!("{LLDP_REM_ADDR}.3.0.7.1.1.4.192.0.2.55"),
            SnmpValue::Integer(2),
        ));
        let c = read(&agent(rows), MAX_ROWS).await.unwrap();
        assert_eq!(c.lldp.len(), 1);
        let n = &c.lldp[0];
        assert_eq!(n.local_port, "Gi0/2");
        assert_eq!(
            n.chassis,
            Some(NeighbourId::Mac(Mac([2, 0, 0, 0, 0, 0x55])))
        );
        assert_eq!(n.remote_port, "Te1/1");
        assert_eq!(n.sys_name.as_deref(), Some("dist-1"));
        assert_eq!(n.addresses, vec!["192.0.2.55".parse::<IpAddr>().unwrap()]);
    }

    #[tokio::test]
    async fn odd_lldp_chassis_ids_are_dropped_not_trusted() {
        assert_eq!(chassis_id(Some(4), &[1, 2, 3]), None, "a short MAC");
        assert_eq!(chassis_id(Some(4), &[0; 6]), None, "an all-zero MAC");
        assert_eq!(chassis_id(Some(4), &[0xff; 6]), None, "a broadcast MAC");
        assert_eq!(
            chassis_id(Some(5), &[1, 192, 0, 2]),
            None,
            "a short address"
        );
        assert_eq!(
            chassis_id(Some(5), &[1, 198, 51, 100, 7]),
            Some(NeighbourId::Address("198.51.100.7".parse().unwrap()))
        );
        assert_eq!(
            chassis_id(Some(5), &[9, 1, 2, 3, 4]),
            None,
            "an unknown family"
        );
        assert_eq!(chassis_id(Some(99), b"x"), None);
        assert_eq!(chassis_id(None, b"x"), None);
        assert_eq!(
            chassis_id(Some(7), b"rack-\x01\x02a"),
            Some(NeighbourId::Name("rack-a".into()))
        );
        assert_eq!(
            remote_port(Some(3), &[2, 0, 0, 0, 0, 9], b""),
            "02:00:00:00:00:09"
        );
        assert_eq!(remote_port(Some(3), &[1], b""), "");
        assert_eq!(remote_port(Some(7), b"7", b"Gi0/7"), "Gi0/7");
        assert_eq!(remote_port(Some(5), b"Gi0/7", b""), "Gi0/7");
    }

    #[tokio::test]
    async fn malformed_rows_are_skipped() {
        let rows = vec![
            (SYS_NAME.to_string(), s(b"sw")),
            // wrong arity in the LLDP index, and a management address whose length lies
            (format!("{LLDP_REM}.5.0.7"), s(&[2, 0, 0, 0, 0, 1])),
            (
                format!("{LLDP_REM_ADDR}.3.0.7.1.1.9.192.0.2.5"),
                SnmpValue::Integer(2),
            ),
            (
                format!("{LLDP_REM_ADDR}.3.0.7.1.1.4.192.0.2.300"),
                SnmpValue::Integer(2),
            ),
            // a forwarding entry with five octets, and one with an octet above 255
            (format!("{FDB_BRIDGE}.2.0.0.0.1"), SnmpValue::Integer(1)),
            (format!("{FDB_BRIDGE}.2.0.0.0.0.300"), SnmpValue::Integer(1)),
            // ARP with the wrong type of value
            (
                format!("{ARP_PHYSICAL}.1.1.4.192.0.2.9"),
                SnmpValue::Integer(5),
            ),
            (
                format!("{ARP_PHYSICAL}.1.1.5.192.0.2.9"),
                s(&[2, 0, 0, 0, 0, 1]),
            ),
        ];
        let c = read(&agent(rows), MAX_ROWS).await.unwrap();
        assert!(c.lldp.iter().all(|n| n.addresses.is_empty()));
        assert!(c.fdb.is_empty());
        assert!(c.arp.is_empty());
    }

    #[tokio::test]
    async fn arp_from_either_table_and_the_old_one_only_when_the_new_is_empty() {
        let old = vec![
            (SYS_NAME.to_string(), s(b"r")),
            (
                format!("{ARP_MEDIA}.1.192.0.2.10"),
                s(&[2, 0, 0, 0, 0, 0x10]),
            ),
        ];
        let c = read(&agent(old.clone()), MAX_ROWS).await.unwrap();
        assert_eq!(
            c.arp,
            vec![ArpEntry {
                address: "192.0.2.10".parse().unwrap(),
                mac: Mac([2, 0, 0, 0, 0, 0x10])
            }]
        );
        let mut both = old;
        both.push((
            format!("{ARP_PHYSICAL}.1.1.4.192.0.2.11"),
            s(&[2, 0, 0, 0, 0, 0x11]),
        ));
        let c = read(&agent(both), MAX_ROWS).await.unwrap();
        assert_eq!(c.arp.len(), 1);
        assert_eq!(c.arp[0].address.to_string(), "192.0.2.11");
    }

    #[tokio::test]
    async fn cdp_neighbours_are_read() {
        let rows = vec![
            (SYS_NAME.to_string(), s(b"sw")),
            (format!("{IF_NAME}.4"), s(b"Gi0/4")),
            (format!("{CDP_CACHE}.3.4.1"), SnmpValue::Integer(1)),
            (format!("{CDP_CACHE}.4.4.1"), s(&[192, 0, 2, 77])),
            (format!("{CDP_CACHE}.6.4.1"), s(b"access-7.example.test")),
            (format!("{CDP_CACHE}.7.4.1"), s(b"Gi0/48")),
        ];
        let c = read(&agent(rows), MAX_ROWS).await.unwrap();
        assert_eq!(
            c.cdp,
            vec![CdpNeighbour {
                local_port: "Gi0/4".into(),
                device_id: "access-7.example.test".into(),
                remote_port: "Gi0/48".into(),
                address: Some("192.0.2.77".parse().unwrap()),
            }]
        );
    }

    #[tokio::test]
    async fn a_table_over_the_cap_is_cut_and_said_so() {
        let mut rows = vec![(SYS_NAME.to_string(), s(b"sw"))];
        for i in 0..10u8 {
            rows.push((
                format!("{FDB_BRIDGE}.{}", mac_index([2, 0, 0, 0, 1, i])),
                SnmpValue::Integer(1),
            ));
        }
        let c = read(&agent(rows), 4).await.unwrap();
        assert_eq!(c.fdb.len(), 4);
        assert_eq!(c.capped(), vec!["dot1dTpFdbPort"]);
    }

    /// A session whose walk of one subtree fails the way a dropped request does.
    struct BrokenWalk {
        inner: Box<dyn SnmpSession>,
        root: crate::proto::snmp::Oid,
    }

    #[async_trait::async_trait]
    impl SnmpSession for BrokenWalk {
        fn version(&self) -> crate::proto::snmp::SnmpVersion {
            self.inner.version()
        }
        async fn get(
            &self,
            oids: &[crate::proto::snmp::Oid],
        ) -> Result<Vec<SnmpVarbind>, ProtoError> {
            self.inner.get(oids).await
        }
        async fn walk(
            &self,
            root: &crate::proto::snmp::Oid,
        ) -> Result<Vec<SnmpVarbind>, ProtoError> {
            if *root == self.root {
                return Err(ProtoError::timeout("no SNMP answer"));
            }
            self.inner.walk(root).await
        }
    }

    #[tokio::test]
    async fn a_failing_table_is_reported_and_the_rest_is_kept() {
        let a = agent(vec![
            (SYS_NAME.into(), s(b"sw")),
            (
                format!("{ARP_MEDIA}.1.192.0.2.10"),
                s(&[2, 0, 0, 0, 0, 0x10]),
            ),
            (format!("{FDB_BRIDGE}.2.0.0.0.0.1"), SnmpValue::Integer(1)),
        ]);
        let cred = Credential::SnmpV2c {
            community: "public".into(),
        };
        let inner = a
            .open(
                "192.0.2.1:161".parse().unwrap(),
                &cred,
                Duration::from_secs(1),
            )
            .await
            .unwrap();
        let session = BrokenWalk {
            inner,
            root: oid(FDB_BRIDGE),
        };
        let c = collect_with_cap(&session, 10).await.unwrap();
        assert_eq!(c.arp.len(), 1);
        assert!(c.fdb.is_empty());
        let t = c
            .tables
            .iter()
            .find(|t| t.table == "dot1dTpFdbPort")
            .unwrap();
        assert!(matches!(t.state, TableState::Failed { .. }), "{t:?}");
    }

    #[tokio::test]
    async fn an_agent_that_stops_answering_fails_the_read() {
        let a = agent(vec![(SYS_NAME.into(), s(b"sw"))]);
        let cred = Credential::SnmpV2c {
            community: "public".into(),
        };
        let session = a
            .open(
                "192.0.2.1:161".parse().unwrap(),
                &cred,
                Duration::from_secs(1),
            )
            .await
            .unwrap();
        a.fail_with(Some(ProtoError::timeout("no SNMP answer")));
        let err = collect_with_cap(session.as_ref(), 10).await.unwrap_err();
        assert_eq!(err.kind, FailureKind::Timeout);
    }

    #[test]
    fn logical_ports() {
        for n in [
            "Vlan1",
            "vlan20",
            "bridge",
            "Bridge-LAN",
            "lo",
            "Lo0",
            "Loopback0",
            "Tunnel1",
            "wg0",
            "pppoe-out1",
            "CPU",
            "br0",
        ] {
            assert!(is_logical_port(n), "{n}");
        }
        for n in [
            "Gi1/0/1",
            "ether5",
            "sfp-sfpplus1",
            "Po1",
            "Eth1/1",
            "port 3",
            "local-uplink",
            "wlan1",
        ] {
            assert!(!is_logical_port(n), "{n}");
        }
    }
}
