//! Which device sits behind which.
//!
//! The method, in the order it runs:
//!
//! 1. Each device is given its MAC addresses: those that any collected ARP table lists for its
//!    management address, and interface MACs that no other device also claims. An address two
//!    devices claim names neither of them.
//! 2. For each device that was read, the port on which it sees each other device: the neighbour
//!    protocols (LLDP, then CDP) where they name the device, else the forwarding table.
//! 3. Seen from the root, the parent of a device is the switch that has it on a port leading away
//!    from the root with the fewest devices behind it: the closest switch on the path. A port
//!    that leads to many devices is an uplink.
//! 4. Several devices on one port of one switch mean a hop that could not be read (a switch with
//!    no SNMP, an unmanaged one). They stay attached to the nearest readable switch and the
//!    evidence says so.
//!
//! Neighbour data can contradict itself, so the result is checked for loops and a loop is broken
//! by taking the next best parent for one of its members.

use super::collect::{Collected, Mac, NeighbourId, is_logical_port};
use probeward_model::DeviceId;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

/// A device that is part of the scan, as the configuration knows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeDevice {
    pub id: DeviceId,
    pub name: String,
    pub address: IpAddr,
    /// Whether it has a master check, which is what a dependent device would wait for.
    pub has_master_check: bool,
}

/// What the parent link rests on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Lldp,
    Cdp,
    /// The forwarding (MAC address) table.
    MacTable,
}

/// How far to trust a proposal. A neighbour protocol names the device on the other end of a
/// cable. A forwarding table only says on which port a device was seen, which is the same thing
/// unless another switch sits between them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub protocol: Protocol,
    /// The port on the parent that leads to the device.
    pub parent_port: String,
    /// The device's own port towards the parent, where a neighbour table or its own
    /// forwarding table says which it is.
    pub child_port: Option<String>,
    /// Devices seen on that port of the parent, this one included.
    pub devices_on_port: usize,
    /// Said when the port leads to several devices, or the evidence is thinner than usual.
    pub note: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    pub device: DeviceId,
    pub parent: Option<DeviceId>,
    pub parent_has_master_check: bool,
    pub evidence: Option<Evidence>,
    pub confidence: Option<Confidence>,
    /// Why there is no parent: the root, or what was missing.
    pub reason: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "basis", rename_all = "snake_case")]
pub enum RootBasis {
    /// The operator named it.
    Chosen,
    /// Nobody named one, so the device that sees the most other devices was taken.
    MostNeighbours { seen: usize },
    /// No device could be read.
    None,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inference {
    pub root: Option<DeviceId>,
    pub root_basis: RootBasis,
    /// One plain sentence about how the root was chosen.
    pub root_note: String,
    /// One per device in scope, in the order given.
    pub proposals: Vec<Proposal>,
    pub notes: Vec<String>,
}

/// A link from a device that was read to another device in scope.
#[derive(Clone, Debug)]
struct Link {
    port: String,
    /// What a neighbour protocol said about this very link, if anything.
    neighbour: Option<(Protocol, Option<String>)>,
}

#[derive(Clone, Debug)]
struct Candidate {
    parent: DeviceId,
    port: String,
    behind: usize,
}

/// Work out the parent of each device.
///
/// `tables` holds the devices that could be read; every other device in `devices` can only be
/// placed by what the others saw of it. `root` is the operator's choice, if they made one.
pub fn infer(
    devices: &[ScopeDevice],
    tables: &BTreeMap<DeviceId, Collected>,
    root: Option<DeviceId>,
) -> Inference {
    let order: HashMap<DeviceId, usize> =
        devices.iter().enumerate().map(|(i, d)| (d.id, i)).collect();
    let by_id: HashMap<DeviceId, &ScopeDevice> = devices.iter().map(|d| (d.id, d)).collect();
    let tables: BTreeMap<DeviceId, &Collected> = tables
        .iter()
        .filter(|(id, _)| by_id.contains_key(id))
        .map(|(id, c)| (*id, c))
        .collect();
    let name = |id: DeviceId| by_id.get(&id).map_or("?", |d| d.name.as_str());

    let owners = Owners::build(devices, &tables);
    let resolver = Resolver::build(devices, &tables, &owners);
    let towards = build_links(&tables, &owners, &resolver);

    let mut notes = Vec::new();
    let (root, root_basis, root_note) = choose_root(devices, &tables, &towards, root, &mut notes);

    let mut proposals = Vec::with_capacity(devices.len());
    let Some(root_id) = root else {
        for d in devices {
            proposals.push(Proposal {
                device: d.id,
                parent: None,
                parent_has_master_check: false,
                evidence: None,
                confidence: None,
                reason: Some(
                    "No device could be read, so there is no data to place anything with.".into(),
                ),
            });
        }
        return Inference {
            root,
            root_basis,
            root_note,
            proposals,
            notes,
        };
    };

    // Each switch's own port towards the root.
    let up: BTreeMap<DeviceId, String> = towards
        .iter()
        .filter(|(s, _)| **s != root_id)
        .filter_map(|(s, links)| links.get(&root_id).map(|l| (*s, l.port.clone())))
        .collect();
    let mut behind: HashMap<(DeviceId, String), usize> = HashMap::new();
    for (s, links) in &towards {
        for l in links.values() {
            *behind.entry((*s, l.port.clone())).or_default() += 1;
        }
    }

    // Every acceptable parent of each device, best first, and why the others were passed over.
    let mut candidates: BTreeMap<DeviceId, Vec<Candidate>> = BTreeMap::new();
    let mut skipped: BTreeMap<DeviceId, Vec<String>> = BTreeMap::new();
    for d in devices.iter().filter(|d| d.id != root_id) {
        let mut found = Vec::new();
        for (s, links) in &towards {
            let Some(link) = links.get(&d.id) else {
                continue;
            };
            if *s == d.id {
                continue;
            }
            if *s != root_id {
                match up.get(s) {
                    None => {
                        skipped.entry(d.id).or_default().push(format!(
                            "it was seen only by {}, which cannot see the root",
                            name(*s)
                        ));
                        continue;
                    }
                    Some(u) if *u == link.port => {
                        skipped.entry(d.id).or_default().push(format!(
                            "it was seen only on port {} of {}, which is the port towards the root, so it is not below it",
                            link.port,
                            name(*s)
                        ));
                        continue;
                    }
                    Some(_) => {}
                }
            }
            // The device's own view: if it reaches this switch through anything other than its
            // own way to the root, the switch is below it.
            if let (Some(back), Some(u)) =
                (towards.get(&d.id).and_then(|l| l.get(s)), up.get(&d.id))
                && back.port != *u
            {
                skipped.entry(d.id).or_default().push(format!(
                    "{} sees it on port {}, but it sees {} on a port that does not lead to the root, so {} is below it",
                    name(*s),
                    link.port,
                    name(*s),
                    name(*s)
                ));
                continue;
            }
            found.push(Candidate {
                parent: *s,
                port: link.port.clone(),
                behind: behind
                    .get(&(*s, link.port.clone()))
                    .copied()
                    .unwrap_or(usize::MAX),
            });
        }
        found.sort_by(|a, b| {
            (a.behind, order.get(&a.parent), &a.port).cmp(&(
                b.behind,
                order.get(&b.parent),
                &b.port,
            ))
        });
        candidates.insert(d.id, found);
    }

    // Take the best candidate; break any loop by moving one member on to its next candidate.
    let mut cursor: BTreeMap<DeviceId, usize> = BTreeMap::new();
    let mut loops: BTreeMap<DeviceId, Vec<String>> = BTreeMap::new();
    let bound = candidates.values().map(Vec::len).sum::<usize>() + devices.len() + 1;
    for _ in 0..bound {
        let parent_of = |id: &DeviceId| {
            candidates
                .get(id)
                .and_then(|c| c.get(cursor.get(id).copied().unwrap_or(0)))
                .map(|c| c.parent)
        };
        let Some(cycle) = find_cycle(devices, &parent_of) else {
            break;
        };
        // The same member every time for the same data, so a rerun gives the same answer.
        let Some(&loser) = cycle.iter().max() else {
            break;
        };
        *cursor.entry(loser).or_default() += 1;
        loops.insert(loser, cycle.iter().map(|d| name(*d).to_owned()).collect());
    }

    // How many devices ended up on each port of each parent.
    let mut chosen: BTreeMap<DeviceId, Candidate> = BTreeMap::new();
    for (id, list) in &candidates {
        if let Some(c) = list.get(cursor.get(id).copied().unwrap_or(0)) {
            chosen.insert(*id, c.clone());
        }
    }
    let mut on_port: HashMap<(DeviceId, String), usize> = HashMap::new();
    for c in chosen.values() {
        *on_port.entry((c.parent, c.port.clone())).or_default() += 1;
    }

    for d in devices {
        if d.id == root_id {
            proposals.push(Proposal {
                device: d.id,
                parent: None,
                parent_has_master_check: false,
                evidence: None,
                confidence: None,
                reason: Some("This is the root: nothing sits above it.".into()),
            });
            continue;
        }
        let Some(c) = chosen.get(&d.id) else {
            proposals.push(Proposal {
                device: d.id,
                parent: None,
                parent_has_master_check: false,
                evidence: None,
                confidence: None,
                reason: Some(no_parent_reason(
                    d,
                    skipped.get(&d.id),
                    loops.get(&d.id),
                    &owners,
                    &towards,
                    tables.contains_key(&d.id),
                )),
            });
            continue;
        };
        let link = towards.get(&c.parent).and_then(|l| l.get(&d.id));
        let neighbour = link.and_then(|l| l.neighbour.clone());
        let shared = on_port
            .get(&(c.parent, c.port.clone()))
            .copied()
            .unwrap_or(1);
        let (protocol, remote) = match &neighbour {
            Some((p, r)) => (*p, r.clone()),
            None => (Protocol::MacTable, None),
        };
        let child_port = remote
            .filter(|p| !p.is_empty())
            .or_else(|| {
                // The child's own port towards its parent.
                towards
                    .get(&d.id)
                    .and_then(|l| l.get(&c.parent))
                    .map(|l| l.port.clone())
            })
            .or_else(|| up.get(&d.id).cloned());
        let direct = neighbour.is_some();
        let (confidence, note) = if direct {
            (Confidence::High, None)
        } else if shared >= 2 {
            (
                Confidence::Low,
                Some(format!(
                    "{shared} devices are seen on port {} of {} and none of them is a neighbour of it: there may be a switch in between that could not be read, so they are all attached here.",
                    c.port,
                    name(c.parent)
                )),
            )
        } else {
            (Confidence::Medium, None)
        };
        let parent_has_master_check = by_id.get(&c.parent).is_some_and(|p| p.has_master_check);
        proposals.push(Proposal {
            device: d.id,
            parent: Some(c.parent),
            parent_has_master_check,
            evidence: Some(Evidence {
                protocol,
                parent_port: c.port.clone(),
                child_port,
                devices_on_port: shared,
                note,
            }),
            confidence: Some(confidence),
            reason: None,
        });
    }
    Inference {
        root,
        root_basis,
        root_note,
        proposals,
        notes,
    }
}

/// The first loop in the parent links, as the devices on it, if there is one.
fn find_cycle(
    devices: &[ScopeDevice],
    parent_of: &dyn Fn(&DeviceId) -> Option<DeviceId>,
) -> Option<Vec<DeviceId>> {
    let mut finished: BTreeSet<DeviceId> = BTreeSet::new();
    for d in devices {
        let mut path: Vec<DeviceId> = Vec::new();
        let mut at = Some(d.id);
        while let Some(cur) = at {
            if finished.contains(&cur) {
                break;
            }
            if let Some(i) = path.iter().position(|p| *p == cur) {
                return Some(path[i..].to_vec());
            }
            path.push(cur);
            at = parent_of(&cur);
        }
        finished.extend(path);
    }
    None
}

fn no_parent_reason(
    d: &ScopeDevice,
    skipped: Option<&Vec<String>>,
    in_loop: Option<&Vec<String>>,
    owners: &Owners,
    towards: &BTreeMap<DeviceId, BTreeMap<DeviceId, Link>>,
    was_read: bool,
) -> String {
    if let Some(cycle) = in_loop {
        return format!(
            "The neighbour data forms a loop ({}) and no other device sees this one, so no parent is proposed.",
            cycle.join(", ")
        );
    }
    if let Some(list) = skipped
        && !list.is_empty()
    {
        let mut unique: Vec<&String> = Vec::new();
        for s in list {
            if !unique.contains(&s) {
                unique.push(s);
            }
        }
        let joined = unique
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        return format!("No parent could be proposed: {joined}.");
    }
    let seen_by_anyone = towards.values().any(|l| l.contains_key(&d.id));
    if !seen_by_anyone {
        let mut out = String::from(
            "It was not seen in the neighbour or MAC address data of any device that was read",
        );
        if let Some(others) = owners.ambiguous_for(d.id) {
            out.push_str(&format!(
                "; its MAC address {} is also claimed by another device, so MAC tables cannot tell them apart",
                others
            ));
        } else if !owners.has_mac(d.id) {
            out.push_str(&format!(
                "; no ARP table lists its address {}, so its MAC address is not known",
                d.address
            ));
        }
        if !was_read {
            out.push_str("; it was not read itself either");
        }
        out.push('.');
        return out;
    }
    "It was seen, but not in a way that places it below any device.".into()
}

fn choose_root(
    devices: &[ScopeDevice],
    tables: &BTreeMap<DeviceId, &Collected>,
    towards: &BTreeMap<DeviceId, BTreeMap<DeviceId, Link>>,
    wanted: Option<DeviceId>,
    notes: &mut Vec<String>,
) -> (Option<DeviceId>, RootBasis, String) {
    if let Some(w) = wanted {
        if devices.iter().any(|d| d.id == w) {
            return (
                Some(w),
                RootBasis::Chosen,
                "The root was chosen by you.".into(),
            );
        }
        notes.push("The chosen root is not among the devices in scope, so one was picked.".into());
    }
    let mut best: Option<(usize, DeviceId)> = None;
    for d in devices {
        if !tables.contains_key(&d.id) {
            continue;
        }
        let seen = towards.get(&d.id).map_or(0, BTreeMap::len);
        if best.is_none_or(|(n, _)| seen > n) {
            best = Some((seen, d.id));
        }
    }
    match best {
        Some((seen, id)) => (
            Some(id),
            RootBasis::MostNeighbours { seen },
            format!(
                "No root was chosen, so the device that sees the most other devices ({seen}) was taken."
            ),
        ),
        None => (
            None,
            RootBasis::None,
            "No device could be read, so there is no root.".into(),
        ),
    }
}

fn single(devs: &BTreeSet<DeviceId>) -> Option<DeviceId> {
    let mut it = devs.iter();
    match (it.next(), it.next()) {
        (Some(d), None) => Some(*d),
        _ => None,
    }
}

/// Which device each MAC address belongs to, and which are claimed twice.
struct Owners {
    owner: HashMap<Mac, DeviceId>,
    macs_of: HashMap<DeviceId, BTreeSet<Mac>>,
    ambiguous: HashMap<Mac, BTreeSet<DeviceId>>,
}

impl Owners {
    fn build(devices: &[ScopeDevice], tables: &BTreeMap<DeviceId, &Collected>) -> Owners {
        let mut by_address: HashMap<IpAddr, Vec<DeviceId>> = HashMap::new();
        for d in devices {
            by_address.entry(d.address).or_default().push(d.id);
        }
        // A management address that two devices share cannot say which of them answered.
        let by_address = unique(by_address);

        let mut arp_claims: HashMap<Mac, BTreeSet<DeviceId>> = HashMap::new();
        let mut interface_claims: HashMap<Mac, BTreeSet<DeviceId>> = HashMap::new();
        for (id, c) in tables {
            for e in &c.arp {
                if let Some(dev) = by_address.get(&e.address) {
                    arp_claims.entry(e.mac).or_default().insert(*dev);
                }
            }
            for i in &c.interfaces {
                if let Some(m) = i.mac {
                    interface_claims.entry(m).or_default().insert(*id);
                }
            }
        }
        let mut owner = HashMap::new();
        let mut ambiguous = HashMap::new();
        for (m, devs) in &arp_claims {
            match single(devs) {
                Some(d) => {
                    owner.insert(*m, d);
                }
                None => {
                    ambiguous.insert(*m, devs.clone());
                }
            }
        }
        for (m, devs) in &interface_claims {
            if owner.contains_key(m) || ambiguous.contains_key(m) {
                continue;
            }
            match single(devs) {
                Some(d) => {
                    owner.insert(*m, d);
                }
                None => {
                    ambiguous.insert(*m, devs.clone());
                }
            }
        }
        let mut macs_of: HashMap<DeviceId, BTreeSet<Mac>> = HashMap::new();
        for (m, d) in &owner {
            macs_of.entry(*d).or_default().insert(*m);
        }
        Owners {
            owner,
            macs_of,
            ambiguous,
        }
    }

    fn has_mac(&self, d: DeviceId) -> bool {
        self.macs_of.contains_key(&d)
    }

    /// The first MAC address of `d` that another device also claims, for the explanation.
    fn ambiguous_for(&self, d: DeviceId) -> Option<Mac> {
        self.ambiguous
            .iter()
            .filter(|(_, devs)| devs.contains(&d))
            .map(|(m, _)| *m)
            .min()
    }
}

/// The keys that name exactly one device.
fn unique<K: std::hash::Hash + Eq>(m: HashMap<K, Vec<DeviceId>>) -> HashMap<K, DeviceId> {
    m.into_iter()
        .filter_map(|(k, v)| match v.as_slice() {
            [only] => Some((k, *only)),
            _ => None,
        })
        .collect()
}

/// Turns what a neighbour announced into a device in scope.
struct Resolver {
    by_address: HashMap<IpAddr, DeviceId>,
    by_name: HashMap<String, DeviceId>,
}

impl Resolver {
    fn build(
        devices: &[ScopeDevice],
        tables: &BTreeMap<DeviceId, &Collected>,
        _owners: &Owners,
    ) -> Resolver {
        let mut addr: HashMap<IpAddr, Vec<DeviceId>> = HashMap::new();
        let mut names: HashMap<String, Vec<DeviceId>> = HashMap::new();
        for d in devices {
            addr.entry(d.address).or_default().push(d.id);
            names
                .entry(d.name.trim().to_ascii_lowercase())
                .or_default()
                .push(d.id);
            if let Some(s) = tables.get(&d.id).and_then(|c| c.sys_name.as_deref()) {
                let e = names.entry(s.trim().to_ascii_lowercase()).or_default();
                if !e.contains(&d.id) {
                    e.push(d.id);
                }
            }
        }
        Resolver {
            by_address: unique(addr),
            by_name: unique(names),
        }
    }

    /// A name as a neighbour announces it: `access-7.example.test` and `access-7` are one device.
    fn by_name(&self, name: &str) -> Option<DeviceId> {
        let lower = name.trim().to_ascii_lowercase();
        // CDP appends a serial number in parentheses on some platforms.
        let lower = lower.split('(').next().unwrap_or("").trim().to_owned();
        if lower.is_empty() {
            return None;
        }
        self.by_name.get(&lower).copied().or_else(|| {
            let short = lower.split('.').next().unwrap_or("");
            // A dotted name that is really an address is not a host name.
            if short.is_empty() || short.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
            self.by_name.get(short).copied()
        })
    }
}

/// For each device that was read, the ports towards the other devices in scope.
fn build_links(
    tables: &BTreeMap<DeviceId, &Collected>,
    owners: &Owners,
    resolver: &Resolver,
) -> BTreeMap<DeviceId, BTreeMap<DeviceId, Link>> {
    let mut out: BTreeMap<DeviceId, BTreeMap<DeviceId, Link>> = BTreeMap::new();
    for (s, c) in tables {
        let mut votes: BTreeMap<DeviceId, BTreeMap<&str, usize>> = BTreeMap::new();
        for e in &c.fdb {
            let Some(target) = owners.owner.get(&e.mac).copied() else {
                continue;
            };
            if target == *s || is_logical_port(&e.port) {
                continue;
            }
            *votes
                .entry(target)
                .or_default()
                .entry(e.port.as_str())
                .or_default() += 1;
        }
        let links = out.entry(*s).or_default();
        for (target, ports) in votes {
            // The port with most addresses; the name settles a tie so the answer is stable.
            let best = ports
                .iter()
                .max_by(|a, b| a.1.cmp(b.1).then_with(|| b.0.cmp(a.0)))
                .map(|(p, _)| (*p).to_owned());
            if let Some(port) = best {
                links.insert(
                    target,
                    Link {
                        port,
                        neighbour: None,
                    },
                );
            }
        }
        // A neighbour names the device on the other end of the cable, which beats where its
        // address happened to be learned. LLDP before CDP, and the first port by name.
        let mut direct: BTreeMap<DeviceId, (Protocol, String, Option<String>)> = BTreeMap::new();
        let mut offer = |target: DeviceId, protocol: Protocol, port: &str, remote: &str| {
            if target == *s || is_logical_port(port) {
                return;
            }
            let remote = Some(remote.to_owned()).filter(|r| !r.is_empty());
            let entry = (protocol, port.to_owned(), remote);
            match direct.get(&target) {
                Some((p, lp, _)) if (*p, lp.as_str()) <= (protocol, port) => {}
                _ => {
                    direct.insert(target, entry);
                }
            }
        };
        for n in &c.lldp {
            let target = n
                .addresses
                .iter()
                .find_map(|a| resolver.by_address.get(a).copied())
                .or_else(|| match &n.chassis {
                    Some(NeighbourId::Mac(m)) => owners.owner.get(m).copied(),
                    _ => None,
                })
                .or_else(|| match &n.chassis {
                    Some(NeighbourId::Name(x)) => resolver.by_name(x),
                    _ => None,
                })
                .or_else(|| n.sys_name.as_deref().and_then(|x| resolver.by_name(x)));
            if let Some(t) = target {
                offer(t, Protocol::Lldp, &n.local_port, &n.remote_port);
            }
        }
        for n in &c.cdp {
            let target = n
                .address
                .and_then(|a| resolver.by_address.get(&a).copied())
                .or_else(|| resolver.by_name(&n.device_id));
            if let Some(t) = target {
                offer(t, Protocol::Cdp, &n.local_port, &n.remote_port);
            }
        }
        for (target, (protocol, port, remote)) in direct {
            links.insert(
                target,
                Link {
                    port,
                    neighbour: Some((protocol, remote)),
                },
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::collect::{
        ArpEntry, CdpNeighbour, FdbEntry, FdbSource, Interface, LldpNeighbour,
    };
    use super::*;

    fn id(n: u8) -> DeviceId {
        format!("00000000-0000-0000-0000-{n:012}")
            .parse()
            .expect("a device id")
    }

    fn ip(n: u8) -> IpAddr {
        format!("192.0.2.{n}").parse().unwrap()
    }

    fn mac(n: u8) -> Mac {
        Mac([2, 0, 0, 0, 0, n])
    }

    fn dev(n: u8) -> ScopeDevice {
        ScopeDevice {
            id: id(n),
            name: format!("device-{n}"),
            address: ip(n),
            has_master_check: true,
        }
    }

    fn devices(ns: &[u8]) -> Vec<ScopeDevice> {
        ns.iter().map(|n| dev(*n)).collect()
    }

    fn arp(ns: &[u8]) -> Vec<ArpEntry> {
        ns.iter()
            .map(|n| ArpEntry {
                address: ip(*n),
                mac: mac(*n),
            })
            .collect()
    }

    fn fdb(entries: &[(u8, &str)]) -> Vec<FdbEntry> {
        entries
            .iter()
            .map(|(n, port)| FdbEntry {
                mac: mac(*n),
                port: (*port).to_owned(),
                source: FdbSource::Bridge,
            })
            .collect()
    }

    fn lldp(local: &str, target: u8, remote: &str) -> LldpNeighbour {
        LldpNeighbour {
            local_port: local.into(),
            chassis: Some(NeighbourId::Mac(mac(target))),
            remote_port: remote.into(),
            sys_name: None,
            addresses: vec![],
        }
    }

    fn net(entries: Vec<(u8, Collected)>) -> BTreeMap<DeviceId, Collected> {
        entries.into_iter().map(|(n, c)| (id(n), c)).collect()
    }

    fn with_mac(n: u8) -> Vec<Interface> {
        vec![Interface {
            index: 1,
            name: "mgmt0".into(),
            mac: Some(mac(n)),
        }]
    }

    fn parent_of(inf: &Inference, n: u8) -> Option<DeviceId> {
        inf.proposals
            .iter()
            .find(|p| p.device == id(n))
            .and_then(|p| p.parent)
    }

    fn proposal(inf: &Inference, n: u8) -> &Proposal {
        inf.proposals.iter().find(|p| p.device == id(n)).unwrap()
    }

    /// core 1 -- distribution 2 -- access 3 -- server 4, the server cannot be read.
    fn chain() -> (Vec<ScopeDevice>, BTreeMap<DeviceId, Collected>) {
        let t = net(vec![
            (
                1,
                Collected {
                    arp: arp(&[2, 3, 4]),
                    interfaces: with_mac(1),
                    fdb: fdb(&[(2, "Gi1"), (3, "Gi1"), (4, "Gi1")]),
                    ..Default::default()
                },
            ),
            (
                2,
                Collected {
                    fdb: fdb(&[(1, "Gi0"), (3, "Gi2"), (4, "Gi2")]),
                    ..Default::default()
                },
            ),
            (
                3,
                Collected {
                    fdb: fdb(&[(1, "Gi0"), (2, "Gi0"), (4, "Fa5")]),
                    ..Default::default()
                },
            ),
        ]);
        (devices(&[1, 2, 3, 4]), t)
    }

    #[test]
    fn a_chain_of_switches_gives_the_closest_switch_as_parent() {
        let (d, t) = chain();
        let inf = infer(&d, &t, Some(id(1)));
        assert_eq!(inf.root, Some(id(1)));
        assert_eq!(inf.root_basis, RootBasis::Chosen);
        assert_eq!(parent_of(&inf, 2), Some(id(1)));
        assert_eq!(parent_of(&inf, 3), Some(id(2)));
        assert_eq!(parent_of(&inf, 4), Some(id(3)));
        assert_eq!(parent_of(&inf, 1), None);
        let p4 = proposal(&inf, 4);
        let e = p4.evidence.as_ref().unwrap();
        assert_eq!(e.protocol, Protocol::MacTable);
        assert_eq!(e.parent_port, "Fa5");
        assert_eq!(e.devices_on_port, 1);
        assert_eq!(p4.confidence, Some(Confidence::Medium));
        assert!(p4.parent_has_master_check);
        // Port towards its parent: device 3's own port towards the root is not the child's, so
        // the server (unread) has none to show.
        let e3 = proposal(&inf, 3).evidence.as_ref().unwrap();
        assert_eq!(e3.parent_port, "Gi2");
        assert_eq!(e3.child_port.as_deref(), Some("Gi0"));
    }

    #[test]
    fn the_root_is_chosen_by_who_sees_most_when_nobody_says() {
        let (d, t) = chain();
        let inf = infer(&d, &t, None);
        // Devices 1, 2 and 3 see 3, 3 and 3 other devices; the first in order wins the tie.
        assert!(matches!(
            inf.root_basis,
            RootBasis::MostNeighbours { seen: 3 }
        ));
        assert!(inf.root_note.contains("sees the most other devices"));
        assert_eq!(inf.root, Some(id(1)));
    }

    #[test]
    fn a_root_outside_the_scope_falls_back_and_says_so() {
        let (d, t) = chain();
        let inf = infer(&d, &t, Some(id(99)));
        assert!(matches!(inf.root_basis, RootBasis::MostNeighbours { .. }));
        assert!(inf.notes.iter().any(|n| n.contains("not among")));
    }

    #[test]
    fn lldp_alone_places_devices_with_high_confidence() {
        let t = net(vec![
            (
                1,
                Collected {
                    arp: arp(&[2, 3]),
                    interfaces: with_mac(1),
                    lldp: vec![lldp("Gi1", 2, "Te0")],
                    ..Default::default()
                },
            ),
            (
                2,
                Collected {
                    lldp: vec![lldp("Te0", 1, "Gi1"), lldp("Gi5", 3, "Gi0")],
                    ..Default::default()
                },
            ),
            (
                3,
                Collected {
                    lldp: vec![lldp("Gi0", 2, "Gi5")],
                    ..Default::default()
                },
            ),
        ]);
        let d = devices(&[1, 2, 3]);
        let inf = infer(&d, &t, Some(id(1)));
        assert_eq!(parent_of(&inf, 2), Some(id(1)));
        assert_eq!(parent_of(&inf, 3), Some(id(2)));
        let p = proposal(&inf, 3);
        let e = p.evidence.as_ref().unwrap();
        assert_eq!(e.protocol, Protocol::Lldp);
        assert_eq!(e.parent_port, "Gi5");
        assert_eq!(e.child_port.as_deref(), Some("Gi0"));
        assert_eq!(p.confidence, Some(Confidence::High));
    }

    #[test]
    fn cdp_names_a_neighbour_by_address_or_name() {
        let t = net(vec![
            (
                1,
                Collected {
                    cdp: vec![
                        CdpNeighbour {
                            local_port: "Gi1".into(),
                            device_id: "something-else".into(),
                            remote_port: "Gi48".into(),
                            address: Some(ip(2)),
                        },
                        CdpNeighbour {
                            local_port: "Gi2".into(),
                            device_id: "DEVICE-3.example.test".into(),
                            remote_port: "Gi1".into(),
                            address: None,
                        },
                    ],
                    ..Default::default()
                },
            ),
            (
                2,
                Collected {
                    cdp: vec![],
                    ..Default::default()
                },
            ),
        ]);
        let d = devices(&[1, 2, 3]);
        let inf = infer(&d, &t, Some(id(1)));
        let p2 = proposal(&inf, 2);
        assert_eq!(p2.parent, Some(id(1)));
        assert_eq!(p2.evidence.as_ref().unwrap().protocol, Protocol::Cdp);
        assert_eq!(
            proposal(&inf, 3).evidence.as_ref().unwrap().parent_port,
            "Gi2"
        );
        assert_eq!(proposal(&inf, 3).confidence, Some(Confidence::High));
    }

    #[test]
    fn the_neighbour_protocol_wins_over_the_forwarding_table() {
        // The forwarding table learned device 2 on Gi9, LLDP says it is plugged into Gi1.
        let t = net(vec![(
            1,
            Collected {
                arp: arp(&[2]),
                fdb: fdb(&[(2, "Gi9")]),
                lldp: vec![lldp("Gi1", 2, "Te0")],
                ..Default::default()
            },
        )]);
        let inf = infer(&devices(&[1, 2]), &t, Some(id(1)));
        let e = proposal(&inf, 2).evidence.clone().unwrap();
        assert_eq!(e.parent_port, "Gi1");
        assert_eq!(e.protocol, Protocol::Lldp);
    }

    #[test]
    fn mixed_evidence_each_device_keeps_its_own() {
        let t = net(vec![
            (
                1,
                Collected {
                    arp: arp(&[2, 3]),
                    interfaces: with_mac(1),
                    fdb: fdb(&[(2, "Gi1"), (3, "Gi1")]),
                    lldp: vec![lldp("Gi1", 2, "Gi0")],
                    ..Default::default()
                },
            ),
            (
                2,
                Collected {
                    fdb: fdb(&[(1, "Gi0"), (3, "Gi4")]),
                    ..Default::default()
                },
            ),
        ]);
        let inf = infer(&devices(&[1, 2, 3]), &t, Some(id(1)));
        assert_eq!(
            proposal(&inf, 2).evidence.as_ref().unwrap().protocol,
            Protocol::Lldp
        );
        let p3 = proposal(&inf, 3);
        assert_eq!(p3.parent, Some(id(2)));
        assert_eq!(p3.evidence.as_ref().unwrap().protocol, Protocol::MacTable);
        assert_eq!(p3.confidence, Some(Confidence::Medium));
    }

    #[test]
    fn a_device_seen_only_on_an_uplink_gets_no_parent_and_a_reason() {
        // Device 4 is seen by the access switch 3 on the port towards the root: it is above it
        // or beside it, and the root's own table does not list it.
        let t = net(vec![
            (
                1,
                Collected {
                    arp: arp(&[2, 3, 4]),
                    interfaces: with_mac(1),
                    fdb: fdb(&[(2, "Gi1"), (3, "Gi2")]),
                    ..Default::default()
                },
            ),
            (
                3,
                Collected {
                    fdb: fdb(&[(1, "Gi0"), (4, "Gi0")]),
                    ..Default::default()
                },
            ),
        ]);
        let inf = infer(&devices(&[1, 2, 3, 4]), &t, Some(id(1)));
        let p = proposal(&inf, 4);
        assert_eq!(p.parent, None);
        let r = p.reason.as_deref().unwrap();
        assert!(r.contains("port towards the root"), "{r}");
        assert!(r.contains("device-3"), "{r}");
    }

    #[test]
    fn a_device_seen_by_a_switch_that_cannot_see_the_root_is_not_placed_there() {
        let t = net(vec![
            (
                1,
                Collected {
                    arp: arp(&[2, 3]),
                    fdb: fdb(&[(2, "Gi1")]),
                    ..Default::default()
                },
            ),
            (
                2,
                Collected {
                    fdb: fdb(&[(3, "Gi3")]),
                    ..Default::default()
                },
            ),
        ]);
        let inf = infer(&devices(&[1, 2, 3]), &t, Some(id(1)));
        let r = proposal(&inf, 3).reason.clone().unwrap();
        assert!(r.contains("cannot see the root"), "{r}");
    }

    #[test]
    fn a_device_seen_nowhere_has_no_proposal_and_says_why() {
        let (mut d, t) = chain();
        d.push(dev(9));
        let inf = infer(&d, &t, Some(id(1)));
        let p = proposal(&inf, 9);
        assert_eq!(p.parent, None);
        let r = p.reason.as_deref().unwrap();
        assert!(r.contains("not seen"), "{r}");
        assert!(r.contains("192.0.2.9"), "no ARP entry is named: {r}");
        assert!(r.contains("not read itself"), "{r}");
    }

    #[test]
    fn two_devices_claiming_one_mac_are_not_placed_by_it() {
        // A proxy answering ARP for both addresses with one hardware address.
        let shared = mac(77);
        let t = net(vec![(
            1,
            Collected {
                arp: vec![
                    ArpEntry {
                        address: ip(5),
                        mac: shared,
                    },
                    ArpEntry {
                        address: ip(6),
                        mac: shared,
                    },
                    ArpEntry {
                        address: ip(2),
                        mac: mac(2),
                    },
                ],
                fdb: vec![
                    FdbEntry {
                        mac: shared,
                        port: "Gi3".into(),
                        source: FdbSource::Bridge,
                    },
                    FdbEntry {
                        mac: mac(2),
                        port: "Gi2".into(),
                        source: FdbSource::Bridge,
                    },
                ],
                ..Default::default()
            },
        )]);
        let inf = infer(&devices(&[1, 2, 5, 6]), &t, Some(id(1)));
        assert_eq!(parent_of(&inf, 2), Some(id(1)));
        for n in [5, 6] {
            let p = proposal(&inf, n);
            assert_eq!(p.parent, None, "device {n}");
            assert!(
                p.reason.as_deref().unwrap().contains("also claimed"),
                "{:?}",
                p.reason
            );
        }
    }

    #[test]
    fn an_unreadable_switch_in_the_middle_leaves_its_devices_on_the_nearest_readable_one() {
        // 1 (core) -- 2 (unreadable switch) -- 3, 4. The core sees all of them on Gi1.
        let t = net(vec![(
            1,
            Collected {
                arp: arp(&[2, 3, 4]),
                fdb: fdb(&[(2, "Gi1"), (3, "Gi1"), (4, "Gi1")]),
                ..Default::default()
            },
        )]);
        let inf = infer(&devices(&[1, 2, 3, 4]), &t, Some(id(1)));
        for n in [2, 3, 4] {
            let p = proposal(&inf, n);
            assert_eq!(p.parent, Some(id(1)), "device {n}");
            let e = p.evidence.as_ref().unwrap();
            assert_eq!(e.devices_on_port, 3);
            assert_eq!(p.confidence, Some(Confidence::Low));
            assert!(e.note.as_deref().unwrap().contains("could not be read"));
        }
    }

    #[test]
    fn a_loop_in_the_neighbour_data_terminates_and_is_broken() {
        // 2, 3 and 4 each see the root on an uplink and each claim to have the next one on
        // another port, in a ring, while none of them sees the one before it.
        let ring = |next: u8| Collected {
            fdb: fdb(&[(1, "Up"), (next, "Down")]),
            ..Default::default()
        };
        let t = net(vec![
            (
                1,
                Collected {
                    arp: arp(&[2, 3, 4]),
                    fdb: fdb(&[(2, "Gi1"), (3, "Gi1"), (4, "Gi1")]),
                    ..Default::default()
                },
            ),
            // 3 has 2 below it, 4 has 3 below it, 2 has 4 below it.
            (3, ring(2)),
            (4, ring(3)),
            (2, ring(4)),
        ]);
        let d = devices(&[1, 2, 3, 4]);
        let inf = infer(&d, &t, Some(id(1)));
        // No chain of parents may lead back to the device it started from.
        for start in [2u8, 3, 4] {
            let mut at = id(start);
            let mut steps = 0;
            while let Some(p) = inf
                .proposals
                .iter()
                .find(|p| p.device == at)
                .and_then(|p| p.parent)
            {
                at = p;
                steps += 1;
                assert!(steps <= 4, "a loop remains from device {start}");
            }
        }
        // Rerunning gives the same answer.
        assert_eq!(inf, infer(&d, &t, Some(id(1))));
    }

    #[test]
    fn logical_ports_say_nothing_about_where_a_device_is_plugged_in() {
        let t = net(vec![(
            1,
            Collected {
                arp: arp(&[2, 3]),
                fdb: fdb(&[(2, "Vlan10"), (3, "Gi4")]),
                lldp: vec![lldp("Bridge", 2, "x")],
                ..Default::default()
            },
        )]);
        let inf = infer(&devices(&[1, 2, 3]), &t, Some(id(1)));
        assert_eq!(parent_of(&inf, 2), None);
        assert_eq!(parent_of(&inf, 3), Some(id(1)));
    }

    #[test]
    fn nothing_readable_gives_no_root_and_a_reason_for_everyone() {
        let inf = infer(&devices(&[1, 2]), &BTreeMap::new(), None);
        assert_eq!(inf.root, None);
        assert_eq!(inf.root_basis, RootBasis::None);
        assert!(
            inf.proposals
                .iter()
                .all(|p| p.parent.is_none() && p.reason.is_some())
        );
    }

    #[test]
    fn a_parent_without_a_master_check_is_flagged() {
        let (mut d, t) = chain();
        d[1].has_master_check = false;
        let inf = infer(&d, &t, Some(id(1)));
        assert!(!proposal(&inf, 3).parent_has_master_check);
        assert!(proposal(&inf, 2).parent_has_master_check);
    }

    #[test]
    fn interface_macs_name_a_device_when_no_arp_table_does_and_no_other_device_claims_them() {
        let t = net(vec![
            (
                1,
                Collected {
                    fdb: fdb(&[(2, "Gi1"), (3, "Gi2")]),
                    ..Default::default()
                },
            ),
            (
                2,
                Collected {
                    interfaces: with_mac(2),
                    ..Default::default()
                },
            ),
            (
                3,
                Collected {
                    // Claims device 2's MAC too, so neither of the two is named by it.
                    interfaces: vec![Interface {
                        index: 1,
                        name: "x".into(),
                        mac: Some(mac(2)),
                    }],
                    ..Default::default()
                },
            ),
        ]);
        let inf = infer(&devices(&[1, 2, 3]), &t, Some(id(1)));
        assert_eq!(parent_of(&inf, 2), None);
        assert_eq!(parent_of(&inf, 3), None);

        // Without the clash device 2 is placed.
        let t = net(vec![
            (
                1,
                Collected {
                    fdb: fdb(&[(2, "Gi1")]),
                    ..Default::default()
                },
            ),
            (
                2,
                Collected {
                    interfaces: with_mac(2),
                    ..Default::default()
                },
            ),
        ]);
        let inf = infer(&devices(&[1, 2]), &t, Some(id(1)));
        assert_eq!(parent_of(&inf, 2), Some(id(1)));
    }
}
