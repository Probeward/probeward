//! Who hangs where, cached per configuration revision.

use super::Node;
use crate::error::ApiResult;
use probeward_model::{DeviceId, GroupId, ProbeId, SensorId};
use probeward_store::{GrantNode, ParentRef, Store, TreeShape};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

/// The parent links of the tree at one configuration revision.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Topology {
    pub revision: i64,
    probes: HashSet<ProbeId>,
    groups: HashMap<GroupId, (ProbeId, Option<GroupId>)>,
    devices: HashMap<DeviceId, (ProbeId, Option<GroupId>)>,
    sensors: HashMap<SensorId, DeviceId>,
}

impl Topology {
    pub fn from_shape(s: TreeShape) -> Topology {
        Topology {
            revision: s.revision,
            probes: s.probes.into_iter().collect(),
            groups: s
                .groups
                .into_iter()
                .map(|(g, p, parent)| (g, (p, parent)))
                .collect(),
            devices: s.devices.into_iter().map(|(d, p, g)| (d, (p, g))).collect(),
            sensors: s.sensors.into_iter().collect(),
        }
    }

    /// The grant nodes on and above `node`, nearest first, ending with its probe. Empty for
    /// the root; `None` when the node does not exist.
    pub fn chain(&self, node: Node) -> Option<Vec<GrantNode>> {
        let mut out = Vec::with_capacity(6);
        let mut group = match node {
            Node::Root => return Some(out),
            Node::Probe(p) => {
                self.probes.contains(&p).then_some(())?;
                out.push(GrantNode::Probe(p));
                return Some(out);
            }
            Node::Group(g) => Some(g),
            Node::Device(_) | Node::Sensor(_) => {
                let d = match node {
                    Node::Sensor(s) => *self.sensors.get(&s)?,
                    Node::Device(d) => d,
                    _ => return None,
                };
                let (p, g) = *self.devices.get(&d)?;
                out.push(GrantNode::Device(d));
                if g.is_none() {
                    out.push(GrantNode::Probe(p));
                    return Some(out);
                }
                g
            }
        };
        // Bounded by the number of groups, so a cycle in bad data cannot hang a request.
        let mut steps = 0;
        while let Some(g) = group {
            let (p, parent) = *self.groups.get(&g)?;
            out.push(GrantNode::Group(g));
            steps += 1;
            if parent.is_none() || steps > self.groups.len() {
                out.push(GrantNode::Probe(p));
                break;
            }
            group = parent;
        }
        Some(out)
    }

    pub fn exists(&self, node: Node) -> bool {
        self.chain(node).is_some()
    }

    /// Where a group or device would hang under `parent`, as a chain, for checks on creation.
    pub fn chain_of_parent(&self, parent: ParentRef) -> Option<Vec<GrantNode>> {
        match parent {
            ParentRef::Probe(p) => self.chain(Node::Probe(p)),
            ParentRef::Group(g) => self.chain(Node::Group(g)),
        }
    }

    pub fn probe_of(&self, node: Node) -> Option<ProbeId> {
        match self.chain(node)?.last()? {
            GrantNode::Probe(p) => Some(*p),
            _ => None,
        }
    }

    pub fn device_of_sensor(&self, s: SensorId) -> Option<DeviceId> {
        self.sensors.get(&s).copied()
    }

    pub fn probes(&self) -> impl Iterator<Item = ProbeId> + '_ {
        self.probes.iter().copied()
    }

    pub fn groups(&self) -> impl Iterator<Item = GroupId> + '_ {
        self.groups.keys().copied()
    }

    pub fn devices(&self) -> impl Iterator<Item = DeviceId> + '_ {
        self.devices.keys().copied()
    }

    pub fn sensors(&self) -> impl Iterator<Item = SensorId> + '_ {
        self.sensors.keys().copied()
    }
}

/// The current [`Topology`], reloaded when the configuration revision moves.
#[derive(Debug, Default)]
pub struct TopologyCache {
    current: RwLock<Option<Arc<Topology>>>,
}

impl TopologyCache {
    /// The topology loaded last, without asking the database.
    pub fn cached(&self) -> Option<Arc<Topology>> {
        self.current
            .read()
            .map(|t| t.clone())
            .unwrap_or_else(|e| e.into_inner().clone())
    }

    /// The topology as of the database's current revision: one cheap query, and a reload only
    /// after a change.
    pub async fn get(&self, store: &Store) -> ApiResult<Arc<Topology>> {
        let revision = store.tree().revision().await?;
        if let Some(cached) = self.cached()
            && cached.revision == revision
        {
            return Ok(cached);
        }
        self.reload(store).await
    }

    /// Load the topology now, whatever the cached revision.
    pub async fn reload(&self, store: &Store) -> ApiResult<Arc<Topology>> {
        let fresh = Arc::new(Topology::from_shape(store.tree().shape().await?));
        if let Ok(mut w) = self.current.write()
            && w.as_ref().is_none_or(|c| c.revision <= fresh.revision)
        {
            *w = Some(fresh.clone());
        }
        Ok(fresh)
    }
}
