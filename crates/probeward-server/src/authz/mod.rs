//! The one place that decides who may see and do what. See `docs/access-control.md`.
//!
//! A request's [`Authz`] holds the caller's [`Principal`] (their grants, and the limits of the
//! API token they use) and a [`Topology`] (who hangs where). Every route declares a [`Need`] in
//! the route table; [`guard`] enforces it before the handler runs, and handlers that filter
//! lists or check an object named in the body ask the same [`Authz`]. No handler reads a role.

pub mod need;
pub mod reach;
pub mod topology;

pub use need::{Locate, Need, guard};
pub use topology::{Topology, TopologyCache};

use crate::error::{ApiError, ApiResult};
use probeward_model::{DeviceId, GroupId, ProbeId, SensorId, UserId};
use probeward_store::{Grant, GrantNode, NodeRef, Role, TokenScope, User};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use utoipa::ToSchema;

/// What a caller wants to do. Roles are fixed bundles of these.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// See the node and everything below it.
    Read,
    /// Instant controls: scan now, acknowledge, pause, simulate; end or extend a window.
    Control,
    /// Change the monitoring configuration below the node.
    Configure,
    /// See and change who has access to the branch; edit a probe node.
    Manage,
    /// Everything outside the tree. Only an admin grant on the root gives it.
    Administer,
}

impl Action {
    pub const ALL: [Action; 5] = [
        Action::Read,
        Action::Control,
        Action::Configure,
        Action::Manage,
        Action::Administer,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Action::Read => "read",
            Action::Control => "control",
            Action::Configure => "configure",
            Action::Manage => "manage",
            Action::Administer => "administer",
        }
    }

    pub fn parse(s: &str) -> Option<Action> {
        Action::ALL.into_iter().find(|a| a.as_str() == s)
    }

    fn bit(self) -> u8 {
        1 << (self as u8)
    }
}

/// A set of actions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Actions(u8);

impl Actions {
    pub const NONE: Actions = Actions(0);

    /// What `role` gives on a node; `at_root` adds `administer` for admins.
    pub fn of_role(role: Role, at_root: bool) -> Actions {
        use Action::*;
        let list: &[Action] = match role {
            Role::Viewer => &[Read],
            Role::Operator => &[Read, Control, Configure],
            Role::Admin if at_root => &[Read, Control, Configure, Manage, Administer],
            Role::Admin => &[Read, Control, Configure, Manage],
        };
        list.iter().copied().collect()
    }

    pub fn contains(self, a: Action) -> bool {
        self.0 & a.bit() != 0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn intersect(self, other: Actions) -> Actions {
        Actions(self.0 & other.0)
    }

    pub fn union(self, other: Actions) -> Actions {
        Actions(self.0 | other.0)
    }

    pub fn is_subset_of(self, other: Actions) -> bool {
        self.0 & !other.0 == 0
    }

    pub fn list(self) -> Vec<Action> {
        Action::ALL
            .into_iter()
            .filter(|a| self.contains(*a))
            .collect()
    }

    pub fn names(self) -> Vec<String> {
        self.list().iter().map(|a| a.as_str().to_owned()).collect()
    }
}

impl FromIterator<Action> for Actions {
    fn from_iter<I: IntoIterator<Item = Action>>(iter: I) -> Self {
        Actions(iter.into_iter().fold(0, |acc, a| acc | a.bit()))
    }
}

/// Any object of the tree, or the root above every probe (where global roles sit).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Node {
    Root,
    Probe(ProbeId),
    Group(GroupId),
    Device(DeviceId),
    Sensor(SensorId),
}

impl From<NodeRef> for Node {
    fn from(n: NodeRef) -> Node {
        match n {
            NodeRef::Probe(p) => Node::Probe(p),
            NodeRef::Group(g) => Node::Group(g),
            NodeRef::Device(d) => Node::Device(d),
            NodeRef::Sensor(s) => Node::Sensor(s),
        }
    }
}

impl From<GrantNode> for Node {
    fn from(n: GrantNode) -> Node {
        match n {
            GrantNode::Probe(p) => Node::Probe(p),
            GrantNode::Group(g) => Node::Group(g),
            GrantNode::Device(d) => Node::Device(d),
        }
    }
}

/// The limits of the API token a request uses.
#[derive(Clone, Debug, PartialEq)]
pub struct TokenLimit {
    pub role: Role,
    pub scope: TokenScope,
    /// `None`: every action of the role.
    pub actions: Option<Actions>,
}

/// Who is asking: a user's grants as they are now, and the limits of their token.
#[derive(Clone, Debug, PartialEq)]
pub struct Principal {
    pub user: UserId,
    /// The highest role on the root: the user's global role or a provider-group root grant.
    pub root: Option<Role>,
    /// The highest role per node.
    pub grants: HashMap<GrantNode, Role>,
    pub token: Option<TokenLimit>,
}

fn higher(a: Option<Role>, b: Role) -> Role {
    match a {
        Some(a) if a.rank() >= b.rank() => a,
        _ => b,
    }
}

impl Principal {
    pub fn new(user: &User, grants: &[Grant], token: Option<TokenLimit>) -> Principal {
        let mut root = user.role;
        let mut by_node: HashMap<GrantNode, Role> = HashMap::new();
        for g in grants.iter().filter(|g| g.user_id == user.id) {
            match g.node {
                None => root = Some(higher(root, g.role)),
                Some(n) => {
                    let r = higher(by_node.get(&n).copied(), g.role);
                    by_node.insert(n, r);
                }
            }
        }
        Principal {
            user: user.id,
            root,
            grants: by_node,
            token,
        }
    }

    /// The owner's own role at `node`, from the root and every grant above or on it.
    fn owner_role(&self, chain: &[GrantNode]) -> Option<Role> {
        chain
            .iter()
            .filter_map(|n| self.grants.get(n).copied())
            .fold(self.root, |acc, r| Some(higher(acc, r)))
    }

    /// The actions the caller has on `node`; empty when the node does not exist.
    pub fn actions(&self, topo: &Topology, node: Node) -> Actions {
        let Some(chain) = topo.chain(node) else {
            return Actions::NONE;
        };
        if let Some(t) = &self.token {
            match t.scope {
                TokenScope::Whole => {}
                TokenScope::Node(scope) if chain.contains(&scope) => {}
                TokenScope::Node(_) | TokenScope::Gone => return Actions::NONE,
            }
        }
        let Some(mut role) = self.owner_role(&chain) else {
            return Actions::NONE;
        };
        let mut at_root = self.root == Some(Role::Admin);
        if let Some(t) = &self.token {
            role = role.at_most(t.role);
            at_root = at_root && t.role == Role::Admin && t.scope == TokenScope::Whole;
        }
        let mut set = Actions::of_role(role, at_root);
        if let Some(Some(limit)) = self.token.as_ref().map(|t| t.actions) {
            set = set.intersect(limit);
        }
        set
    }

    /// The highest role the owner holds anywhere, within the token's role.
    pub fn highest_role(&self) -> Option<Role> {
        let r = self
            .grants
            .values()
            .copied()
            .fold(self.root, |acc, r| Some(higher(acc, r)))?;
        Some(match &self.token {
            Some(t) => r.at_most(t.role),
            None => r,
        })
    }

    /// Whether the caller sees every node: a root grant and no subtree limit.
    pub fn sees_everything(&self) -> bool {
        self.root.is_some()
            && !self.token.as_ref().is_some_and(|t| {
                t.scope != TokenScope::Whole || t.actions.is_some_and(|a| !a.contains(Action::Read))
            })
    }

    /// The topmost nodes the caller can see from: everything below them is visible. Empty for
    /// someone who sees everything (use [`Principal::sees_everything`] first) or nothing.
    pub fn anchors(&self, topo: &Topology) -> Vec<GrantNode> {
        let mut out: Vec<GrantNode> = match self.token.as_ref().map(|t| t.scope) {
            Some(TokenScope::Gone) => return vec![],
            Some(TokenScope::Node(scope)) => {
                if self.actions(topo, scope.into()).contains(Action::Read) {
                    vec![scope]
                } else {
                    self.grants
                        .keys()
                        .copied()
                        .filter(|g| topo.chain((*g).into()).is_some_and(|c| c.contains(&scope)))
                        .collect()
                }
            }
            _ => self.grants.keys().copied().collect(),
        };
        out.retain(|n| self.actions(topo, (*n).into()).contains(Action::Read));
        out.sort();
        out
    }
}

/// The caller's access for one request.
#[derive(Clone, Debug)]
pub struct Authz {
    pub principal: Arc<Principal>,
    pub topology: Arc<Topology>,
    /// Set when the handler made an access decision, for routes whose check lives in the
    /// handler; see [`Need::Body`].
    pub(crate) checked: Arc<AtomicBool>,
}

impl Authz {
    pub fn new(principal: Arc<Principal>, topology: Arc<Topology>) -> Authz {
        Authz {
            principal,
            topology,
            checked: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Record that the handler decided: for a list filtered item by item, which may be empty.
    pub fn mark(&self) {
        self.checked.store(true, Ordering::Relaxed);
    }

    pub fn user(&self) -> UserId {
        self.principal.user
    }

    pub fn actions(&self, node: Node) -> Actions {
        self.mark();
        self.principal.actions(&self.topology, node)
    }

    pub fn can(&self, action: Action, node: Node) -> bool {
        self.actions(node).contains(action)
    }

    pub fn sees(&self, node: Node) -> bool {
        self.can(Action::Read, node)
    }

    pub fn sees_everything(&self) -> bool {
        self.mark();
        self.principal.sees_everything()
    }

    /// Whether the caller may do `action` outside the tree.
    pub fn global(&self, action: Action) -> bool {
        self.can(action, Node::Root)
    }

    /// 404 when the caller cannot see `node` (as if it did not exist), 403 when they see it
    /// but may not do `action`.
    pub fn require(&self, action: Action, node: Node) -> ApiResult<()> {
        let set = self.actions(node);
        if !set.contains(Action::Read) && node != Node::Root {
            return Err(not_found(node));
        }
        if set.contains(action) {
            Ok(())
        } else {
            Err(forbidden(action, node))
        }
    }

    /// 403 unless the caller may do `action` outside the tree.
    pub fn require_global(&self, action: Action) -> ApiResult<()> {
        self.require(action, Node::Root)
    }

    /// The nodes the caller can see from (see [`Principal::anchors`]).
    pub fn anchors(&self) -> Vec<GrantNode> {
        self.mark();
        self.principal.anchors(&self.topology)
    }

    /// The nodes above the visible ones that are shown only as the path to them: names, and
    /// nothing else.
    pub fn context(&self) -> HashSet<Node> {
        if self.sees_everything() {
            return HashSet::new();
        }
        let mut out = HashSet::new();
        for a in self.anchors() {
            if let Some(chain) = self.topology.chain(a.into()) {
                for n in chain.into_iter().skip(1) {
                    if !self.sees(n.into()) {
                        out.insert(Node::from(n));
                    }
                }
            }
        }
        out
    }

    /// Ids of every sensor the caller can see, or `None` for all of them. For SQL filters.
    pub fn visible_sensors(&self) -> Option<Vec<uuid::Uuid>> {
        if self.sees_everything() {
            return None;
        }
        Some(
            self.topology
                .sensors()
                .filter(|s| self.sees(Node::Sensor(*s)))
                .map(|s| s.0)
                .collect(),
        )
    }

    /// Ids of every device the caller can see, or `None` for all of them.
    pub fn visible_devices(&self) -> Option<Vec<uuid::Uuid>> {
        if self.sees_everything() {
            return None;
        }
        Some(
            self.topology
                .devices()
                .filter(|d| self.sees(Node::Device(*d)))
                .map(|d| d.0)
                .collect(),
        )
    }

    /// Ids of every probe the caller can see (the probe itself, not only something below it),
    /// or `None` for all of them.
    pub fn visible_probes(&self) -> Option<Vec<uuid::Uuid>> {
        if self.sees_everything() {
            return None;
        }
        Some(
            self.topology
                .probes()
                .filter(|p| self.sees(Node::Probe(*p)))
                .map(|p| p.0)
                .collect(),
        )
    }

    /// The caller's view as a SQL filter (see [`probeward_store::Visible`]).
    pub fn visible(&self) -> probeward_store::Visible {
        if self.sees_everything() {
            return probeward_store::Visible::everything();
        }
        probeward_store::Visible {
            all: false,
            probes: self.visible_probes().unwrap_or_default(),
            devices: self.visible_devices().unwrap_or_default(),
            sensors: self.visible_sensors().unwrap_or_default(),
        }
    }

    /// 404 unless the caller sees the node a list is narrowed to.
    pub fn require_scope(&self, scope: probeward_store::Scope) -> ApiResult<()> {
        use probeward_store::Scope;
        let node = match scope {
            Scope::All => {
                self.mark();
                return Ok(());
            }
            Scope::Probe(p) => Node::Probe(p),
            Scope::Group(g) => Node::Group(g),
            Scope::Device(d) => Node::Device(d),
            Scope::Sensor(s) => Node::Sensor(s),
        };
        if self.sees(node) {
            Ok(())
        } else {
            Err(not_found(node))
        }
    }

    /// Whether an object hanging on `probe`/`device`/`sensor` (the shape of incidents, timeline
    /// entries and windows) is visible: the most specific node decides.
    pub fn sees_subject(
        &self,
        probe: Option<ProbeId>,
        device: Option<DeviceId>,
        sensor: Option<SensorId>,
    ) -> bool {
        match (sensor, device, probe) {
            (Some(s), _, _) => self.sees(Node::Sensor(s)),
            (None, Some(d), _) => self.sees(Node::Device(d)),
            (None, None, Some(p)) => self.sees(Node::Probe(p)),
            (None, None, None) => self.global(Action::Read),
        }
    }
}

/// The access of a signed-in `user` for one request.
pub async fn load(
    state: &crate::state::AppState,
    user: &User,
    token: Option<TokenLimit>,
) -> ApiResult<Authz> {
    let topology = state.topology.get(&state.store).await?;
    let grants = state.store.grants().for_user(user.id).await?;
    Ok(Authz::new(
        Arc::new(Principal::new(user, &grants, token)),
        topology,
    ))
}

pub fn node_kind(node: Node) -> &'static str {
    match node {
        Node::Root => "root",
        Node::Probe(_) => "probe",
        Node::Group(_) => "group",
        Node::Device(_) => "device",
        Node::Sensor(_) => "sensor",
    }
}

fn node_id(node: Node) -> String {
    match node {
        Node::Root => String::new(),
        Node::Probe(p) => p.to_string(),
        Node::Group(g) => g.to_string(),
        Node::Device(d) => d.to_string(),
        Node::Sensor(s) => s.to_string(),
    }
}

/// The answer for an object the caller cannot see: exactly what a missing one gets.
pub fn not_found(node: Node) -> ApiError {
    not_found_entity(node_kind(node), node_id(node))
}

/// The 404 a missing `entity` gets, word for word.
pub fn not_found_entity(entity: &str, id: impl std::fmt::Display) -> ApiError {
    ApiError::not_found(format!("{entity} {id} not found"))
}

pub fn forbidden(action: Action, node: Node) -> ApiError {
    let what = match action {
        Action::Read => "see this",
        Action::Control => "use the controls here",
        Action::Configure => "change the configuration here",
        Action::Manage => "manage access here",
        Action::Administer => "do this; it needs an administrator",
    };
    let mut e = ApiError::forbidden(format!("you may not {what}"));
    if node != Node::Root {
        e.detail.message = format!("you may not {what} on this {}", node_kind(node));
    }
    e
}

#[cfg(test)]
mod tests;
