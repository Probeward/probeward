use super::*;
use probeward_store::{GrantSource, TreeShape};

/// probe P
///   group A
///     group A1
///       device D1 (sensor S1)
///   group B
///     device D2 (sensor S2)
///   device D3 (directly under the probe)
/// probe Q
///   device D4
struct Fixture {
    topo: Topology,
    p: ProbeId,
    q: ProbeId,
    a: GroupId,
    a1: GroupId,
    b: GroupId,
    d1: DeviceId,
    d2: DeviceId,
    d3: DeviceId,
    d4: DeviceId,
    s1: SensorId,
    s2: SensorId,
}

fn fixture() -> Fixture {
    let (p, q) = (ProbeId::new(), ProbeId::new());
    let (a, a1, b) = (GroupId::new(), GroupId::new(), GroupId::new());
    let (d1, d2, d3, d4) = (
        DeviceId::new(),
        DeviceId::new(),
        DeviceId::new(),
        DeviceId::new(),
    );
    let (s1, s2) = (SensorId::new(), SensorId::new());
    let topo = Topology::from_shape(TreeShape {
        revision: 1,
        probes: vec![p, q],
        groups: vec![(a, p, None), (a1, p, Some(a)), (b, p, None)],
        devices: vec![
            (d1, p, Some(a1)),
            (d2, p, Some(b)),
            (d3, p, None),
            (d4, q, None),
        ],
        sensors: vec![(s1, d1), (s2, d2)],
    });
    Fixture {
        topo,
        p,
        q,
        a,
        a1,
        b,
        d1,
        d2,
        d3,
        d4,
        s1,
        s2,
    }
}

fn user(role: Option<Role>) -> User {
    User {
        id: UserId::new(),
        username: "u".into(),
        display_name: None,
        password_hash: "!none".into(),
        role,
        disabled: false,
        break_glass: false,
        totp_credential_id: None,
        totp_enabled: false,
        created_at: chrono::DateTime::UNIX_EPOCH,
        updated_at: chrono::DateTime::UNIX_EPOCH,
        version: 1,
    }
}

fn grant(u: &User, node: Option<GrantNode>, role: Role) -> Grant {
    Grant {
        id: uuid::Uuid::now_v7(),
        user_id: u.id,
        node,
        role,
        source: GrantSource::Manual,
        created_at: chrono::DateTime::UNIX_EPOCH,
        created_by: None,
    }
}

fn set(list: &[Action]) -> Actions {
    list.iter().copied().collect()
}

const VIEW: &[Action] = &[Action::Read];
const OPERATE: &[Action] = &[Action::Read, Action::Control, Action::Configure];
const ADMIN: &[Action] = &[
    Action::Read,
    Action::Control,
    Action::Configure,
    Action::Manage,
];

#[test]
fn roles_map_to_actions() {
    assert_eq!(Actions::of_role(Role::Viewer, false), set(VIEW));
    assert_eq!(Actions::of_role(Role::Operator, false), set(OPERATE));
    assert_eq!(Actions::of_role(Role::Admin, false), set(ADMIN));
    assert!(Actions::of_role(Role::Admin, true).contains(Action::Administer));
    assert!(!Actions::of_role(Role::Operator, true).contains(Action::Administer));
}

#[test]
fn a_global_role_is_a_root_grant() {
    let f = fixture();
    let u = user(Some(Role::Operator));
    let pr = Principal::new(&u, &[], None);
    assert!(pr.sees_everything());
    for n in [
        Node::Root,
        Node::Probe(f.q),
        Node::Group(f.a1),
        Node::Sensor(f.s2),
    ] {
        assert_eq!(pr.actions(&f.topo, n), set(OPERATE), "{n:?}");
    }
    let admin = Principal::new(&user(Some(Role::Admin)), &[], None);
    assert!(
        admin
            .actions(&f.topo, Node::Root)
            .contains(Action::Administer)
    );
    assert!(
        admin
            .actions(&f.topo, Node::Device(f.d4))
            .contains(Action::Administer)
    );
}

#[test]
fn grants_are_inherited_and_other_branches_are_invisible() {
    let f = fixture();
    let u = user(None);
    let pr = Principal::new(
        &u,
        &[grant(&u, Some(GrantNode::Group(f.a)), Role::Operator)],
        None,
    );
    assert!(!pr.sees_everything());
    for n in [
        Node::Group(f.a),
        Node::Group(f.a1),
        Node::Device(f.d1),
        Node::Sensor(f.s1),
    ] {
        assert_eq!(pr.actions(&f.topo, n), set(OPERATE), "{n:?}");
    }
    for n in [
        Node::Root,
        Node::Probe(f.p),
        Node::Probe(f.q),
        Node::Group(f.b),
        Node::Device(f.d2),
        Node::Device(f.d3),
        Node::Device(f.d4),
        Node::Sensor(f.s2),
    ] {
        assert!(pr.actions(&f.topo, n).is_empty(), "{n:?}");
    }
    assert_eq!(pr.anchors(&f.topo), vec![GrantNode::Group(f.a)]);
}

#[test]
fn the_highest_role_on_the_chain_wins_and_nothing_is_denied() {
    let f = fixture();
    let u = user(Some(Role::Viewer));
    let pr = Principal::new(
        &u,
        &[
            grant(&u, Some(GrantNode::Group(f.a)), Role::Admin),
            // A lower grant further down does not take anything away.
            grant(&u, Some(GrantNode::Device(f.d1)), Role::Viewer),
        ],
        None,
    );
    assert_eq!(pr.actions(&f.topo, Node::Device(f.d1)), set(ADMIN));
    assert_eq!(pr.actions(&f.topo, Node::Sensor(f.s1)), set(ADMIN));
    assert_eq!(pr.actions(&f.topo, Node::Device(f.d2)), set(VIEW));
    // A branch admin never administers: that needs the root.
    assert!(
        !pr.actions(&f.topo, Node::Group(f.a))
            .contains(Action::Administer)
    );
    assert_eq!(pr.highest_role(), Some(Role::Admin));
}

#[test]
fn grants_of_other_users_are_ignored() {
    let f = fixture();
    let u = user(None);
    let other = user(None);
    let pr = Principal::new(
        &u,
        &[grant(&other, Some(GrantNode::Probe(f.p)), Role::Admin)],
        None,
    );
    assert!(pr.actions(&f.topo, Node::Probe(f.p)).is_empty());
    assert_eq!(pr.highest_role(), None);
}

#[test]
fn a_missing_node_has_no_actions_even_for_admins() {
    let f = fixture();
    let pr = Principal::new(&user(Some(Role::Admin)), &[], None);
    assert!(
        pr.actions(&f.topo, Node::Device(DeviceId::new()))
            .is_empty()
    );
    assert!(
        pr.actions(&f.topo, Node::Sensor(SensorId::new()))
            .is_empty()
    );
}

#[test]
fn moving_a_node_changes_what_it_inherits() {
    let f = fixture();
    let u = user(None);
    let pr = Principal::new(
        &u,
        &[grant(&u, Some(GrantNode::Group(f.b)), Role::Viewer)],
        None,
    );
    assert!(pr.actions(&f.topo, Node::Device(f.d1)).is_empty());
    // D1 moves from A1 to B.
    let moved = Topology::from_shape(TreeShape {
        revision: 2,
        probes: vec![f.p, f.q],
        groups: vec![(f.a, f.p, None), (f.a1, f.p, Some(f.a)), (f.b, f.p, None)],
        devices: vec![
            (f.d1, f.p, Some(f.b)),
            (f.d2, f.p, Some(f.b)),
            (f.d3, f.p, None),
            (f.d4, f.q, None),
        ],
        sensors: vec![(f.s1, f.d1), (f.s2, f.d2)],
    });
    assert_eq!(pr.actions(&moved, Node::Sensor(f.s1)), set(VIEW));
}

fn token(role: Role, scope: TokenScope, actions: Option<&[Action]>) -> Option<TokenLimit> {
    Some(TokenLimit {
        role,
        scope,
        actions: actions.map(set),
    })
}

#[test]
fn a_whole_token_keeps_its_m2_meaning() {
    let f = fixture();
    let u = user(Some(Role::Admin));
    let pr = Principal::new(&u, &[], token(Role::Admin, TokenScope::Whole, None));
    assert!(pr.sees_everything());
    assert!(pr.actions(&f.topo, Node::Root).contains(Action::Administer));
    // A viewer token of an admin reads everywhere and changes nothing.
    let pr = Principal::new(&u, &[], token(Role::Viewer, TokenScope::Whole, None));
    assert_eq!(pr.actions(&f.topo, Node::Device(f.d4)), set(VIEW));
    assert_eq!(pr.actions(&f.topo, Node::Root), set(VIEW));
}

#[test]
fn a_subtree_token_acts_only_below_its_node() {
    let f = fixture();
    let u = user(Some(Role::Admin));
    let pr = Principal::new(
        &u,
        &[],
        token(Role::Admin, TokenScope::Node(GrantNode::Group(f.a)), None),
    );
    assert!(!pr.sees_everything());
    assert_eq!(pr.actions(&f.topo, Node::Sensor(f.s1)), set(ADMIN));
    assert!(pr.actions(&f.topo, Node::Device(f.d2)).is_empty());
    // A scoped token never administers, even for a root admin.
    assert!(pr.actions(&f.topo, Node::Root).is_empty());
    assert_eq!(pr.anchors(&f.topo), vec![GrantNode::Group(f.a)]);
}

#[test]
fn a_token_follows_its_owners_current_rights() {
    let f = fixture();
    let u = user(None);
    let limit = token(
        Role::Operator,
        TokenScope::Node(GrantNode::Group(f.a)),
        None,
    );
    let pr = Principal::new(
        &u,
        &[grant(&u, Some(GrantNode::Group(f.a1)), Role::Viewer)],
        limit.clone(),
    );
    // The owner is only a viewer of A1 now: the token cannot do more than that.
    assert_eq!(pr.actions(&f.topo, Node::Device(f.d1)), set(VIEW));
    assert!(pr.actions(&f.topo, Node::Group(f.a)).is_empty());
    assert_eq!(pr.anchors(&f.topo), vec![GrantNode::Group(f.a1)]);
    // The grant is withdrawn: the token reaches nothing.
    let pr = Principal::new(&u, &[], limit);
    assert!(pr.actions(&f.topo, Node::Device(f.d1)).is_empty());
    assert!(pr.anchors(&f.topo).is_empty());
}

#[test]
fn a_reduced_action_token_has_only_those_actions() {
    let f = fixture();
    let u = user(Some(Role::Operator));
    let pr = Principal::new(
        &u,
        &[],
        token(
            Role::Operator,
            TokenScope::Whole,
            Some(&[Action::Read, Action::Control]),
        ),
    );
    assert_eq!(
        pr.actions(&f.topo, Node::Sensor(f.s2)),
        set(&[Action::Read, Action::Control])
    );
    let pr = Principal::new(
        &u,
        &[],
        token(Role::Operator, TokenScope::Whole, Some(&[Action::Control])),
    );
    // Without read nothing is visible, so the token sees nothing.
    assert!(!pr.sees_everything());
}

#[test]
fn a_token_whose_node_was_deleted_acts_nowhere() {
    let f = fixture();
    let u = user(Some(Role::Admin));
    let pr = Principal::new(&u, &[], token(Role::Admin, TokenScope::Gone, None));
    assert!(!pr.sees_everything());
    assert!(pr.actions(&f.topo, Node::Probe(f.p)).is_empty());
    assert!(pr.actions(&f.topo, Node::Root).is_empty());
    assert!(pr.anchors(&f.topo).is_empty());
}

#[test]
fn authz_answers_404_outside_scope_and_403_inside() {
    let f = fixture();
    let u = user(None);
    let pr = Principal::new(
        &u,
        &[grant(&u, Some(GrantNode::Device(f.d3)), Role::Viewer)],
        None,
    );
    let az = Authz::new(Arc::new(pr), Arc::new(f.topo.clone()));
    let e = az
        .require(Action::Configure, Node::Device(f.d2))
        .unwrap_err();
    assert_eq!(e.status.as_u16(), 404);
    let e = az
        .require(Action::Configure, Node::Device(f.d3))
        .unwrap_err();
    assert_eq!(e.status.as_u16(), 403);
    assert!(az.require(Action::Read, Node::Device(f.d3)).is_ok());
    assert_eq!(
        az.require_global(Action::Read).unwrap_err().status.as_u16(),
        403
    );
    // The path to the grant is context, never access.
    let ctx = az.context();
    assert!(ctx.contains(&Node::Probe(f.p)));
    assert!(!ctx.contains(&Node::Group(f.b)));
}

#[test]
fn visible_lists_cover_exactly_the_branch() {
    let f = fixture();
    let u = user(None);
    let pr = Principal::new(
        &u,
        &[grant(&u, Some(GrantNode::Group(f.a)), Role::Viewer)],
        None,
    );
    let az = Authz::new(Arc::new(pr), Arc::new(f.topo.clone()));
    let v = az.visible();
    assert!(!v.all);
    assert_eq!(v.devices, vec![f.d1.0]);
    assert_eq!(v.sensors, vec![f.s1.0]);
    assert!(v.probes.is_empty());
    let all = Authz::new(
        Arc::new(Principal::new(&user(Some(Role::Viewer)), &[], None)),
        Arc::new(f.topo),
    );
    assert!(all.visible().all);
}
