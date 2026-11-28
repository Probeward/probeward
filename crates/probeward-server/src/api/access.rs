//! Grants and the Access panel: who can do what on a node, and why.
//!
//! Branch admins (`manage` on a node) see and change grants on that node and below it; only
//! root admins change global roles, which are set on the user (`PATCH /api/v1/users/{id}`).

use crate::api::users::RoleDto;
use crate::audit::Audit;
use crate::auth::Ctx;
use crate::authz::{Action, Actions, Node, Principal, Topology};
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::extract::{Json, Path};
use crate::state::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use probeward_model::UserId;
use probeward_store::{Grant, GrantNode, GrantSource, Role, Tree, User};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use utoipa::ToSchema;
use uuid::Uuid;

/// A node a grant sits on.
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
#[schema(as = GrantNode)]
pub struct GrantNodeDto {
    /// `root`, `probe`, `group` or `device`.
    #[schema(example = "group")]
    pub kind: String,
    /// `null` for the root.
    pub id: Option<Uuid>,
}

/// A role for a user on a node, inherited by everything below it.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = Grant)]
pub struct GrantDto {
    /// `null` for a global role, which is set on the user rather than as a grant.
    pub id: Option<Uuid>,
    pub user_id: Uuid,
    pub node: GrantNodeDto,
    /// The node's name, or `All monitoring` for the root.
    pub node_name: String,
    pub role: RoleDto,
    /// `manual` (made by an administrator), `global` (the user's global role) or `oidc` (from
    /// a group of the sign-in provider, replaced at each login).
    pub source: String,
    /// The provider group, for `oidc` grants.
    pub oidc_group: Option<String>,
    pub created_at: Option<DateTime<Utc>>,
}

pub const ROOT_NAME: &str = "All monitoring";

fn dto_node(n: Option<GrantNode>) -> GrantNodeDto {
    match n {
        None => GrantNodeDto {
            kind: "root".into(),
            id: None,
        },
        Some(n) => GrantNodeDto {
            kind: n.kind().into(),
            id: Some(n.id()),
        },
    }
}

pub fn node_name(tree: &Tree, n: Option<GrantNode>) -> String {
    match n {
        None => Some(ROOT_NAME.to_owned()),
        Some(GrantNode::Probe(p)) => tree
            .probes
            .iter()
            .find(|x| x.id == p)
            .map(|x| x.name.clone()),
        Some(GrantNode::Group(g)) => tree
            .groups
            .iter()
            .find(|x| x.id == g)
            .map(|x| x.name.clone()),
        Some(GrantNode::Device(d)) => tree
            .devices
            .iter()
            .find(|x| x.id == d)
            .map(|x| x.name.clone()),
    }
    .unwrap_or_default()
}

fn grant_dto(tree: &Tree, g: &Grant) -> GrantDto {
    let (source, group) = match &g.source {
        GrantSource::Manual => ("manual", None),
        GrantSource::Oidc(name) => ("oidc", Some(name.clone())),
    };
    GrantDto {
        id: Some(g.id),
        user_id: g.user_id.0,
        node: dto_node(g.node),
        node_name: node_name(tree, g.node),
        role: g.role.into(),
        source: source.into(),
        oidc_group: group,
        created_at: Some(g.created_at),
    }
}

fn global_dto(u: &User, role: Role) -> GrantDto {
    GrantDto {
        id: None,
        user_id: u.id.0,
        node: dto_node(None),
        node_name: ROOT_NAME.into(),
        role: role.into(),
        source: "global".into(),
        oidc_group: None,
        created_at: None,
    }
}

/// Audit image of a grant.
pub fn grant_image(g: &Grant, username: &str) -> serde_json::Value {
    serde_json::json!({
        "user": username,
        "user_id": g.user_id.0,
        "node_kind": g.node.map_or("root", GrantNode::kind),
        "node_id": g.node.map(GrantNode::id),
        "role": g.role.as_str(),
        "source": match &g.source { GrantSource::Manual => "manual", GrantSource::Oidc(_) => "oidc" },
        "oidc_group": match &g.source { GrantSource::Oidc(n) => Some(n.as_str()), GrantSource::Manual => None },
    })
}

/// One user's access to a node, and where it comes from.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = AccessEntry)]
pub struct AccessEntryDto {
    pub user_id: Uuid,
    pub username: String,
    pub display_name: Option<String>,
    /// The highest role that reaches the node.
    pub role: RoleDto,
    /// What that role allows here.
    pub actions: Vec<Action>,
    /// Every grant that reaches the node: on it, or on a node above it.
    pub via: Vec<AccessViaDto>,
}

#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = AccessVia)]
pub struct AccessViaDto {
    pub grant: GrantDto,
    /// Whether the grant is on a node above this one (inherited) rather than on it.
    pub inherited: bool,
    /// Whether the caller may remove it here.
    pub removable: bool,
}

/// Who can see and do what on a node.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = NodeAccess)]
pub struct NodeAccessDto {
    pub node: GrantNodeDto,
    pub entries: Vec<AccessEntryDto>,
    /// The roles the caller may grant here.
    pub grantable_roles: Vec<RoleDto>,
}

/// The node a grant can sit on for `kind`/`id`; sensors take their device.
fn grant_node_of(topo: &Topology, node: Node) -> Option<GrantNode> {
    match node {
        Node::Root => None,
        Node::Probe(p) => Some(GrantNode::Probe(p)),
        Node::Group(g) => Some(GrantNode::Group(g)),
        Node::Device(d) => Some(GrantNode::Device(d)),
        Node::Sensor(s) => topo.device_of_sensor(s).map(GrantNode::Device),
    }
}

fn parse_node(kind: &str, id: Uuid) -> ApiResult<Node> {
    Ok(match kind {
        "probe" => Node::Probe(probeward_model::ProbeId(id)),
        "group" => Node::Group(probeward_model::GroupId(id)),
        "device" => Node::Device(probeward_model::DeviceId(id)),
        "sensor" => Node::Sensor(probeward_model::SensorId(id)),
        _ => return Err(crate::authz::not_found_entity("node", id)),
    })
}

/// Roles the caller may give on a node where they hold `actions`: their own role there at most.
fn grantable(actions: Actions) -> Vec<RoleDto> {
    if !actions.contains(Action::Manage) {
        return vec![];
    }
    vec![RoleDto::Viewer, RoleDto::Operator, RoleDto::Admin]
}

#[utoipa::path(get, path = "/api/v1/nodes/{kind}/{id}/access", tag = "access",
    params(("kind" = String, Path, description = "`probe`, `group`, `device` or `sensor`"),
           ("id" = Uuid, Path, description = "Node id")),
    responses((status = 200, body = NodeAccessDto), (status = 404, body = ErrorBody)))]
pub async fn node_access(
    State(state): State<AppState>,
    ctx: Ctx,
    Path((kind, id)): Path<(String, Uuid)>,
) -> ApiResult<axum::Json<NodeAccessDto>> {
    let authz = ctx.authz()?;
    let node = parse_node(&kind, id)?;
    authz.require(Action::Manage, node)?;
    let topo = &authz.topology;
    let chain = topo
        .chain(node)
        .ok_or_else(|| crate::authz::not_found(node))?;
    let tree = state.store.tree().load().await?;
    let users = state.store.users().list().await?;
    let grants = state.store.grants().all().await?;
    let mut by_user: HashMap<UserId, Vec<&Grant>> = HashMap::new();
    for g in &grants {
        by_user.entry(g.user_id).or_default().push(g);
    }
    let here = grant_node_of(topo, node);
    let mut entries = Vec::new();
    for u in users.iter().filter(|u| !u.disabled) {
        let mine: Vec<Grant> = by_user
            .get(&u.id)
            .map(|v| v.iter().map(|g| (*g).clone()).collect())
            .unwrap_or_default();
        let p = Principal::new(u, &mine, None);
        let actions = p.actions(topo, node);
        if actions.is_empty() {
            continue;
        }
        let mut via = Vec::new();
        if let Some(r) = u.role {
            via.push(AccessViaDto {
                grant: global_dto(u, r),
                inherited: true,
                removable: false,
            });
        }
        for g in &mine {
            let reaches = match g.node {
                None => true,
                Some(n) => chain.contains(&n),
            };
            if !reaches {
                continue;
            }
            let removable = g.source == GrantSource::Manual
                && g.node.is_some_and(|n| authz.can(Action::Manage, n.into()));
            via.push(AccessViaDto {
                grant: grant_dto(&tree, g),
                inherited: g.node != here,
                removable,
            });
        }
        let role = via
            .iter()
            .map(|v| Role::from(v.grant.role))
            .max_by_key(|r| r.rank())
            .unwrap_or(Role::Viewer);
        entries.push(AccessEntryDto {
            user_id: u.id.0,
            username: u.username.clone(),
            display_name: u.display_name.clone(),
            role: role.into(),
            actions: actions.list(),
            via,
        });
    }
    Ok(axum::Json(NodeAccessDto {
        node: dto_node(here),
        entries,
        grantable_roles: grantable(authz.actions(node)),
    }))
}

/// A user as listed for granting access.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[schema(as = DirectoryUser)]
pub struct DirectoryUserDto {
    pub id: Uuid,
    pub username: String,
    pub display_name: Option<String>,
}

#[utoipa::path(get, path = "/api/v1/access/users", tag = "access",
    responses((status = 200, description = "Enabled users, by name, for anyone who manages access somewhere", body = Vec<DirectoryUserDto>),
              (status = 403, body = ErrorBody)))]
pub async fn directory(
    State(state): State<AppState>,
    ctx: Ctx,
) -> ApiResult<axum::Json<Vec<DirectoryUserDto>>> {
    let authz = ctx.authz()?;
    let manages_somewhere = authz.global(Action::Manage)
        || authz
            .anchors()
            .into_iter()
            .any(|a| authz.can(Action::Manage, a.into()))
        || authz
            .principal
            .grants
            .keys()
            .any(|n| authz.can(Action::Manage, (*n).into()));
    if !manages_somewhere {
        return Err(crate::authz::forbidden(Action::Manage, Node::Root));
    }
    let users = state.store.users().list().await?;
    Ok(axum::Json(
        users
            .iter()
            .filter(|u| !u.disabled)
            .map(|u| DirectoryUserDto {
                id: u.id.0,
                username: u.username.clone(),
                display_name: u.display_name.clone(),
            })
            .collect(),
    ))
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateGrant {
    pub user_id: Uuid,
    /// `probe`, `group` or `device`. Global roles are set on the user.
    #[schema(example = "group")]
    pub node_kind: String,
    pub node_id: Uuid,
    pub role: RoleDto,
}

#[utoipa::path(post, path = "/api/v1/grants", tag = "access", request_body = CreateGrant,
    responses((status = 201, description = "The grant; it replaces the user's earlier manual grant on the node", body = GrantDto),
              (status = 400, body = ErrorBody), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
pub async fn create_grant(
    State(state): State<AppState>,
    ctx: Ctx,
    Json(body): Json<CreateGrant>,
) -> ApiResult<(StatusCode, axum::Json<GrantDto>)> {
    let authz = ctx.authz()?;
    let node = match body.node_kind.as_str() {
        "probe" | "group" | "device" => parse_node(&body.node_kind, body.node_id)?,
        _ => {
            return Err(ApiError::field(
                "node_kind",
                "must be probe, group or device; set a global role on the user instead",
            ));
        }
    };
    authz.require(Action::Manage, node)?;
    let gnode =
        grant_node_of(&authz.topology, node).ok_or_else(|| crate::authz::not_found(node))?;
    let user = match state.store.users().get(UserId(body.user_id)).await {
        Ok(u) => u,
        Err(probeward_store::Error::NotFound { .. }) => {
            return Err(ApiError::field("user_id", "there is no such user"));
        }
        Err(e) => return Err(e.into()),
    };
    let _change = crate::api::access_change(&state).await;
    let (grant, before) = state
        .store
        .grants()
        .set_manual(
            user.id,
            gnode,
            body.role.into(),
            Some(authz.user()),
            state.now(),
        )
        .await?;
    let mut audit = Audit::new(
        &state,
        &ctx,
        "grant.set",
        "grant",
        Some(grant.id.to_string()),
    )
    .after(grant_image(&grant, &user.username));
    if let Some(b) = &before {
        audit = audit.before(grant_image(b, &user.username));
    }
    audit.write(&state, &ctx).await?;
    crate::api::publish_access_changed(&state, Some(user.id));
    let tree = state.store.tree().load().await?;
    Ok((StatusCode::CREATED, axum::Json(grant_dto(&tree, &grant))))
}

#[utoipa::path(delete, path = "/api/v1/grants/{id}", tag = "access",
    params(("id" = Uuid, Path, description = "Grant id")),
    responses((status = 204, description = "Removed"), (status = 404, body = ErrorBody),
              (status = 409, description = "The grant comes from a provider group", body = ErrorBody)))]
pub async fn delete_grant(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let authz = ctx.authz()?;
    let missing = || crate::authz::not_found_entity("grant", id);
    let grant = match state.store.grants().get(id).await {
        Ok(g) => g,
        Err(probeward_store::Error::NotFound { .. }) => return Err(missing()),
        Err(e) => return Err(e.into()),
    };
    let node: Node = grant.node.map_or(Node::Root, Into::into);
    if node == Node::Root {
        authz.require_global(Action::Administer)?;
    } else if !authz.sees(node) {
        return Err(missing());
    } else {
        authz.require(Action::Manage, node)?;
    }
    if grant.source != GrantSource::Manual {
        return Err(ApiError::conflict(
            "provider_grant",
            "this grant comes from a group of the sign-in provider; change the group mapping instead",
        ));
    }
    let _change = crate::api::access_change(&state).await;
    let removed = state.store.grants().delete_manual(id).await?;
    let username = state
        .store
        .users()
        .get(removed.user_id)
        .await
        .map(|u| u.username)
        .unwrap_or_default();
    Audit::new(&state, &ctx, "grant.delete", "grant", Some(id.to_string()))
        .before(grant_image(&removed, &username))
        .write(&state, &ctx)
        .await?;
    crate::api::publish_access_changed(&state, Some(removed.user_id));
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(get, path = "/api/v1/users/{id}/grants", tag = "access",
    params(("id" = Uuid, Path, description = "User id")),
    responses((status = 200, description = "The user's global role and every grant", body = Vec<GrantDto>),
              (status = 404, body = ErrorBody)))]
pub async fn user_grants(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<Vec<GrantDto>>> {
    let user = state.store.users().get(UserId(id)).await?;
    let grants = state.store.grants().for_user(user.id).await?;
    let tree = state.store.tree().load().await?;
    let mut out = Vec::new();
    if let Some(r) = user.role {
        out.push(global_dto(&user, r));
    }
    out.extend(grants.iter().map(|g| grant_dto(&tree, g)));
    Ok(axum::Json(out))
}
