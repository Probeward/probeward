//! Export and import of the tree as files. See `docs/export-import.md`.
//!
//! Who may call these is declared in `routes.rs`, once per route. Export reads credential
//! names, notification recipients and the whole structure, and import changes all of it, so
//! both are for administrators for now; the roles work replaces that one line per route.

use crate::audit::Audit;
use crate::auth::Ctx;
use crate::configfiles::doc::Layout;
use crate::configfiles::export::Target;
use crate::configfiles::import::{AuditContext, Importer, Options, Under};
use crate::configfiles::layout::{Problem, tar};
use crate::configfiles::plan::Plan;
use crate::configfiles::service::{self, ApplyResult, PlanResult};
use crate::error::{ApiError, ApiResult, ErrorBody, FieldError};
use crate::extract::Query;
use crate::state::AppState;
use axum::body::Bytes;
use axum::extract::{FromRequest, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use probeward_store::NodeRef;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use utoipa::ToSchema;
use uuid::Uuid;

/// The largest import body: the files of a very large installation (tens of thousands of
/// sensors) fit with room to spare.
pub const MAX_IMPORT_BODY: usize = 96 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScopeParam {
    Tree,
    Probe,
    Group,
    Device,
}

#[derive(Clone, Copy, Debug, Deserialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LayoutParam {
    Single,
    Directory,
}

#[derive(Clone, Copy, Debug, Deserialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FormatParam {
    Yaml,
    Tar,
    Json,
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ExportQuery {
    /// What to export. `tree` is everything; the others need `id`.
    pub scope: ScopeParam,
    /// The probe, group or device to export, with everything below it.
    pub id: Option<Uuid>,
    /// `single` is one YAML file; `directory` is a file per site, group and device.
    /// Defaults to `directory`.
    pub layout: Option<LayoutParam>,
    /// `yaml` (single layout only), `tar` or `json` (`{"files": {path: text}}`). Defaults to
    /// `yaml` for the single layout and `tar` for the directory layout.
    pub format: Option<FormatParam>,
}

fn attachment(body: Vec<u8>, content_type: &'static str, filename: &str) -> Response {
    let mut r = (StatusCode::OK, body).into_response();
    r.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        r.headers_mut().insert(header::CONTENT_DISPOSITION, v);
    }
    r
}

#[utoipa::path(get, path = "/api/v1/config/export", tag = "config", params(ExportQuery),
    responses((status = 200, description = "The files: YAML, a tar archive, or JSON with a `files` map"),
              (status = 400, body = ErrorBody), (status = 404, body = ErrorBody),
              (status = 422, description = "The configuration cannot be written as files (for example two destinations share a name)", body = ErrorBody)))]
pub async fn export(
    State(state): State<AppState>,
    ctx: Ctx,
    Query(q): Query<ExportQuery>,
) -> ApiResult<Response> {
    let layout = match q.layout.unwrap_or(LayoutParam::Directory) {
        LayoutParam::Single => Layout::Single,
        LayoutParam::Directory => Layout::Directory,
    };
    let format = q.format.unwrap_or(if layout == Layout::Single {
        FormatParam::Yaml
    } else {
        FormatParam::Tar
    });
    if format == FormatParam::Yaml && layout == Layout::Directory {
        return Err(ApiError::field(
            "format",
            "yaml is the single-file layout; ask for tar or json with the directory layout",
        ));
    }
    let (target, label) = match (q.scope, q.id) {
        (ScopeParam::Tree, None) => (Target::Tree, "tree"),
        (ScopeParam::Tree, Some(_)) => {
            return Err(ApiError::field("id", "the whole tree has no id"));
        }
        (_, None) => return Err(ApiError::field("id", "is required for this scope")),
        (ScopeParam::Probe, Some(id)) => (
            Target::Node(NodeRef::Probe(probeward_model::ProbeId(id))),
            "site",
        ),
        (ScopeParam::Group, Some(id)) => (
            Target::Node(NodeRef::Group(probeward_model::GroupId(id))),
            "group",
        ),
        (ScopeParam::Device, Some(id)) => (
            Target::Node(NodeRef::Device(probeward_model::DeviceId(id))),
            "device",
        ),
    };
    if let Target::Node(n) = target {
        let t = state.store.tree();
        match n {
            NodeRef::Probe(i) => t.probe(i).await.map(|_| ()),
            NodeRef::Group(i) => t.group(i).await.map(|_| ()),
            NodeRef::Device(i) => t.device(i).await.map(|_| ()),
            NodeRef::Sensor(_) => Ok(()),
        }?;
    }
    let files = service::export_files(&state, target, layout).await?;
    Audit::new(
        &state,
        &ctx,
        "config.export",
        "configuration",
        q.id.map(|i| i.to_string()),
    )
    .after(serde_json::json!({
        "scope": label,
        "layout": if layout == Layout::Single { "single" } else { "directory" },
        "files": files.len(),
    }))
    .write(&state, &ctx)
    .await?;
    Ok(match format {
        FormatParam::Yaml => {
            let text = files.into_values().next().unwrap_or_default();
            attachment(
                text.into_bytes(),
                "application/yaml; charset=utf-8",
                &format!("probeward-{label}.yaml"),
            )
        }
        FormatParam::Tar => attachment(tar(&files), "application/x-tar", &format!("probeward-{label}.tar")),
        FormatParam::Json => {
            axum::Json(serde_json::json!({ "layout": if layout == Layout::Single { "single" } else { "directory" }, "files": files }))
                .into_response()
        }
    })
}

// Import --------------------------------------------------------------------------------------------

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UnderDto {
    /// The id of the probe or group to import under.
    pub id: Option<Uuid>,
    /// Or its names from the site down, for example `["Branch", "Servers"]`.
    pub path: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportBody {
    /// The files, by relative path, as text. Either the one file of the single layout or the
    /// whole directory layout.
    pub files: BTreeMap<String, String>,
    /// Remove what is below the imported root and not in the files. Off by default.
    #[serde(default)]
    pub prune: bool,
    /// Create everything as new, ignoring the ids in the files.
    #[serde(default)]
    pub clone: bool,
    /// Where a group or device export goes, instead of where it came from.
    #[serde(default)]
    pub under: Option<UnderDto>,
    /// For apply: the `plan_id` of the plan the user was shown.
    #[serde(default)]
    pub plan_id: Option<String>,
}

/// Like the JSON extractor, with a limit that fits a whole export.
pub struct BigJson<T>(pub T);

impl<S: Send + Sync, T: serde::de::DeserializeOwned> FromRequest<S> for BigJson<T> {
    type Rejection = ApiError;
    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let json_type = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"));
        if !json_type {
            return Err(ApiError::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported_media_type",
                "send the body as application/json",
            ));
        }
        let bytes = Bytes::from_request(req, state).await.map_err(|_| {
            ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body_too_large",
                format!(
                    "the files are larger than {} MiB",
                    MAX_IMPORT_BODY / 1024 / 1024
                ),
            )
        })?;
        crate::extract::parse(&bytes).map(BigJson)
    }
}

fn options_of(b: &ImportBody) -> ApiResult<Options> {
    let under = match &b.under {
        None => None,
        Some(UnderDto {
            id: Some(id),
            path: None,
        }) => Some(Under::Id(*id)),
        Some(UnderDto {
            id: None,
            path: Some(p),
        }) if !p.is_empty() => Some(Under::Path(p.clone())),
        Some(_) => {
            return Err(ApiError::field(
                "under",
                "give either an id or a non-empty path",
            ));
        }
    };
    Ok(Options {
        prune: b.prune,
        clone: b.clone,
        under,
    })
}

fn importer_of(ctx: &Ctx) -> ApiResult<Importer> {
    let u = ctx.user()?;
    Ok(Importer {
        user: Some(u.id),
        // The routes need `administer`; asked again here so a change to the route table
        // cannot widen what an import may touch.
        admin: ctx.authz.as_ref().is_some_and(|a| {
            a.actions(crate::authz::Node::Root)
                .contains(crate::authz::Action::Administer)
        }),
    })
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PlanResponse {
    /// False when the files are invalid; `problems` says where.
    pub ok: bool,
    #[schema(value_type = Vec<HashMap<String, serde_json::Value>>)]
    pub problems: Vec<Problem>,
    /// What the import would do. Absent when the files are invalid.
    #[schema(value_type = Option<HashMap<String, serde_json::Value>>)]
    pub plan: Option<Plan>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ApplyResponse {
    pub applied: bool,
    #[schema(value_type = HashMap<String, serde_json::Value>)]
    pub plan: Plan,
    /// Raw scans deleted with removed sensors.
    pub scans_removed: u64,
}

fn problem_fields(problems: &[Problem]) -> Vec<FieldError> {
    problems
        .iter()
        .take(200)
        .map(|p| {
            let at = match (p.line, p.column) {
                (Some(l), Some(c)) => format!("{}:{l}:{c}", p.file),
                _ => p.file.clone(),
            };
            let field = if p.path.is_empty() {
                at
            } else {
                format!("{at} {}", p.path)
            };
            FieldError::new(field, p.message.clone())
        })
        .collect()
}

#[utoipa::path(post, path = "/api/v1/config/import/plan", tag = "config", request_body = ImportBody,
    responses((status = 200, description = "What the import would do, or what is wrong with the files", body = PlanResponse),
              (status = 400, body = ErrorBody)))]
pub async fn plan(
    State(state): State<AppState>,
    ctx: Ctx,
    BigJson(body): BigJson<ImportBody>,
) -> ApiResult<axum::Json<PlanResponse>> {
    let options = options_of(&body)?;
    let importer = importer_of(&ctx)?;
    let result = service::plan(&state, &body.files, &options, &importer).await?;
    let (response, summary) = match result {
        PlanResult::Invalid(problems) => {
            let n = problems.len();
            (
                PlanResponse {
                    ok: false,
                    problems,
                    plan: None,
                },
                serde_json::json!({"valid": false, "problems": n}),
            )
        }
        PlanResult::Plan(p) => {
            let s = serde_json::json!({
                "valid": true, "applicable": p.applicable, "plan_id": p.plan_id,
                "items": p.items.len(), "prune": options.prune, "clone": options.clone,
            });
            (
                PlanResponse {
                    ok: true,
                    problems: Vec::new(),
                    plan: Some(*p),
                },
                s,
            )
        }
    };
    Audit::new(&state, &ctx, "config.import_plan", "configuration", None)
        .after(summary)
        .write(&state, &ctx)
        .await?;
    Ok(axum::Json(response))
}

#[utoipa::path(post, path = "/api/v1/config/import/apply", tag = "config", request_body = ImportBody,
    responses((status = 200, description = "Applied", body = ApplyResponse),
              (status = 400, body = ErrorBody),
              (status = 409, description = "The tree or the files changed since the plan was shown; plan again", body = ErrorBody),
              (status = 422, description = "The files are invalid, or the plan cannot be applied (for example a credential is missing)", body = ErrorBody)))]
pub async fn apply(
    State(state): State<AppState>,
    ctx: Ctx,
    BigJson(body): BigJson<ImportBody>,
) -> ApiResult<axum::Json<ApplyResponse>> {
    let options = options_of(&body)?;
    let importer = importer_of(&ctx)?;
    let Some(plan_id) = body.plan_id.as_deref() else {
        return Err(ApiError::field(
            "plan_id",
            "is required: apply the plan you were shown",
        ));
    };
    let audit = AuditContext {
        actor: ctx.actor(),
        ip: ctx.ip,
        import_id: Uuid::now_v7(),
        via: "api".into(),
    };
    match service::apply(&state, &body.files, &options, &importer, audit, plan_id).await? {
        ApplyResult::Applied(plan, stats) => {
            if plan.is_empty() {
                // Nothing was written, so no entry was written with it; say that it was asked.
                Audit::new(&state, &ctx, "config.import", "configuration", None)
                    .after(serde_json::json!({"plan_id": plan.plan_id, "changes": 0}))
                    .write(&state, &ctx)
                    .await?;
            }
            ctx.mark_audited();
            Ok(axum::Json(ApplyResponse {
                applied: true,
                plan: *plan,
                scans_removed: stats.scans_removed,
            }))
        }
        ApplyResult::Invalid(problems) => {
            let mut e = ApiError::unprocessable(
                "import_invalid",
                format!("the files have {} problem(s)", problems.len()),
            );
            e.detail.fields = Some(problem_fields(&problems));
            Err(e)
        }
        ApplyResult::Stale(_) => Err(ApiError::conflict(
            "plan_stale",
            "the configuration or the files changed since this plan was computed; plan again and check what it now says",
        )),
        ApplyResult::Blocked(plan) => {
            let mut e = ApiError::unprocessable(
                "import_blocked",
                plan.blocked.first().map_or_else(
                    || "the plan cannot be applied".to_owned(),
                    |b| b.message.clone(),
                ),
            );
            e.detail.fields = Some(
                plan.blocked
                    .iter()
                    .map(|b| FieldError::new(b.code, b.message.clone()))
                    .collect(),
            );
            Err(e)
        }
    }
}
