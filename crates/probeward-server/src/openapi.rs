//! The OpenAPI 3.1 description of the API, served at `/api/v1/openapi.json`, and a small
//! self-contained reference page at `/api/docs` (no external origins, no inline script).
//!
//! Handlers describe themselves with `#[utoipa::path]`; [`ApiDoc`] lists them. The
//! [`SecurityFromRoutes`] modifier then reads the route table so that each operation's
//! security, its 401/403 answers and the `x-probeward-access` extension (the role needed) come
//! from the same place the router enforces them.

use crate::api;
use crate::auth::SESSION_COOKIE;
use crate::authz::Need;
use crate::error::ErrorBody;
use crate::routes::routes;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use utoipa::openapi::extensions::ExtensionsBuilder;
use utoipa::openapi::path::Operation;
use utoipa::openapi::security::{
    ApiKey, ApiKeyValue, Http, HttpAuthScheme, SecurityRequirement, SecurityScheme,
};
use utoipa::openapi::{ContentBuilder, OpenApi as Doc, RefOr, ResponseBuilder};
use utoipa::{Modify, OpenApi, ToSchema};

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Probeward API",
        description = "REST API of the Probeward core. All endpoints under /api/v1 take and return JSON. \
            Authentication is a session cookie set by login or setup. Every state-changing request \
            (POST, PUT, PATCH, DELETE) must carry a non-empty `X-Probeward-CSRF` header. Errors have \
            the body `{\"error\": {\"code\", \"message\", \"fields\"?, ...}}`. Updates and deletes of \
            versioned objects take the `version` last read and answer 409 with `current_version` on \
            a mismatch.",
    ),
    paths(
        api::system::healthz, api::system::readyz, api::system::status,
        api::setup::status, api::setup::run,
        api::auth::session, api::auth::login, api::auth::second_factor, api::auth::logout,
        api::auth::logout_others, api::auth::change_password, api::auth::totp_enrol,
        api::auth::totp_confirm, api::auth::totp_disable, api::auth::regenerate_recovery_codes,
        api::users::list, api::users::create, api::users::get, api::users::update,
        api::users::reset_password, api::users::reset_totp,
        api::tree::get_tree, api::kinds::list, api::kinds::get, api::kinds::channel_names,
        api::nodes::get_probe, api::nodes::update_probe,
        api::nodes::create_group, api::nodes::get_group, api::nodes::update_group, api::nodes::move_group,
        api::nodes::create_device, api::nodes::get_device, api::nodes::update_device,
        api::nodes::move_device, api::nodes::set_master_check,
        api::nodes::create_sensor, api::nodes::get_sensor, api::nodes::update_sensor,
        api::nodes::patch_settings, api::nodes::pause, api::nodes::resume,
        api::nodes::delete_preview, api::nodes::delete,
        api::nodes::create_dependency, api::nodes::delete_dependency,
        api::controls::scan_now, api::controls::acknowledge_sensor, api::controls::simulate_error,
        api::controls::clear_simulation, api::controls::acknowledge_incident,
        api::metrics::series, api::metrics::scans, api::metrics::latest, api::metrics::availability,
        api::sensor_events::list, api::anomalies::band, api::anomalies::rebaseline, api::anomalies::active,
        api::tokens::list, api::tokens::create, api::tokens::revoke,
        api::push::ingest_post, api::push::ingest_get, api::push::token_status,
        api::push::issue_token,
        api::incidents::list, api::incidents::get, api::incidents::attention,
        api::logs::timeline, api::logs::audit,
        api::credentials::list, api::credentials::create, api::credentials::get,
        api::credentials::update, api::credentials::delete, api::credentials::usage,
        api::destinations::list, api::destinations::create, api::destinations::get,
        api::destinations::update, api::destinations::delete, api::destinations::test,
        api::settings::get, api::settings::update,
        api::events::events,
        api::discovery::list, api::discovery::create, api::discovery::get,
        api::discovery::cancel, api::discovery::apply, api::discovery::preview,
        api::topology::list, api::topology::create, api::topology::get, api::topology::accept,
        api::controls::clear_state,
        api::calendars::list_schedules, api::calendars::create_schedule,
        api::calendars::get_schedule, api::calendars::update_schedule,
        api::calendars::delete_schedule, api::calendars::time_zones,
        api::calendars::list_windows, api::calendars::create_window, api::calendars::get_window,
        api::calendars::update_window, api::calendars::delete_window, api::calendars::end_window,
        api::calendars::extend_window,
        document,
        api::probes::list, api::probes::create, api::probes::pairing_token,
        api::probes::revoke, api::probes::auto_update, api::probes::delete,
        api::oidc::get_config, api::oidc::put_config, api::oidc::providers,
        api::oidc::start, api::oidc::callback,
        api::access::node_access, api::access::directory, api::access::create_grant,
        api::access::delete_grant, api::access::user_grants,
        api::config_files::export, api::config_files::plan, api::config_files::apply,
        api::mibs::inspect, api::mibs::drafts,
        api::warden::hello, api::warden::claim, api::warden::credentials, api::warden::events,
        api::warden::recovery, api::warden::finish,
        api::wardens::list, api::wardens::create, api::wardens::update, api::wardens::delete,
        api::wardens::rotate_token, api::wardens::get_switch, api::wardens::put_switch,
        api::wardens::list_playbooks, api::wardens::create_playbook, api::wardens::get_playbook,
        api::wardens::update_playbook, api::wardens::delete_playbook,
        api::wardens::list_sessions, api::wardens::get_session, api::wardens::approve,
        api::wardens::reject, api::wardens::cancel,
    ),
    components(schemas(
        ErrorBody,
        crate::events::ServerEvent,
        api::config_files::ScopeParam,
        api::config_files::LayoutParam,
        api::config_files::FormatParam,
    )),
    modifiers(&SecurityFromRoutes),
    tags(
        (name = "auth", description = "Setup, login, sessions and two-factor"),
        (name = "users", description = "Local accounts (admin)"),
        (name = "tree", description = "Probes, groups, devices, sensors, settings and dependencies"),
        (name = "controls", description = "Instant controls and pauses"),
        (name = "metrics", description = "Sensor history"),
        (name = "incidents", description = "Alarms and notification deliveries"),
        (name = "logs", description = "Timeline and audit log"),
        (name = "credentials", description = "The credential vault; values are never returned"),
        (name = "notifications", description = "Notification destinations"),
        (name = "settings", description = "Global settings"),
        (name = "discovery", description = "Network discovery"),
        (name = "topology", description = "Topology scans: proposed parents for dependencies, from neighbour and MAC tables"),
        (name = "events", description = "Live updates"),
        (name = "system", description = "Health and status"),
        (name = "probes", description = "Remote probes: pairing, state, revocation and self-update"),
        (name = "tokens", description = "Personal API tokens for scripts"),
        (name = "push", description = "Inbound HTTP push for push sensors"),
        (name = "schedules", description = "Schedules, time zones and maintenance windows"),
        (name = "access", description = "Grants on parts of the tree"),
        (name = "config", description = "Export and import of the tree as files, for version-controlled configuration"),
        (name = "warden", description = "The Warden's own API: its token only, never a user's session or API token"),
        (name = "wardens", description = "Wardens, their playbooks, the switch for all of them, and maintenance sessions"),
    )
)]
pub struct ApiDoc;

/// Adds security, 401/403 answers and `x-probeward-access` from the route table.
pub struct SecurityFromRoutes;

fn error_response(description: &str) -> RefOr<utoipa::openapi::Response> {
    RefOr::T(
        ResponseBuilder::new()
            .description(description)
            .content(
                "application/json",
                ContentBuilder::new()
                    .schema(Some(RefOr::Ref(utoipa::openapi::Ref::from_schema_name(
                        ErrorBody::name(),
                    ))))
                    .build(),
            )
            .build(),
    )
}

/// OpenAPI requires a description on every response; most handlers only name the body.
fn default_description(status: &str) -> &'static str {
    match status {
        "200" => "Success",
        "201" => "Created",
        "204" => "Done; no body",
        "400" => "The request is invalid; `fields` names each problem",
        "403" => "Not allowed",
        "404" => "Not found",
        "409" => {
            "Conflicts with the current state; a stale `version` answers with `current_version`"
        }
        "422" => "Valid on its own but not allowed in this tree",
        "429" => "Too many attempts; wait `retry_after_secs`",
        "502" => "The remote side refused or failed",
        "503" => "The runtime or the database is unavailable",
        _ => "See the error body",
    }
}

fn operation<'a>(doc: &'a mut Doc, method: &str, path: &str) -> Option<&'a mut Operation> {
    let item = doc.paths.paths.get_mut(path)?;
    match method {
        "GET" => item.get.as_mut(),
        "POST" => item.post.as_mut(),
        "PUT" => item.put.as_mut(),
        "PATCH" => item.patch.as_mut(),
        "DELETE" => item.delete.as_mut(),
        _ => None,
    }
}

impl Modify for SecurityFromRoutes {
    fn modify(&self, doc: &mut Doc) {
        let components = doc.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "session",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::with_description(
                SESSION_COOKIE,
                "Session cookie set by POST /api/v1/auth/login or POST /api/v1/setup. HttpOnly, \
                 SameSite=Strict.",
            ))),
        );
        components.add_security_scheme(
            "csrf",
            SecurityScheme::ApiKey(ApiKey::Header(ApiKeyValue::with_description(
                "X-Probeward-CSRF",
                "Required (any non-empty value) on every POST, PUT, PATCH and DELETE. Missing it \
                 answers 403 csrf_header_missing.",
            ))),
        );
        let mut bearer = Http::new(HttpAuthScheme::Bearer);
        bearer.description = Some(
            "A personal API token (`pwt_...`) created under Account, or by an administrator, with \
             POST /api/v1/tokens. Send it as `Authorization: Bearer <token>`. Token requests need no \
             CSRF header and set no cookie. The token has a role of its own, at most its owner's. \
             Tokens cannot manage tokens, change passwords or open the event stream."
                .into(),
        );
        components.add_security_scheme("api_token", SecurityScheme::Http(bearer));
        components.add_security_scheme(
            "push_token",
            SecurityScheme::ApiKey(ApiKey::Query(ApiKeyValue::with_description(
                "token",
                "A push sensor's ingest token is the last segment of the path, \
                 `/api/v1/push/{token}`. It is shown once when the sensor's token is issued or \
                 rotated.",
            ))),
        );
        let mut warden = Http::new(HttpAuthScheme::Bearer);
        warden.description = Some(
            "A Warden's token (`pww_...`), shown once when an administrator registers the Warden              or rotates its token. Accepted only under /api/v1/warden/, and nothing else is              accepted there."
                .into(),
        );
        components.add_security_scheme("warden_token", SecurityScheme::Http(warden));
        for (spec, _) in routes() {
            let Some(op) = operation(doc, spec.method, spec.path) else {
                continue;
            };
            let unsafe_method = spec.method != "GET";
            let mut req = Vec::new();
            match spec.need {
                // The push endpoint's secret is in its path: no session, no CSRF header.
                Need::Public if spec.path.starts_with("/api/v1/push/") => {
                    req.push(SecurityRequirement::new("push_token", Vec::<String>::new()));
                }
                // A Warden authenticates with its own token only: no session, no CSRF header.
                Need::Warden => {
                    req.push(SecurityRequirement::new(
                        "warden_token",
                        Vec::<String>::new(),
                    ));
                }
                Need::Public => {
                    if unsafe_method {
                        req.push(SecurityRequirement::new("csrf", Vec::<String>::new()));
                    } else {
                        req.push(SecurityRequirement::default());
                    }
                }
                _ => {
                    let mut both = SecurityRequirement::new("session", Vec::<String>::new());
                    if unsafe_method {
                        both = both.add("csrf", Vec::<String>::new());
                    }
                    req.push(both);
                    // The same call with a token: no cookie, no CSRF header.
                    req.push(SecurityRequirement::new("api_token", Vec::<String>::new()));
                }
            }
            op.security = Some(req);
            // Handler names repeat across modules (`list`, `get`); the tag makes them unique.
            if let (Some(tag), Some(id)) = (
                op.tags.as_ref().and_then(|t| t.first()).cloned(),
                op.operation_id.clone(),
            ) && !id.starts_with(&format!("{tag}_"))
            {
                op.operation_id = Some(format!("{tag}_{id}"));
            }
            let r = &mut op.responses.responses;
            if spec.need == Need::Warden {
                r.entry("401".into())
                    .or_insert_with(|| error_response("No valid Warden token"));
            } else if spec.need != Need::Public {
                r.entry("401".into())
                    .or_insert_with(|| error_response("Not logged in, or the session expired"));
            }
            if matches!(spec.need, Need::On(..)) {
                r.entry("404".into()).or_insert_with(|| {
                    error_response("No such object, or it is outside what the caller may see")
                });
            }
            if matches!(spec.need, Need::Global(_) | Need::On(..) | Need::Body(_)) {
                r.entry("403".into()).or_insert_with(|| {
                    error_response(
                        "The caller's grants do not allow this, or the CSRF header is missing",
                    )
                });
            } else if unsafe_method && spec.need != Need::Warden {
                r.entry("403".into())
                    .or_insert_with(|| error_response("The CSRF header is missing"));
            }
            r.entry("500".into())
                .or_insert_with(|| error_response("Unexpected server error"));
            for (status, resp) in r.iter_mut() {
                if let RefOr::T(resp) = resp
                    && resp.description.is_empty()
                {
                    resp.description = default_description(status).to_owned();
                }
            }
            let ext = ExtensionsBuilder::new()
                .add("x-probeward-access", spec.need.describe())
                .build();
            match op.extensions.as_mut() {
                Some(e) => e.merge(ext),
                None => op.extensions = Some(ext),
            }
        }
    }
}

/// The OpenAPI document as a JSON value.
pub fn spec() -> Doc {
    ApiDoc::openapi()
}

#[utoipa::path(get, path = "/api/v1/openapi.json", tag = "system",
    responses((status = 200, description = "This document (OpenAPI 3.1)", content_type = "application/json", body = HashMap<String, serde_json::Value>)))]
pub async fn document() -> Response {
    match spec().to_json() {
        Ok(json) => (
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            json,
        )
            .into_response(),
        Err(e) => {
            crate::error::ApiError::internal(format!("cannot render the API description: {e}"))
                .into_response()
        }
    }
}

const DOCS_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Probeward API</title>
<style>
:root { --bg: #fff; --fg: #1d2330; --muted: #5b6475; --line: #e2e5eb; --code: #f4f5f7;
  --get: #1f6feb; --post: #1a7f37; --patch: #9a6700; --put: #8250df; --delete: #cf222e; }
@media (prefers-color-scheme: dark) { :root { --bg: #14171c; --fg: #e6e8eb; --muted: #9aa3b2;
  --line: #2b313b; --code: #1d2129; } }
body { margin: 0; font: 15px/1.5 system-ui, sans-serif; background: var(--bg); color: var(--fg); }
main { max-width: 960px; margin: 0 auto; padding: 24px 16px 64px; }
h1 { font-size: 1.5rem; margin: 0 0 4px; } h2 { font-size: 1.1rem; margin: 32px 0 8px; }
p.lead { color: var(--muted); margin-top: 0; }
details { border: 1px solid var(--line); border-radius: 6px; margin: 6px 0; }
summary { cursor: pointer; padding: 8px 12px; display: flex; gap: 10px; align-items: baseline; flex-wrap: wrap; }
.m { font: 600 12px ui-monospace, monospace; text-transform: uppercase; min-width: 52px; }
.m.get { color: var(--get); } .m.post { color: var(--post); } .m.patch { color: var(--patch); }
.m.put { color: var(--put); } .m.delete { color: var(--delete); }
code, pre { font: 13px ui-monospace, monospace; background: var(--code); border-radius: 4px; }
code { padding: 1px 4px; overflow-wrap: anywhere; }
pre { padding: 10px; overflow-x: auto; margin: 6px 0; }
.body { padding: 0 12px 12px; } .muted { color: var(--muted); } .access { margin-left: auto; color: var(--muted); font-size: 13px; }
</style>
</head>
<body>
<main>
<h1>Probeward API</h1>
<p class="lead">Reference generated from <a href="/api/v1/openapi.json">/api/v1/openapi.json</a>.</p>
<div id="content"><p class="muted">Loading...</p></div>
</main>
<script src="/api/docs/docs.js"></script>
</body>
</html>
"#;

const DOCS_JS: &str = r#""use strict";
(function () {
  var root = document.getElementById("content");
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function pre(obj) { return el("pre", "", JSON.stringify(obj, null, 2)); }
  function render(doc) {
    root.textContent = "";
    var info = el("p", "muted", doc.info.description || "");
    root.appendChild(info);
    var byTag = {};
    Object.keys(doc.paths).sort().forEach(function (path) {
      var item = doc.paths[path];
      ["get", "post", "put", "patch", "delete"].forEach(function (m) {
        var op = item[m];
        if (!op) return;
        var tag = (op.tags && op.tags[0]) || "other";
        (byTag[tag] = byTag[tag] || []).push({ path: path, method: m, op: op });
      });
    });
    (doc.tags || []).map(function (t) { return t.name; }).concat(Object.keys(byTag))
      .filter(function (t, i, a) { return byTag[t] && a.indexOf(t) === i; })
      .forEach(function (tag) {
        root.appendChild(el("h2", "", tag));
        byTag[tag].forEach(function (x) {
          var d = el("details");
          var s = el("summary");
          s.appendChild(el("span", "m " + x.method, x.method));
          s.appendChild(el("code", "", x.path));
          s.appendChild(el("span", "access", x.op["x-probeward-access"] || ""));
          d.appendChild(s);
          var b = el("div", "body");
          if (x.op.description || x.op.summary) b.appendChild(el("p", "", x.op.description || x.op.summary));
          if (x.op.parameters) { b.appendChild(el("strong", "", "Parameters")); b.appendChild(pre(x.op.parameters)); }
          if (x.op.requestBody) { b.appendChild(el("strong", "", "Request body")); b.appendChild(pre(x.op.requestBody)); }
          b.appendChild(el("strong", "", "Responses"));
          b.appendChild(pre(x.op.responses));
          d.appendChild(b);
          root.appendChild(d);
        });
      });
    root.appendChild(el("h2", "", "Schemas"));
    var schemas = (doc.components && doc.components.schemas) || {};
    Object.keys(schemas).sort().forEach(function (name) {
      var d = el("details");
      var s = el("summary");
      s.appendChild(el("code", "", name));
      d.appendChild(s);
      var b = el("div", "body");
      b.appendChild(pre(schemas[name]));
      d.appendChild(b);
      root.appendChild(d);
    });
  }
  fetch("/api/v1/openapi.json", { credentials: "same-origin" })
    .then(function (r) { return r.json(); })
    .then(render)
    .catch(function () { root.textContent = "Could not load the API description."; });
})();
"#;

/// `/api/docs`: a reference page rendered in the browser from the OpenAPI document.
pub async fn docs_page() -> Response {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        )],
        DOCS_HTML,
    )
        .into_response()
}

pub async fn docs_script() -> Response {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/javascript; charset=utf-8"),
        )],
        DOCS_JS,
    )
        .into_response()
}
