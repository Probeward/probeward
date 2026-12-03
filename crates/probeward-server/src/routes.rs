//! The route table and the router built from it.
//!
//! Every API route is listed once in [`routes`] with the access it needs. The router, the
//! OpenAPI security annotations and the tests that check the document against the router all
//! read this table, so a route cannot be added without saying who may call it.
//!
//! What each [`Need`] means, and which roles give which actions, is in
//! `docs/access-control.md`. In short: **viewers** read, **operators** also use the controls
//! and change the monitoring configuration, **admins** also manage access to their branch, and
//! an admin on the root also administers everything outside the tree.
//!
//! Schedules are shared definitions that change monitoring for every node naming them, so only
//! root admins edit them; operators attach them in node settings and run maintenance windows;
//! viewers see both.

use crate::api;
use crate::auth::context_middleware;
use crate::authz::{Action, Locate, Need, guard};
use crate::openapi;
use crate::spa;
use crate::state::AppState;
use axum::Router;
use axum::extract::{DefaultBodyLimit, Request};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::{Next, from_fn, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, delete, get, patch, post, put};
use std::collections::BTreeMap;

/// One API route: what the router serves and the OpenAPI document describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteSpec {
    pub method: &'static str,
    /// In OpenAPI form, e.g. `/api/v1/sensors/{id}`; axum 0.8 uses the same syntax.
    pub path: &'static str,
    pub need: Need,
}

/// `r!(method fn, "METHOD", "/path", need, handler)`. The need is required: a route cannot be
/// added without saying what it needs. See `docs/dev/route-access.md`.
macro_rules! r {
    ($v:ident, $m:literal, $p:literal, $a:expr, $h:path) => {
        (
            RouteSpec {
                method: $m,
                path: $p,
                need: $a,
            },
            $v($h),
        )
    };
}

/// Every API route with what it needs.
pub fn routes() -> Vec<(RouteSpec, MethodRouter<AppState>)> {
    use Action::*;
    use Need::*;
    use api::*;
    vec![
        // Health, outside /api so load balancers need no session.
        r!(get, "GET", "/healthz", Public, system::healthz),
        r!(get, "GET", "/readyz", Public, system::readyz),
        // Setup and login.
        r!(get, "GET", "/api/v1/setup", Public, setup::status),
        r!(post, "POST", "/api/v1/setup", Public, setup::run),
        r!(get, "GET", "/api/v1/auth/session", Public, auth::session),
        r!(post, "POST", "/api/v1/auth/login", Public, auth::login),
        r!(
            post,
            "POST",
            "/api/v1/auth/login/second-factor",
            Pending,
            auth::second_factor
        ),
        r!(post, "POST", "/api/v1/auth/logout", Public, auth::logout),
        r!(
            post,
            "POST",
            "/api/v1/auth/logout-others",
            Session,
            auth::logout_others
        ),
        r!(
            post,
            "POST",
            "/api/v1/auth/password",
            Session,
            auth::change_password
        ),
        r!(
            post,
            "POST",
            "/api/v1/auth/totp/enrol",
            Session,
            auth::totp_enrol
        ),
        r!(
            post,
            "POST",
            "/api/v1/auth/totp/confirm",
            Session,
            auth::totp_confirm
        ),
        r!(
            post,
            "POST",
            "/api/v1/auth/totp/disable",
            Session,
            auth::totp_disable
        ),
        r!(
            post,
            "POST",
            "/api/v1/auth/recovery-codes",
            Session,
            auth::regenerate_recovery_codes
        ),
        // Users.
        r!(get, "GET", "/api/v1/users", Global(Administer), users::list),
        r!(
            post,
            "POST",
            "/api/v1/users",
            Global(Administer),
            users::create
        ),
        r!(
            get,
            "GET",
            "/api/v1/users/{id}",
            Global(Administer),
            users::get
        ),
        r!(
            patch,
            "PATCH",
            "/api/v1/users/{id}",
            Global(Administer),
            users::update
        ),
        r!(
            post,
            "POST",
            "/api/v1/users/{id}/password",
            Global(Administer),
            users::reset_password
        ),
        r!(
            post,
            "POST",
            "/api/v1/users/{id}/totp/reset",
            Global(Administer),
            users::reset_totp
        ),
        // Tree.
        r!(get, "GET", "/api/v1/tree", Listing, tree::get_tree),
        r!(get, "GET", "/api/v1/sensor-kinds", Session, kinds::list),
        r!(
            get,
            "GET",
            "/api/v1/channel-names",
            Listing,
            kinds::channel_names
        ),
        r!(
            get,
            "GET",
            "/api/v1/sensor-kinds/{kind}",
            Session,
            kinds::get
        ),
        r!(
            get,
            "GET",
            "/api/v1/probes/{id}",
            On(Read, Locate::Probe),
            nodes::get_probe
        ),
        r!(
            patch,
            "PATCH",
            "/api/v1/probes/{id}",
            On(Manage, Locate::Probe),
            nodes::update_probe
        ),
        r!(
            post,
            "POST",
            "/api/v1/groups",
            Body(Configure),
            nodes::create_group
        ),
        r!(
            get,
            "GET",
            "/api/v1/groups/{id}",
            On(Read, Locate::Group),
            nodes::get_group
        ),
        r!(
            patch,
            "PATCH",
            "/api/v1/groups/{id}",
            On(Configure, Locate::Group),
            nodes::update_group
        ),
        r!(
            post,
            "POST",
            "/api/v1/groups/{id}/move",
            On(Configure, Locate::Group),
            nodes::move_group
        ),
        r!(
            post,
            "POST",
            "/api/v1/devices",
            Body(Configure),
            nodes::create_device
        ),
        r!(
            get,
            "GET",
            "/api/v1/devices/{id}",
            On(Read, Locate::Device),
            nodes::get_device
        ),
        r!(
            patch,
            "PATCH",
            "/api/v1/devices/{id}",
            On(Configure, Locate::Device),
            nodes::update_device
        ),
        r!(
            post,
            "POST",
            "/api/v1/devices/{id}/move",
            On(Configure, Locate::Device),
            nodes::move_device
        ),
        r!(
            put,
            "PUT",
            "/api/v1/devices/{id}/master-check",
            On(Configure, Locate::Device),
            nodes::set_master_check
        ),
        r!(
            post,
            "POST",
            "/api/v1/sensors",
            Body(Configure),
            nodes::create_sensor
        ),
        (
            RouteSpec {
                method: "POST",
                path: "/api/v1/devices/{id}/mib/inspect",
                need: On(Configure, Locate::Device),
            },
            post(mibs::inspect).layer(DefaultBodyLimit::max(mibs::MAX_MIB_BODY)),
        ),
        (
            RouteSpec {
                method: "POST",
                path: "/api/v1/devices/{id}/mib/drafts",
                need: On(Configure, Locate::Device),
            },
            post(mibs::drafts).layer(DefaultBodyLimit::max(mibs::MAX_MIB_BODY)),
        ),
        r!(
            get,
            "GET",
            "/api/v1/sensors/{id}",
            On(Read, Locate::Sensor),
            nodes::get_sensor
        ),
        r!(
            patch,
            "PATCH",
            "/api/v1/sensors/{id}",
            On(Configure, Locate::Sensor),
            nodes::update_sensor
        ),
        r!(
            patch,
            "PATCH",
            "/api/v1/nodes/{kind}/{id}/settings",
            On(Configure, Locate::Node),
            nodes::patch_settings
        ),
        r!(
            post,
            "POST",
            "/api/v1/nodes/{kind}/{id}/pause",
            On(Control, Locate::Node),
            nodes::pause
        ),
        r!(
            post,
            "POST",
            "/api/v1/nodes/{kind}/{id}/resume",
            On(Control, Locate::Node),
            nodes::resume
        ),
        r!(
            get,
            "GET",
            "/api/v1/nodes/{kind}/{id}/delete-preview",
            On(Read, Locate::Node),
            nodes::delete_preview
        ),
        r!(
            delete,
            "DELETE",
            "/api/v1/nodes/{kind}/{id}",
            On(Configure, Locate::Node),
            nodes::delete
        ),
        r!(
            post,
            "POST",
            "/api/v1/dependencies",
            Body(Configure),
            nodes::create_dependency
        ),
        r!(
            delete,
            "DELETE",
            "/api/v1/dependencies/{id}",
            On(Configure, Locate::Dependency),
            nodes::delete_dependency
        ),
        // Instant controls.
        r!(
            post,
            "POST",
            "/api/v1/sensors/{id}/scan-now",
            On(Control, Locate::Sensor),
            controls::scan_now
        ),
        r!(
            post,
            "POST",
            "/api/v1/sensors/{id}/rebaseline",
            On(Configure, Locate::Sensor),
            api::anomalies::rebaseline
        ),
        r!(
            get,
            "GET",
            "/api/v1/sensors/{id}/band",
            On(Read, Locate::Sensor),
            api::anomalies::band
        ),
        r!(
            get,
            "GET",
            "/api/v1/anomalies",
            Listing,
            api::anomalies::active
        ),
        r!(
            post,
            "POST",
            "/api/v1/sensors/{id}/acknowledge",
            On(Control, Locate::Sensor),
            controls::acknowledge_sensor
        ),
        r!(
            post,
            "POST",
            "/api/v1/sensors/{id}/simulate-error",
            On(Control, Locate::Sensor),
            controls::simulate_error
        ),
        r!(
            post,
            "POST",
            "/api/v1/sensors/{id}/clear-simulation",
            On(Control, Locate::Sensor),
            controls::clear_simulation
        ),
        r!(
            post,
            "POST",
            "/api/v1/incidents/{id}/acknowledge",
            On(Control, Locate::Incident),
            controls::acknowledge_incident
        ),
        // History.
        r!(
            get,
            "GET",
            "/api/v1/sensors/{id}/series",
            On(Read, Locate::Sensor),
            metrics::series
        ),
        r!(
            get,
            "GET",
            "/api/v1/sensors/{id}/scans",
            On(Read, Locate::Sensor),
            metrics::scans
        ),
        r!(
            get,
            "GET",
            "/api/v1/sensors/{id}/scans/latest",
            On(Read, Locate::Sensor),
            metrics::latest
        ),
        r!(
            get,
            "GET",
            "/api/v1/sensors/{id}/events",
            On(Read, Locate::Sensor),
            sensor_events::list
        ),
        r!(get, "GET", "/api/v1/incidents", Listing, incidents::list),
        r!(
            get,
            "GET",
            "/api/v1/incidents/{id}",
            On(Read, Locate::Incident),
            incidents::get
        ),
        r!(
            get,
            "GET",
            "/api/v1/deliveries/attention",
            Listing,
            incidents::attention
        ),
        r!(get, "GET", "/api/v1/timeline", Listing, logs::timeline),
        r!(get, "GET", "/api/v1/audit", Global(Administer), logs::audit),
        // Credentials and notifications.
        r!(
            get,
            "GET",
            "/api/v1/credentials",
            Listing,
            credentials::list
        ),
        r!(
            post,
            "POST",
            "/api/v1/credentials",
            Global(Administer),
            credentials::create
        ),
        r!(
            get,
            "GET",
            "/api/v1/credentials/{id}",
            Body(Read),
            credentials::get
        ),
        r!(
            patch,
            "PATCH",
            "/api/v1/credentials/{id}",
            Global(Administer),
            credentials::update
        ),
        r!(
            delete,
            "DELETE",
            "/api/v1/credentials/{id}",
            Global(Administer),
            credentials::delete
        ),
        r!(
            get,
            "GET",
            "/api/v1/credentials/{id}/usage",
            Body(Read),
            credentials::usage
        ),
        r!(
            get,
            "GET",
            "/api/v1/destinations",
            Listing,
            destinations::list
        ),
        r!(
            post,
            "POST",
            "/api/v1/destinations",
            Global(Administer),
            destinations::create
        ),
        r!(
            get,
            "GET",
            "/api/v1/destinations/{id}",
            Listing,
            destinations::get
        ),
        r!(
            patch,
            "PATCH",
            "/api/v1/destinations/{id}",
            Global(Administer),
            destinations::update
        ),
        r!(
            delete,
            "DELETE",
            "/api/v1/destinations/{id}",
            Global(Administer),
            destinations::delete
        ),
        r!(
            post,
            "POST",
            "/api/v1/destinations/{id}/test",
            Global(Administer),
            destinations::test
        ),
        // The Warden's own API: its token only, checked by the handlers.
        r!(post, "POST", "/api/v1/warden/hello", Warden, warden::hello),
        r!(
            post,
            "POST",
            "/api/v1/warden/sessions/claim",
            Warden,
            warden::claim
        ),
        r!(
            post,
            "POST",
            "/api/v1/warden/sessions/{id}/credentials",
            Warden,
            warden::credentials
        ),
        r!(
            post,
            "POST",
            "/api/v1/warden/sessions/{id}/events",
            Warden,
            warden::events
        ),
        r!(
            post,
            "POST",
            "/api/v1/warden/sessions/{id}/recovery",
            Warden,
            warden::recovery
        ),
        r!(
            post,
            "POST",
            "/api/v1/warden/sessions/{id}/finish",
            Warden,
            warden::finish
        ),
        // Wardens, their playbooks and their sessions, for administrators; sessions are read by
        // whoever may read the incident's sensor.
        r!(
            get,
            "GET",
            "/api/v1/wardens",
            Global(Administer),
            wardens::list
        ),
        r!(
            post,
            "POST",
            "/api/v1/wardens",
            Global(Administer),
            wardens::create
        ),
        r!(
            patch,
            "PATCH",
            "/api/v1/wardens/{id}",
            Global(Administer),
            wardens::update
        ),
        r!(
            delete,
            "DELETE",
            "/api/v1/wardens/{id}",
            Global(Administer),
            wardens::delete
        ),
        r!(
            post,
            "POST",
            "/api/v1/wardens/{id}/token",
            Global(Administer),
            wardens::rotate_token
        ),
        r!(
            get,
            "GET",
            "/api/v1/settings/warden",
            Global(Administer),
            wardens::get_switch
        ),
        r!(
            put,
            "PUT",
            "/api/v1/settings/warden",
            Global(Administer),
            wardens::put_switch
        ),
        r!(
            get,
            "GET",
            "/api/v1/playbooks",
            Global(Administer),
            wardens::list_playbooks
        ),
        r!(
            post,
            "POST",
            "/api/v1/playbooks",
            Global(Administer),
            wardens::create_playbook
        ),
        r!(
            get,
            "GET",
            "/api/v1/playbooks/{id}",
            Global(Administer),
            wardens::get_playbook
        ),
        r!(
            put,
            "PUT",
            "/api/v1/playbooks/{id}",
            Global(Administer),
            wardens::update_playbook
        ),
        r!(
            delete,
            "DELETE",
            "/api/v1/playbooks/{id}",
            Global(Administer),
            wardens::delete_playbook
        ),
        r!(
            get,
            "GET",
            "/api/v1/maintenance-sessions",
            Listing,
            wardens::list_sessions
        ),
        r!(
            get,
            "GET",
            "/api/v1/maintenance-sessions/{id}",
            On(Read, Locate::MaintenanceSession),
            wardens::get_session
        ),
        r!(
            post,
            "POST",
            "/api/v1/maintenance-sessions/{id}/approve",
            Global(Administer),
            wardens::approve
        ),
        r!(
            post,
            "POST",
            "/api/v1/maintenance-sessions/{id}/reject",
            Global(Administer),
            wardens::reject
        ),
        r!(
            post,
            "POST",
            "/api/v1/maintenance-sessions/{id}/cancel",
            Global(Administer),
            wardens::cancel
        ),
        // Settings and system.
        r!(get, "GET", "/api/v1/settings", Global(Read), settings::get),
        r!(
            patch,
            "PATCH",
            "/api/v1/settings",
            Global(Administer),
            settings::update
        ),
        r!(
            get,
            "GET",
            "/api/v1/system/status",
            Global(Read),
            system::status
        ),
        r!(get, "GET", "/api/v1/events", Listing, events::events),
        // Discovery.
        r!(
            get,
            "GET",
            "/api/v1/discovery/jobs",
            Listing,
            discovery::list
        ),
        r!(
            post,
            "POST",
            "/api/v1/discovery/jobs",
            Body(Configure),
            discovery::create
        ),
        r!(
            get,
            "GET",
            "/api/v1/discovery/jobs/{id}",
            On(Read, Locate::DiscoveryJob),
            discovery::get
        ),
        r!(
            post,
            "POST",
            "/api/v1/discovery/jobs/{id}/cancel",
            On(Configure, Locate::DiscoveryJob),
            discovery::cancel
        ),
        r!(
            post,
            "POST",
            "/api/v1/discovery/jobs/{id}/apply",
            On(Configure, Locate::DiscoveryJob),
            discovery::apply
        ),
        r!(
            get,
            "GET",
            "/api/v1/discovery/jobs/{id}/preview",
            On(Read, Locate::DiscoveryJob),
            discovery::preview
        ),
        // Topology scans.
        r!(
            get,
            "GET",
            "/api/v1/topology/scans",
            Listing,
            topology::list
        ),
        r!(
            post,
            "POST",
            "/api/v1/topology/scans",
            Body(Configure),
            topology::create
        ),
        r!(
            get,
            "GET",
            "/api/v1/topology/scans/{id}",
            On(Read, Locate::TopologyScan),
            topology::get
        ),
        r!(
            post,
            "POST",
            "/api/v1/topology/scans/{id}/accept",
            On(Configure, Locate::TopologyScan),
            topology::accept
        ),
        r!(
            delete,
            "DELETE",
            "/api/v1/sensors/{id}/state",
            On(Configure, Locate::Sensor),
            controls::clear_state
        ),
        r!(
            get,
            "GET",
            "/api/v1/sensors/{id}/availability",
            On(Read, Locate::Sensor),
            metrics::availability
        ),
        // Push sensors: the public ingest endpoint (its secret is the last path segment), and
        // issuing the sensor's token.
        r!(get, "GET", "/api/v1/push/{token}", Public, push::ingest_get),
        r!(
            post,
            "POST",
            "/api/v1/push/{token}",
            Public,
            push::ingest_post
        ),
        r!(
            get,
            "GET",
            "/api/v1/sensors/{id}/push-token",
            On(Read, Locate::Sensor),
            push::token_status
        ),
        r!(
            post,
            "POST",
            "/api/v1/sensors/{id}/push-token",
            On(Configure, Locate::Sensor),
            push::issue_token
        ),
        r!(get, "GET", "/api/v1/tokens", Session, tokens::list),
        r!(post, "POST", "/api/v1/tokens", Session, tokens::create),
        r!(
            delete,
            "DELETE",
            "/api/v1/tokens/{id}",
            Session,
            tokens::revoke
        ),
        r!(
            get,
            "GET",
            "/api/v1/schedules",
            Session,
            calendars::list_schedules
        ),
        r!(
            post,
            "POST",
            "/api/v1/schedules",
            Global(Administer),
            calendars::create_schedule
        ),
        r!(
            get,
            "GET",
            "/api/v1/schedules/{id}",
            Session,
            calendars::get_schedule
        ),
        r!(
            patch,
            "PATCH",
            "/api/v1/schedules/{id}",
            Global(Administer),
            calendars::update_schedule
        ),
        r!(
            delete,
            "DELETE",
            "/api/v1/schedules/{id}",
            Global(Administer),
            calendars::delete_schedule
        ),
        r!(
            get,
            "GET",
            "/api/v1/time-zones",
            Session,
            calendars::time_zones
        ),
        r!(
            get,
            "GET",
            "/api/v1/maintenance-windows",
            Listing,
            calendars::list_windows
        ),
        r!(
            post,
            "POST",
            "/api/v1/maintenance-windows",
            Body(Configure),
            calendars::create_window
        ),
        r!(
            get,
            "GET",
            "/api/v1/maintenance-windows/{id}",
            On(Read, Locate::Window),
            calendars::get_window
        ),
        r!(
            patch,
            "PATCH",
            "/api/v1/maintenance-windows/{id}",
            On(Configure, Locate::Window),
            calendars::update_window
        ),
        r!(
            delete,
            "DELETE",
            "/api/v1/maintenance-windows/{id}",
            On(Configure, Locate::Window),
            calendars::delete_window
        ),
        r!(
            post,
            "POST",
            "/api/v1/maintenance-windows/{id}/end",
            On(Control, Locate::Window),
            calendars::end_window
        ),
        r!(
            post,
            "POST",
            "/api/v1/maintenance-windows/{id}/extend",
            On(Control, Locate::Window),
            calendars::extend_window
        ),
        // The API description itself.
        r!(
            get,
            "GET",
            "/api/v1/openapi.json",
            Public,
            openapi::document
        ),
        // Remote probes.
        r!(get, "GET", "/api/v1/probes", Listing, probes::list),
        r!(
            post,
            "POST",
            "/api/v1/probes",
            Global(Administer),
            probes::create
        ),
        r!(
            post,
            "POST",
            "/api/v1/probes/{id}/pairing-token",
            Global(Administer),
            probes::pairing_token
        ),
        r!(
            post,
            "POST",
            "/api/v1/probes/{id}/revoke",
            Global(Administer),
            probes::revoke
        ),
        r!(
            put,
            "PUT",
            "/api/v1/probes/{id}/auto-update",
            Global(Administer),
            probes::auto_update
        ),
        r!(
            delete,
            "DELETE",
            "/api/v1/probes/{id}",
            Global(Administer),
            probes::delete
        ),
        // Access control and single sign-on.
        r!(
            get,
            "GET",
            "/api/v1/auth/providers",
            Public,
            oidc::providers
        ),
        r!(get, "GET", "/api/v1/auth/oidc/start", Public, oidc::start),
        r!(
            get,
            "GET",
            "/api/v1/auth/oidc/callback",
            Public,
            oidc::callback
        ),
        r!(
            get,
            "GET",
            "/api/v1/settings/oidc",
            Global(Administer),
            oidc::get_config
        ),
        r!(
            put,
            "PUT",
            "/api/v1/settings/oidc",
            Global(Administer),
            oidc::put_config
        ),
        r!(
            get,
            "GET",
            "/api/v1/nodes/{kind}/{id}/access",
            On(Manage, Locate::Node),
            access::node_access
        ),
        r!(
            get,
            "GET",
            "/api/v1/access/users",
            Listing,
            access::directory
        ),
        r!(
            post,
            "POST",
            "/api/v1/grants",
            Body(Manage),
            access::create_grant
        ),
        r!(
            delete,
            "DELETE",
            "/api/v1/grants/{id}",
            Body(Manage),
            access::delete_grant
        ),
        r!(
            get,
            "GET",
            "/api/v1/users/{id}/grants",
            Global(Administer),
            access::user_grants
        ),
        // Export and import of the tree as files. The body of an import is the files, so its
        // limit is far above the 1 MiB of ordinary JSON.
        r!(
            get,
            "GET",
            "/api/v1/config/export",
            Global(Administer),
            config_files::export
        ),
        (
            RouteSpec {
                method: "POST",
                path: "/api/v1/config/import/plan",
                need: Global(Administer),
            },
            post(config_files::plan).layer(DefaultBodyLimit::max(config_files::MAX_IMPORT_BODY)),
        ),
        (
            RouteSpec {
                method: "POST",
                path: "/api/v1/config/import/apply",
                need: Global(Administer),
            },
            post(config_files::apply).layer(DefaultBodyLimit::max(config_files::MAX_IMPORT_BODY)),
        ),
    ]
}

/// Content Security Policy for everything served. No external origins: the UI, its fonts and
/// the API docs page are all same-origin. Inline styles are allowed because the UI framework
/// sets style attributes; inline scripts are not.
pub const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
     img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; \
     base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

async fn security_headers(req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let api = path == "/api" || path.starts_with("/api/");
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    if api && !h.contains_key(header::CACHE_CONTROL) {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}

async fn api_not_found() -> Response {
    crate::error::ApiError::not_found("there is no such API endpoint").into_response()
}

/// axum answers an unsupported method on a known path with an empty 405; give it the JSON
/// error body like every other API error.
async fn json_method_not_allowed(req: Request, next: Next) -> Response {
    let resp = next.run(req).await;
    if resp.status() == StatusCode::METHOD_NOT_ALLOWED
        && !resp
            .headers()
            .get(header::CONTENT_TYPE)
            .is_some_and(|v| v.as_bytes().starts_with(b"application/json"))
    {
        let allow = resp.headers().get(header::ALLOW).cloned();
        let mut out = crate::error::ApiError::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
            "this endpoint does not support that method",
        )
        .into_response();
        if let Some(a) = allow {
            out.headers_mut().insert(header::ALLOW, a);
        }
        return out;
    }
    resp
}

/// The whole application: API, health checks, docs and the embedded UI.
pub fn build_router(state: AppState) -> Router {
    let mut by_path: BTreeMap<&'static str, MethodRouter<AppState>> = BTreeMap::new();
    for (spec, handler) in routes() {
        let need = spec.need;
        let guarded = handler.route_layer(from_fn_with_state(
            state.clone(),
            move |st: axum::extract::State<AppState>, req: Request, next: Next| {
                guard(need, st, req, next)
            },
        ));
        let merged = match by_path.remove(spec.path) {
            Some(existing) => existing.merge(guarded),
            None => guarded,
        };
        by_path.insert(spec.path, merged);
    }
    let mut api = Router::new();
    let mut health = Router::new();
    for (path, mr) in by_path {
        if path.starts_with("/api/") {
            api = api.route(path, mr);
        } else {
            health = health.route(path, mr);
        }
    }
    let api = api
        .route("/api/docs", get(openapi::docs_page))
        .route("/api/docs/", get(openapi::docs_page))
        .route("/api/docs/docs.js", get(openapi::docs_script))
        .route("/api/{*rest}", axum::routing::any(api_not_found))
        .route("/api", axum::routing::any(api_not_found))
        .layer(from_fn(json_method_not_allowed))
        .layer(from_fn_with_state(state.clone(), context_middleware));
    Router::new()
        .merge(api)
        .merge(health)
        .fallback(spa::serve)
        .layer(from_fn(security_headers))
        .layer(from_fn(crate::telemetry::http::middleware))
        .with_state(state)
}

/// Every route in the table, for the OpenAPI checks: `(method, path)`.
pub fn route_keys() -> Vec<(Method, &'static str)> {
    routes()
        .into_iter()
        .filter_map(|(s, _)| s.method.parse::<Method>().ok().map(|m| (m, s.path)))
        .collect()
}
