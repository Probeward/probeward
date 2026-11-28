//! The OpenAPI document is the UI's contract: it must be well-formed 3.1, describe exactly the
//! routes the server answers, and every response the server sends must match the schema the
//! document gives for that status.

use crate::common::{App, Client, R, Resp, fixture};
use axum::http::{Method, StatusCode};
use probeward_server::routes::route_keys;
use serde_json::{Value, json};
use std::collections::BTreeSet;

const METHODS: [&str; 5] = ["get", "post", "put", "patch", "delete"];

fn doc() -> Value {
    serde_json::to_value(probeward_server::openapi::spec()).unwrap_or_default()
}

/// Every `$ref` in `v`, for the resolution check.
fn refs(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(o) => {
            for (k, x) in o {
                if k == "$ref" {
                    if let Some(s) = x.as_str() {
                        out.push(s.to_owned());
                    }
                } else {
                    refs(x, out);
                }
            }
        }
        Value::Array(a) => a.iter().for_each(|x| refs(x, out)),
        _ => {}
    }
}

#[tokio::test]
async fn the_document_is_well_formed_openapi_3_1() -> R {
    let d = doc();
    assert_eq!(d["openapi"], "3.1.0");
    assert!(d["info"]["title"].is_string());
    assert!(d["info"]["version"].is_string());
    assert!(d["components"]["securitySchemes"]["session"].is_object());
    assert!(d["components"]["securitySchemes"]["csrf"].is_object());

    let mut all = Vec::new();
    refs(&d, &mut all);
    assert!(!all.is_empty());
    for r in &all {
        let ptr = r.strip_prefix('#').unwrap_or("not local");
        assert!(d.pointer(ptr).is_some(), "unresolved $ref {r}");
    }
    for (name, schema) in d["components"]["schemas"].as_object().into_iter().flatten() {
        assert!(
            jsonschema::meta::is_valid(schema),
            "component schema {name} is not valid JSON Schema 2020-12"
        );
    }
    let mut op_ids = BTreeSet::new();
    for (path, item) in d["paths"].as_object().into_iter().flatten() {
        let params: BTreeSet<&str> = path
            .split('/')
            .filter_map(|s| s.strip_prefix('{').and_then(|s| s.strip_suffix('}')))
            .collect();
        for m in METHODS {
            let Some(op) = item.get(m) else { continue };
            let id = op["operationId"].as_str().unwrap_or_default();
            assert!(!id.is_empty(), "{m} {path} has no operationId");
            assert!(op_ids.insert(id.to_owned()), "duplicate operationId {id}");
            assert!(
                op["responses"].as_object().is_some_and(|r| !r.is_empty()),
                "{m} {path} has no responses"
            );
            assert!(
                op["x-probeward-access"].is_string(),
                "{m} {path} has no access"
            );
            let declared: BTreeSet<&str> = op["parameters"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|p| p["in"] == "path")
                .filter_map(|p| p["name"].as_str())
                .collect();
            assert_eq!(declared, params, "{m} {path}: path parameters");
            for (status, resp) in op["responses"].as_object().into_iter().flatten() {
                assert!(
                    resp["description"].is_string(),
                    "{m} {path} {status}: no description"
                );
            }
        }
    }
    Ok(())
}

/// Every place in `v` that is `type: object` with neither `properties` nor
/// `additionalProperties`. Code generators read such a schema as "an object with no members"
/// (`Record<string, never>` in TypeScript), so the UI could not use the value without a cast.
fn bare_objects(v: &Value, at: &str, out: &mut Vec<String>) {
    match v {
        Value::Object(o) => {
            let is_object = match o.get("type") {
                Some(Value::String(t)) => t == "object",
                Some(Value::Array(ts)) => ts.iter().any(|t| t == "object"),
                _ => false,
            };
            if is_object && !o.contains_key("properties") && !o.contains_key("additionalProperties")
            {
                out.push(at.to_owned());
            }
            for (k, x) in o {
                bare_objects(x, &format!("{at}/{k}"), out);
            }
        }
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                bare_objects(x, &format!("{at}/{i}"), out);
            }
        }
        _ => {}
    }
}

#[test]
fn free_form_objects_say_they_take_any_member() {
    let mut found = Vec::new();
    bare_objects(&doc(), "", &mut found);
    assert!(found.is_empty(), "objects without members: {found:#?}");
}

/// A handler that reads a JSON body must say so in its `#[utoipa::path]`, or clients
/// generated from the document cannot send one. Read from the source, since the attribute
/// and the extractor are only side by side there.
#[test]
fn every_handler_with_a_json_body_documents_it() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/api");
    let mut missing = Vec::new();
    let mut checked = 0;
    for entry in std::fs::read_dir(&dir).expect("src/api") {
        let path = entry.expect("entry").path();
        let src = std::fs::read_to_string(&path).expect("source");
        for chunk in src.split("#[utoipa::path(").skip(1) {
            let attr_end = chunk.find(")]\npub async fn").unwrap_or(0);
            let (attr, rest) = chunk.split_at(attr_end);
            let sig_end = rest.find('{').unwrap_or(rest.len());
            let sig = &rest[..sig_end];
            let name = sig
                .split("pub async fn ")
                .nth(1)
                .and_then(|s| s.split('(').next())
                .unwrap_or("?");
            checked += 1;
            if sig.contains("Json(") && !attr.contains("request_body") {
                missing.push(format!("{}::{name}", path.display()));
            }
        }
    }
    assert!(checked > 50, "only {checked} handlers found");
    assert!(missing.is_empty(), "no request_body: {missing:?}");
}

#[tokio::test]
async fn routes_and_document_match_both_ways() -> R {
    let d = doc();
    let mut documented = BTreeSet::new();
    for (path, item) in d["paths"].as_object().into_iter().flatten() {
        for m in METHODS {
            if item.get(m).is_some() {
                documented.insert((m.to_uppercase(), path.clone()));
            }
        }
    }
    let served: BTreeSet<(String, String)> = route_keys()
        .into_iter()
        .map(|(m, p)| (m.to_string(), p.to_owned()))
        .collect();
    let undocumented: Vec<_> = served.difference(&documented).collect();
    let unserved: Vec<_> = documented.difference(&served).collect();
    assert!(
        undocumented.is_empty(),
        "served but not documented: {undocumented:?}"
    );
    assert!(
        unserved.is_empty(),
        "documented but not served: {unserved:?}"
    );

    // And the served document is the same as the built one.
    let app = App::new().await;
    let r = app.client().get("/api/v1/openapi.json").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json, d);
    Ok(())
}

/// Validates live responses against the document.
struct Contract {
    doc: Value,
    checked: usize,
}

impl Contract {
    fn check(&mut self, method: &Method, template: &str, r: &Resp) {
        let m = method.as_str().to_lowercase();
        let op = &self.doc["paths"][template][&m];
        assert!(op.is_object(), "{method} {template} is not documented");
        let status = r.status.as_u16().to_string();
        let resp = &op["responses"][&status];
        assert!(
            resp.is_object(),
            "{method} {template} answered {status}, which the document does not list: {}",
            r.text
        );
        let Some(content) = resp["content"].as_object() else {
            // Documented as having no body.
            assert!(
                r.text.is_empty(),
                "{method} {template} {status}: unexpected body"
            );
            return;
        };
        let Some(media) = content.get("application/json") else {
            return;
        };
        let schema = &media["schema"];
        let root = json!({
            "components": self.doc["components"],
            "allOf": [schema],
        });
        let v = match jsonschema::validator_for(&root) {
            Ok(v) => v,
            Err(e) => panic!("{method} {template} {status}: schema does not compile: {e}"),
        };
        let errors: Vec<String> = v
            .iter_errors(&r.json)
            .map(|e| format!("{} at {}", e, e.instance_path()))
            .collect();
        assert!(
            errors.is_empty(),
            "{method} {template} {status} does not match its schema: {errors:#?}\nbody: {}",
            r.text
        );
        self.checked += 1;
    }
}

async fn call(
    k: &mut Contract,
    c: &mut Client,
    method: Method,
    template: &str,
    path: &str,
    body: Option<Value>,
) -> Resp {
    let r = c.request(method.clone(), path, body).await;
    k.check(&method, template, &r);
    r
}

fn id(v: &Value) -> String {
    v["id"].as_str().unwrap_or_default().to_owned()
}

#[tokio::test]
async fn responses_match_their_documented_schemas() -> R {
    let app = App::new().await;
    let mut k = Contract {
        doc: doc(),
        checked: 0,
    };
    use Method as M;
    let mut anon = app.client();
    call(
        &mut k,
        &mut anon,
        M::GET,
        "/api/v1/setup",
        "/api/v1/setup",
        None,
    )
    .await;
    call(
        &mut k,
        &mut anon,
        M::GET,
        "/api/v1/auth/session",
        "/api/v1/auth/session",
        None,
    )
    .await;
    call(
        &mut k,
        &mut anon,
        M::GET,
        "/api/v1/tree",
        "/api/v1/tree",
        None,
    )
    .await;
    call(&mut k, &mut anon, M::GET, "/healthz", "/healthz", None).await;
    call(&mut k, &mut anon, M::GET, "/readyz", "/readyz", None).await;
    call(
        &mut k,
        &mut anon,
        M::POST,
        "/api/v1/setup",
        "/api/v1/setup",
        Some(json!({"username": "a", "password": "x"})),
    )
    .await;
    let mut a = app.client();
    call(
        &mut k,
        &mut a,
        M::POST,
        "/api/v1/setup",
        "/api/v1/setup",
        Some(json!({"username": "admin", "password": crate::common::ADMIN_PASSWORD})),
    )
    .await;
    call(
        &mut k,
        &mut a,
        M::GET,
        "/api/v1/auth/session",
        "/api/v1/auth/session",
        None,
    )
    .await;
    let f = fixture(&app, &mut a).await;
    let probe = app.local_probe().await;
    let probe_id = probe["id"].as_str().unwrap_or_default().to_owned();

    let gets: Vec<(&str, String)> = vec![
        ("/api/v1/tree", "/api/v1/tree".into()),
        ("/api/v1/users", "/api/v1/users".into()),
        ("/api/v1/sensor-kinds", "/api/v1/sensor-kinds".into()),
        (
            "/api/v1/sensor-kinds/{kind}",
            "/api/v1/sensor-kinds/snmp_interface".into(),
        ),
        (
            "/api/v1/sensor-kinds/{kind}",
            "/api/v1/sensor-kinds/nope".into(),
        ),
        ("/api/v1/probes/{id}", format!("/api/v1/probes/{probe_id}")),
        ("/api/v1/groups/{id}", format!("/api/v1/groups/{}", f.group)),
        (
            "/api/v1/devices/{id}",
            format!("/api/v1/devices/{}", f.device),
        ),
        (
            "/api/v1/sensors/{id}",
            format!("/api/v1/sensors/{}", f.ping),
        ),
        (
            "/api/v1/sensors/{id}",
            format!("/api/v1/sensors/{}", uuid::Uuid::now_v7()),
        ),
        (
            "/api/v1/nodes/{kind}/{id}/delete-preview",
            format!("/api/v1/nodes/device/{}/delete-preview", f.device),
        ),
        (
            "/api/v1/sensors/{id}/series",
            format!("/api/v1/sensors/{}/series", f.ping),
        ),
        (
            "/api/v1/sensors/{id}/scans",
            format!("/api/v1/sensors/{}/scans", f.ping),
        ),
        (
            "/api/v1/sensors/{id}/scans/latest",
            format!("/api/v1/sensors/{}/scans/latest", f.ping),
        ),
        ("/api/v1/incidents", "/api/v1/incidents".into()),
        ("/api/v1/incidents", "/api/v1/incidents?state=bogus".into()),
        (
            "/api/v1/deliveries/attention",
            "/api/v1/deliveries/attention".into(),
        ),
        ("/api/v1/timeline", "/api/v1/timeline".into()),
        ("/api/v1/audit", "/api/v1/audit?limit=5".into()),
        ("/api/v1/credentials", "/api/v1/credentials".into()),
        ("/api/v1/destinations", "/api/v1/destinations".into()),
        ("/api/v1/settings", "/api/v1/settings".into()),
        ("/api/v1/system/status", "/api/v1/system/status".into()),
        ("/api/v1/discovery/jobs", "/api/v1/discovery/jobs".into()),
    ];
    for (tpl, path) in &gets {
        call(&mut k, &mut a, M::GET, tpl, path, None).await;
    }

    // Writes, with their success and error bodies.
    let r = call(
        &mut k,
        &mut a,
        M::POST,
        "/api/v1/users",
        "/api/v1/users",
        Some(json!({"username": "olga", "password": crate::common::USER_PASSWORD, "role": "operator"})),
    )
    .await;
    call(
        &mut k,
        &mut a,
        M::GET,
        "/api/v1/users/{id}",
        &format!("/api/v1/users/{}", id(&r.json)),
        None,
    )
    .await;
    call(
        &mut k,
        &mut a,
        M::POST,
        "/api/v1/devices",
        "/api/v1/devices",
        Some(json!({"parent": probe, "name": "", "address": "x"})),
    )
    .await;
    let g = a.get(&format!("/api/v1/groups/{}", f.group)).await;
    let v = g.json["group"]["version"].clone();
    call(
        &mut k,
        &mut a,
        M::PATCH,
        "/api/v1/nodes/{kind}/{id}/settings",
        &format!("/api/v1/nodes/group/{}/settings", f.group),
        Some(json!({"version": v, "settings": {"interval_secs": 90, "notify": []}})),
    )
    .await;
    call(
        &mut k,
        &mut a,
        M::PATCH,
        "/api/v1/nodes/{kind}/{id}/settings",
        &format!("/api/v1/nodes/group/{}/settings", f.group),
        Some(json!({"version": v, "settings": {"interval_secs": 60}})),
    )
    .await;
    let d = a.get(&format!("/api/v1/devices/{}", f.device)).await;
    call(
        &mut k,
        &mut a,
        M::POST,
        "/api/v1/nodes/{kind}/{id}/pause",
        &format!("/api/v1/nodes/device/{}/pause", f.device),
        Some(json!({"version": d.json["device"]["version"], "duration_minutes": 30})),
    )
    .await;
    call(
        &mut k,
        &mut a,
        M::GET,
        "/api/v1/sensors/{id}",
        &format!("/api/v1/sensors/{}", f.port),
        None,
    )
    .await;
    call(&mut k, &mut a, M::GET, "/api/v1/tree", "/api/v1/tree", None).await;
    let dep = call(
        &mut k,
        &mut a,
        M::POST,
        "/api/v1/dependencies",
        "/api/v1/dependencies",
        Some(json!({"dependent": {"type": "sensor", "id": f.port}, "health_check": f.ping})),
    )
    .await;
    call(
        &mut k,
        &mut a,
        M::POST,
        "/api/v1/dependencies",
        "/api/v1/dependencies",
        Some(json!({"dependent": {"type": "sensor", "id": f.ping}, "health_check": f.port})),
    )
    .await;
    call(
        &mut k,
        &mut a,
        M::GET,
        "/api/v1/sensors/{id}",
        &format!("/api/v1/sensors/{}", f.port),
        None,
    )
    .await;
    call(
        &mut k,
        &mut a,
        M::DELETE,
        "/api/v1/dependencies/{id}",
        &format!("/api/v1/dependencies/{}", id(&dep.json)),
        None,
    )
    .await;
    let cr = call(
        &mut k,
        &mut a,
        M::POST,
        "/api/v1/credentials",
        "/api/v1/credentials",
        Some(json!({"name": "smtp", "credential": {"kind": "smtp", "username": "u", "password": "p"}})),
    )
    .await;
    call(
        &mut k,
        &mut a,
        M::GET,
        "/api/v1/credentials/{id}/usage",
        &format!("/api/v1/credentials/{}/usage", id(&cr.json)),
        None,
    )
    .await;
    let de = call(
        &mut k,
        &mut a,
        M::POST,
        "/api/v1/destinations",
        "/api/v1/destinations",
        Some(json!({"name": "mail", "kind": "email", "config": {"to": ["ops@example.org"]}, "credential_id": id(&cr.json)})),
    )
    .await;
    call(
        &mut k,
        &mut a,
        M::GET,
        "/api/v1/destinations/{id}",
        &format!("/api/v1/destinations/{}", id(&de.json)),
        None,
    )
    .await;
    call(
        &mut k,
        &mut a,
        M::DELETE,
        "/api/v1/credentials/{id}",
        &format!("/api/v1/credentials/{}", id(&cr.json)),
        None,
    )
    .await;
    call(
        &mut k,
        &mut a,
        M::POST,
        "/api/v1/destinations/{id}/test",
        &format!("/api/v1/destinations/{}/test", id(&de.json)),
        None,
    )
    .await;
    call(
        &mut k,
        &mut a,
        M::PATCH,
        "/api/v1/settings",
        "/api/v1/settings",
        Some(json!({"smtp": {"host": "mail.example.org", "port": 587, "tls": "start_tls", "from": "probeward@example.org"}})),
    )
    .await;
    call(
        &mut k,
        &mut a,
        M::GET,
        "/api/v1/settings",
        "/api/v1/settings",
        None,
    )
    .await;
    let j = call(
        &mut k,
        &mut a,
        M::POST,
        "/api/v1/discovery/jobs",
        "/api/v1/discovery/jobs",
        Some(json!({"ranges": ["192.0.2.0/29"], "target_group_id": f.group})),
    )
    .await;
    call(
        &mut k,
        &mut a,
        M::GET,
        "/api/v1/discovery/jobs/{id}",
        &format!("/api/v1/discovery/jobs/{}", id(&j.json)),
        None,
    )
    .await;
    call(
        &mut k,
        &mut a,
        M::POST,
        "/api/v1/sensors/{id}/scan-now",
        &format!("/api/v1/sensors/{}/scan-now", f.ping),
        None,
    )
    .await;
    call(
        &mut k,
        &mut a,
        M::DELETE,
        "/api/v1/nodes/{kind}/{id}",
        &format!("/api/v1/nodes/sensor/{}?version=99", f.port),
        None,
    )
    .await;
    let r = call(
        &mut k,
        &mut a,
        M::GET,
        "/api/v1/timeline",
        "/api/v1/timeline",
        None,
    )
    .await;
    assert!(r.json["items"].as_array().is_some_and(|i| !i.is_empty()));
    let r = call(
        &mut k,
        &mut a,
        M::GET,
        "/api/v1/audit",
        "/api/v1/audit",
        None,
    )
    .await;
    assert!(r.json["items"].as_array().is_some_and(|i| i.len() > 5));
    let mut viewer = app.user(&mut a, "val", "viewer").await;
    call(
        &mut k,
        &mut viewer,
        M::GET,
        "/api/v1/audit",
        "/api/v1/audit",
        None,
    )
    .await;
    call(
        &mut k,
        &mut viewer,
        M::POST,
        "/api/v1/groups",
        "/api/v1/groups",
        Some(json!({"parent": probe, "name": "x"})),
    )
    .await;
    call(
        &mut k,
        &mut a,
        M::POST,
        "/api/v1/auth/logout",
        "/api/v1/auth/logout",
        None,
    )
    .await;
    assert!(k.checked > 50, "only {} responses checked", k.checked);
    Ok(())
}
