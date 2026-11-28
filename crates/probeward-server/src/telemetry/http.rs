//! The HTTP server span and request metric.
//!
//! Only the route template is ever recorded (`/api/v1/push/{token}`), never the path or the
//! query, so a token in a URL cannot reach a collector. A request that matched no route (the
//! UI's static files, a stray address) is counted without a route and gets no span.

use axum::extract::{MatchedPath, Request};
use axum::middleware::Next;
use axum::response::Response;
use std::time::Instant;
use tracing::Instrument;
use tracing::field::Empty;

fn method_label(m: &axum::http::Method) -> &'static str {
    match m.as_str() {
        "GET" => "GET",
        "POST" => "POST",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        "HEAD" => "HEAD",
        "OPTIONS" => "OPTIONS",
        // The specification's name for a method that is not one of the standard ones.
        _ => "_OTHER",
    }
}

pub async fn middleware(req: Request, next: Next) -> Response {
    if !super::active() {
        return next.run(req).await;
    }
    let started = Instant::now();
    let method = method_label(req.method());
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|m| m.as_str().to_owned());
    let span = match &route {
        Some(route) => {
            let traceparent = req
                .headers()
                .get("traceparent")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            crate::otel_span!(
                "http.server",
                otel.name = %format!("{method} {route}"),
                otel.kind = "server",
                otel.error = Empty,
                traceparent = %traceparent,
                http.request.method = method,
                http.route = %route,
                http.response.status_code = Empty,
            )
        }
        None => tracing::Span::none(),
    };
    let response = next.run(req).instrument(span.clone()).await;
    let status = response.status();
    span.record("http.response.status_code", i64::from(status.as_u16()));
    if status.is_server_error() {
        span.record("otel.error", format!("HTTP {}", status.as_u16()).as_str());
    }
    drop(span);
    super::http_request(
        method,
        route.as_deref(),
        status.as_u16(),
        started.elapsed().as_secs_f64(),
    );
    response
}
