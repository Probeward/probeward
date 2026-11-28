//! Serving the web UI.
//!
//! The Vue build in `ui/dist` is embedded at compile time when it exists; the crate builds
//! without it. Paths that match a file are served with its content type; Vite's hashed files
//! under `assets/` are cached for a year, everything else (notably `index.html`) is revalidated
//! on every load so a new release is picked up at once. Any other path that does not look like
//! a file gets `index.html`, so client-side routes survive a reload. Without a UI build, a small
//! built-in page says so and points to the API.

use crate::state::AppState;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use std::borrow::Cow;

/// One static file.
#[derive(Clone, Debug)]
pub struct Asset {
    pub data: Cow<'static, [u8]>,
    pub mime: String,
}

/// Where UI files come from. Tests use an in-memory source.
pub trait AssetSource: Send + Sync + 'static {
    /// `path` is relative, without a leading slash (`index.html`, `assets/app-1a2b.js`).
    fn get(&self, path: &str) -> Option<Asset>;
}

#[derive(rust_embed::RustEmbed)]
#[folder = "../../ui/dist/"]
#[allow_missing = true]
struct UiDist;

/// The UI build embedded in the binary, if there was one at compile time.
#[derive(Clone, Copy, Debug, Default)]
pub struct EmbeddedAssets;

impl AssetSource for EmbeddedAssets {
    fn get(&self, path: &str) -> Option<Asset> {
        let f = <UiDist as rust_embed::RustEmbed>::get(path)?;
        Some(Asset {
            mime: f.metadata.mimetype().to_owned(),
            data: f.data,
        })
    }
}

/// A source with no files: always the built-in page.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoAssets;

impl AssetSource for NoAssets {
    fn get(&self, _: &str) -> Option<Asset> {
        None
    }
}

const IMMUTABLE: &str = "public, max-age=31536000, immutable";
const REVALIDATE: &str = "no-cache";

const BUILT_IN_PAGE: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Probeward</title>
<style>
body { font-family: system-ui, sans-serif; max-width: 40rem; margin: 4rem auto; padding: 0 1rem; color: #222; background: #fff; }
code { background: #f2f2f2; padding: 0 .25rem; }
@media (prefers-color-scheme: dark) { body { color: #ddd; background: #161616; } code { background: #2a2a2a; } }
</style>
</head>
<body>
<h1>Probeward</h1>
<p>The server is running, but this build does not include the web interface.</p>
<p>Build the UI into <code>ui/dist</code> and rebuild the server to embed it. The API is available
under <code>/api/v1</code>; its description is at <a href="/api/v1/openapi.json"><code>/api/v1/openapi.json</code></a>
and readable at <a href="/api/docs"><code>/api/docs</code></a>.</p>
</body>
</html>
"#;

fn respond(asset: Asset, cache: &'static str) -> Response {
    let mut resp = (StatusCode::OK, asset.data.into_owned()).into_response();
    let h = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&asset.mime) {
        h.insert(header::CONTENT_TYPE, v);
    }
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    resp
}

fn index(state: &AppState) -> Response {
    match state.assets.get("index.html") {
        Some(a) => respond(a, REVALIDATE),
        None => {
            let mut resp = (StatusCode::OK, BUILT_IN_PAGE).into_response();
            let h = resp.headers_mut();
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static(REVALIDATE));
            resp
        }
    }
}

/// The fallback for every path outside `/api`.
pub async fn serve(State(state): State<AppState>, uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path.is_empty() || path == "index.html" {
        return index(&state);
    }
    if path.split('/').any(|seg| seg == "..") {
        return StatusCode::NOT_FOUND.into_response();
    }
    if let Some(asset) = state.assets.get(path) {
        let cache = if path.starts_with("assets/") {
            IMMUTABLE
        } else {
            REVALIDATE
        };
        return respond(asset, cache);
    }
    let last = path.rsplit('/').next().unwrap_or(path);
    if last.contains('.') {
        // A missing file, not a client-side route.
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    index(&state)
}
