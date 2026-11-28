use crate::common::{App, R};
use axum::http::{StatusCode, header};
use probeward_server::spa::{Asset, AssetSource};
use std::borrow::Cow;
use std::sync::Arc;

struct Fake;

impl AssetSource for Fake {
    fn get(&self, path: &str) -> Option<Asset> {
        let (data, mime): (&'static [u8], &str) = match path {
            "index.html" => (b"<!doctype html><title>ui</title>", "text/html"),
            "assets/app-1a2b.js" => (b"console.log(1)", "text/javascript"),
            "favicon.svg" => (b"<svg/>", "image/svg+xml"),
            _ => return None,
        };
        Some(Asset {
            data: Cow::Borrowed(data),
            mime: mime.to_owned(),
        })
    }
}

fn header_of(r: &crate::common::Resp, h: header::HeaderName) -> &str {
    r.headers
        .get(h)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
}

#[tokio::test]
async fn without_a_ui_build_the_built_in_page_is_served() -> R {
    let app = App::new().await;
    let mut c = app.client();
    for path in ["/", "/index.html", "/sensors/123", "/settings/users"] {
        let r = c.get(path).await;
        assert_eq!(r.status, StatusCode::OK, "{path}");
        assert!(header_of(&r, header::CONTENT_TYPE).starts_with("text/html"));
        assert!(
            r.text.contains("does not include the web interface"),
            "{path}"
        );
    }
    let r = c.get("/missing.js").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    Ok(())
}

#[tokio::test]
async fn the_ui_is_served_with_history_fallback_and_cache_headers() -> R {
    let app = App::with(|s| s.with_assets(Arc::new(Fake))).await;
    let mut c = app.client();
    let r = c.get("/").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.text, "<!doctype html><title>ui</title>");
    assert_eq!(header_of(&r, header::CACHE_CONTROL), "no-cache");
    let r = c.get("/devices/abc/edit").await;
    assert_eq!(r.text, "<!doctype html><title>ui</title>");
    let r = c.get("/assets/app-1a2b.js").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(header_of(&r, header::CONTENT_TYPE), "text/javascript");
    assert!(header_of(&r, header::CACHE_CONTROL).contains("immutable"));
    let r = c.get("/favicon.svg").await;
    assert_eq!(header_of(&r, header::CACHE_CONTROL), "no-cache");
    let r = c.get("/assets/gone-9.js").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = c.get("/assets/../index.html").await;
    assert_ne!(r.text, "console.log(1)");
    Ok(())
}

#[tokio::test]
async fn unknown_api_paths_answer_json_not_the_ui() -> R {
    let app = App::with(|s| s.with_assets(Arc::new(Fake))).await;
    let mut c = app.client();
    for path in [
        "/api",
        "/api/v1",
        "/api/v1/nope",
        "/api/v2/tree",
        "/api/v1/tree/extra",
    ] {
        let r = c.get(path).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(r.code(), "not_found", "{path}: {}", r.text);
        assert_eq!(header_of(&r, header::CACHE_CONTROL), "no-store", "{path}");
    }
    let r = c.get("/api/docs").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.text.contains("docs.js"));
    let r = c.get("/api/docs/docs.js").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(header_of(&r, header::CONTENT_TYPE).contains("javascript"));
    let r = c.get("/api/v1/openapi.json").await;
    assert_eq!(r.json["openapi"], "3.1.0");
    Ok(())
}
