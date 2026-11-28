use crate::common::{App, R};
use crate::expect;
use axum::body::Body;
use axum::http::{StatusCode, header};
use http_body_util::BodyExt;
use probeward_server::events::{EventBus, ServerEvent};
use serde_json::{Value, json};
use std::time::Duration;

/// Reads SSE frames until one carries an event (keep-alive comments are skipped).
pub(crate) struct Events {
    pub(crate) body: Body,
    pub(crate) buf: String,
}

impl Events {
    pub(crate) fn new(body: Body) -> Events {
        Events {
            body,
            buf: String::new(),
        }
    }

    /// The next `(event, data)`, or `None` when the stream ended.
    pub(crate) async fn next(&mut self) -> Option<(String, Value)> {
        loop {
            if let Some(end) = self.buf.find("\n\n") {
                let block: String = self.buf.drain(..end + 2).collect();
                let mut name = String::new();
                let mut data = String::new();
                for line in block.lines() {
                    if let Some(v) = line.strip_prefix("event:") {
                        name = v.trim().to_owned();
                    } else if let Some(v) = line.strip_prefix("data:") {
                        data.push_str(v.trim());
                    }
                }
                if !name.is_empty() {
                    return Some((name, serde_json::from_str(&data).unwrap_or(Value::Null)));
                }
                continue;
            }
            let next = tokio::time::timeout(Duration::from_secs(10), self.body.frame()).await;
            // A timeout is a failure, not an end: only a finished body counts as `None`.
            let frame = match next {
                Ok(f) => f?.ok()?,
                Err(_) => panic!("no event or end of stream within 10 s"),
            };
            if let Ok(d) = frame.into_data() {
                self.buf.push_str(&String::from_utf8_lossy(&d));
            }
        }
    }
}

#[tokio::test]
async fn changes_are_pushed_to_connected_clients() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let viewer = app.user(&mut admin, "vee", "viewer").await;

    let anon = app.client().raw_get("/api/v1/events").await;
    assert_eq!(anon.status(), StatusCode::UNAUTHORIZED);

    let resp = viewer.raw_get("/api/v1/events").await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(header::CONTENT_TYPE)
            .map(|v| v.as_bytes()),
        Some(&b"text/event-stream"[..])
    );
    let mut ev = Events {
        body: resp.into_body(),
        buf: String::new(),
    };
    let probe = app.local_probe().await;
    let g = expect!(
        admin
            .post("/api/v1/groups", json!({"parent": probe, "name": "Live"}))
            .await,
        StatusCode::CREATED
    );
    let (name, data) = ev.next().await.ok_or("stream ended")?;
    assert_eq!(name, "tree_changed");
    assert_eq!(data["type"], "tree_changed");
    let tree = expect!(admin.get("/api/v1/tree").await, StatusCode::OK);
    assert_eq!(data["revision"], tree.json["revision"]);

    expect!(
        admin
            .patch("/api/v1/settings", json!({"raw_retention_days": 9}))
            .await,
        StatusCode::OK
    );
    let (name, _) = ev.next().await.ok_or("stream ended")?;
    assert_eq!(name, "settings_changed");

    // What the runtime publishes arrives the same way.
    let job = uuid::Uuid::now_v7();
    app.state.events.publish(ServerEvent::DiscoveryProgress {
        job_id: job,
        status: "running".into(),
        addresses_total: 4,
        addresses_scanned: 1,
        addresses_responded: 0,
    });
    let (name, data) = ev.next().await.ok_or("stream ended")?;
    assert_eq!(name, "discovery_progress");
    assert_eq!(data["job_id"], job.to_string());
    assert_eq!(
        expect!(admin.get("/api/v1/system/status").await, StatusCode::OK).json["event_subscribers"],
        1
    );
    drop(g);
    Ok(())
}

#[tokio::test]
async fn a_slow_client_is_told_to_resync() -> R {
    let app = App::with(|mut s| {
        s.events = EventBus::with_capacity(4);
        s
    })
    .await;
    let admin = app.admin().await;
    let resp = admin.raw_get("/api/v1/events").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let mut ev = Events {
        body: resp.into_body(),
        buf: String::new(),
    };
    for r in 0..20 {
        app.state
            .events
            .publish(ServerEvent::TreeChanged { revision: r });
    }
    let (name, data) = ev.next().await.ok_or("stream ended")?;
    assert_eq!(name, "resync");
    assert_eq!(data["missed"], 16);
    // Then it carries on with what is still buffered.
    let (name, data) = ev.next().await.ok_or("stream ended")?;
    assert_eq!(name, "tree_changed");
    assert_eq!(data["revision"], 16);
    Ok(())
}

#[tokio::test]
async fn the_stream_ends_when_the_session_does() -> R {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let resp = admin.raw_get("/api/v1/events").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let mut ev = Events {
        body: resp.into_body(),
        buf: String::new(),
    };
    expect!(
        admin.post("/api/v1/auth/logout", json!({})).await,
        StatusCode::OK
    );
    // Jump past the recheck interval without waiting for it.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(
        probeward_server::api::events::SESSION_RECHECK_SECS + 1,
    ))
    .await;
    tokio::time::resume();
    assert!(ev.next().await.is_none(), "the stream outlived the session");
    Ok(())
}

#[tokio::test]
async fn every_stream_ends_when_the_server_shuts_down() -> R {
    let app = App::new().await;
    let admin = app.admin().await;
    let mut streams = Vec::new();
    for _ in 0..2 {
        let resp = admin.raw_get("/api/v1/events").await;
        assert_eq!(resp.status(), StatusCode::OK);
        streams.push(Events {
            body: resp.into_body(),
            buf: String::new(),
        });
    }
    // Otherwise a graceful shutdown waits for them for ever.
    app.state.events.close();
    for ev in &mut streams {
        assert!(ev.next().await.is_none(), "the stream outlived the server");
    }
    // A stream opened while shutting down ends at once.
    let mut late = Events {
        body: admin.raw_get("/api/v1/events").await.into_body(),
        buf: String::new(),
    };
    assert!(late.next().await.is_none());
    Ok(())
}

/// Over a real socket, as a browser or a proxy sees it: the status line, the headers and a
/// first comment arrive at once, not with the first event or keep-alive 15 s later.
#[tokio::test]
async fn the_stream_opens_at_once_over_a_real_connection() -> R {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let app = App::new().await;
    let admin = app.admin().await;
    let cookie = admin.cookie.clone().ok_or("no session cookie")?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let router = app.router.clone();
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    let mut sock = tokio::net::TcpStream::connect(addr).await?;
    sock.write_all(
        format!(
            "GET /api/v1/events HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\n\
             Cookie: probeward_session={cookie}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await?;
    let started = std::time::Instant::now();
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    while !String::from_utf8_lossy(&got).contains(": connected") {
        let n = tokio::time::timeout(Duration::from_secs(1), sock.read(&mut buf))
            .await
            .map_err(|_| "nothing arrived within a second of connecting")??;
        if n == 0 {
            return Err("the server closed the stream".into());
        }
        got.extend_from_slice(&buf[..n]);
    }
    let text = String::from_utf8_lossy(&got);
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(
        text.to_ascii_lowercase()
            .contains("content-type: text/event-stream"),
        "{text}"
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    server.abort();
    Ok(())
}
