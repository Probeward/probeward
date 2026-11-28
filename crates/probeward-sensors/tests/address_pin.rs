//! The address pin: a request aimed at a device connects to the device's stored address, whatever
//! the URL's host says. The credential reach rules check that address, so a host name must never
//! carry a credential anywhere else. These run the real clients against a local listener.

mod common;

use chrono::Utc;
use common::*;
use probeward_model::{Credential, FailureKind, PollTarget};
use probeward_sensors::proto::http::{HttpClient, HttpMethod, HttpRequest, SystemHttp};
use probeward_sensors::proto::web::{SystemWeb, WebClient, WebRequest};
use probeward_sensors::{Clients, PollContext};
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Stands for a host the operator should not be able to aim a credential at. Records what each
/// connection sent and answers 200.
struct Listener {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Listener {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let log = log.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 1024];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    log.lock()
                        .expect("lock")
                        .push(String::from_utf8_lossy(&buf).into_owned());
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });
        Self { port, seen, task }
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().expect("lock").clone()
    }
}

/// An address in a documentation range: nothing answers there, so a request that honours the pin
/// fails, and one that ignores it reaches the listener.
const STORED: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

fn web(url: String, connect: SocketAddr) -> WebRequest {
    let mut req = WebRequest::get(url, Duration::from_millis(500), 1024);
    req.connect_addr = Some(connect);
    req.headers = vec![("Authorization".into(), "Bearer pin-secret".into())];
    req
}

#[tokio::test]
async fn the_web_client_refuses_a_url_host_that_is_another_ip_address() {
    let l = Listener::start().await;
    let stored = SocketAddr::new(IpAddr::V4(STORED), l.port);
    for url in [
        format!("http://127.0.0.1:{}/", l.port),
        format!("http://2130706433:{}/", l.port),
        format!("http://0x7f000001:{}/", l.port),
        format!("http://127.1:{}/", l.port),
        format!("http://x@127.0.0.1:{}/", l.port),
        format!("http://user:pw@127.0.0.1:{}/", l.port),
    ] {
        let err = SystemWeb
            .request(&web(url.clone(), stored))
            .await
            .expect_err(&url);
        assert_eq!(err.kind, FailureKind::Config, "{url}: {}", err.message);
    }
    assert!(l.seen().is_empty(), "{:?}", l.seen());
}

#[tokio::test]
async fn the_web_client_refuses_user_information_and_another_port() {
    let l = Listener::start().await;
    let pinned = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), l.port);
    for url in [
        format!("http://x@device.invalid:{}/", l.port),
        format!("http://device.invalid:{}/", l.port + 1),
    ] {
        let err = SystemWeb
            .request(&web(url.clone(), pinned))
            .await
            .expect_err(&url);
        assert_eq!(err.kind, FailureKind::Config, "{url}: {}", err.message);
    }
    assert!(l.seen().is_empty(), "{:?}", l.seen());
}

#[tokio::test]
async fn the_web_client_still_connects_a_name_or_the_same_address_to_the_pin() {
    let l = Listener::start().await;
    let pinned = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), l.port);
    for url in [
        format!("http://device.invalid:{}/", l.port),
        format!("http://127.0.0.1:{}/", l.port),
    ] {
        let resp = SystemWeb.request(&web(url.clone(), pinned)).await;
        assert_eq!(resp.map(|r| r.status), Ok(200), "{url}");
    }
    assert_eq!(l.seen().len(), 2);
}

#[tokio::test]
async fn the_status_client_refuses_a_url_host_that_is_another_ip_address() {
    let l = Listener::start().await;
    let stored = SocketAddr::new(IpAddr::V4(STORED), l.port);
    for url in [
        format!("http://127.0.0.1:{}/", l.port),
        format!("http://x@127.0.0.1:{}/", l.port),
    ] {
        let req = HttpRequest {
            url: url.clone(),
            method: HttpMethod::Get,
            connect_addr: Some(stored),
            verify_tls: true,
            tls_fingerprint: None,
            timeout: Duration::from_millis(500),
            count_body: false,
            read_certificates: false,
        };
        let err = SystemHttp.request(&req).await.expect_err(&url);
        assert_eq!(err.kind, FailureKind::Config, "{url}: {}", err.message);
    }
    assert!(l.seen().is_empty(), "{:?}", l.seen());
}

/// The whole path: a device whose stored address is elsewhere and whose host name is the
/// listener's address. The credential must not reach the listener.
#[tokio::test]
async fn a_web_sensor_never_sends_the_credential_to_a_host_name_that_is_an_address() {
    let l = Listener::start().await;
    for hostname in ["127.0.0.1", "x@127.0.0.1", "2130706433"] {
        let ctx = PollContext {
            target: PollTarget {
                address: IpAddr::V4(STORED),
                hostname: Some(hostname.into()),
            },
            credential: Some(Credential::Secret {
                value: "pin-secret".into(),
            }),
            timeout: Duration::from_secs(2),
            now: Utc::now(),
            clients: Clients::system(),
        };
        for (kind, p) in [
            (
                "http_content",
                json!({"port": l.port, "path": "/", "auth": {"type": "bearer"}}),
            ),
            ("http_status", json!({"port": l.port, "path": "/"})),
        ] {
            let out = build(kind, p).poll(&ctx, None).await;
            assert_eq!(
                failure(&out).0,
                FailureKind::Config,
                "{kind} {hostname}: {}",
                message(&out)
            );
        }
    }
    assert!(l.seen().is_empty(), "{:?}", l.seen());
}
