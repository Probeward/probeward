//! In-process HTTP and HTTPS servers for live sensor tests.

use rcgen::{CertificateParams, DnType, KeyPair, date_time_ymd};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

pub struct Server {
    pub port: u16,
    task: JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A certificate for 127.0.0.1 and localhost, valid between the given years.
pub fn self_signed(
    from_year: i32,
    to_year: i32,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    self_signed_for(&["localhost", "127.0.0.1"], from_year, to_year)
}

/// A self-signed certificate for the given names, valid between the given years.
pub fn self_signed_for(
    names: &[&str],
    from_year: i32,
    to_year: i32,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = KeyPair::generate().expect("key");
    let mut params =
        CertificateParams::new(names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>())
            .expect("params");
    params.not_before = date_time_ymd(from_year, 1, 1);
    params.not_after = date_time_ymd(to_year, 1, 1);
    params
        .distinguished_name
        .push(DnType::CommonName, "probeward test server");
    let cert = params.self_signed(&key).expect("cert");
    (
        cert.der().clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
}

pub async fn start_http() -> Server {
    start(None).await
}

pub async fn start_https(from_year: i32, to_year: i32) -> Server {
    start_https_for(&["localhost", "127.0.0.1"], from_year, to_year)
        .await
        .0
}

/// An HTTPS server whose certificate carries the given names. Returns the certificate's DER too,
/// so a test can compute its fingerprint.
pub async fn start_https_for(names: &[&str], from_year: i32, to_year: i32) -> (Server, Vec<u8>) {
    let (cert, key) = self_signed_for(names, from_year, to_year);
    let der = cert.as_ref().to_vec();
    (start_https_with(vec![cert], key).await, der)
}

/// An HTTPS server that presents this chain, leaf first.
pub async fn start_https_with(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Server {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("server config");
    start(Some(tokio_rustls::TlsAcceptor::from(Arc::new(config)))).await
}

async fn start(tls: Option<tokio_rustls::TlsAcceptor>) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let tls = tls.clone();
            tokio::spawn(async move {
                match tls {
                    None => serve(stream, port).await,
                    Some(acceptor) => {
                        if let Ok(s) = acceptor.accept(stream).await {
                            serve(s, port).await;
                        }
                    }
                }
            });
        }
    });
    Server { port, task }
}

async fn serve<S: AsyncReadExt + AsyncWriteExt + Unpin>(mut stream: S, port: u16) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
        if buf.len() > 16 * 1024 {
            return;
        }
    }
    let head = String::from_utf8_lossy(&buf);
    let mut first = head.lines().next().unwrap_or_default().split_whitespace();
    let (method, path) = (
        first.next().unwrap_or_default(),
        first.next().unwrap_or_default(),
    );

    let (status, location, body): (u16, Option<String>, String) = match path {
        "/ok" | "/" => (200, None, "hello world".into()),
        "/redirect" => (302, Some("/ok".into()), String::new()),
        "/redirect2" => (301, Some("/redirect".into()), String::new()),
        "/absolute" => (
            302,
            Some(format!("http://127.0.0.1:{port}/ok")),
            String::new(),
        ),
        "/loop" => (302, Some("/loop".into()), String::new()),
        "/slow" => {
            tokio::time::sleep(Duration::from_secs(5)).await;
            (200, None, "late".into())
        }
        p if p.starts_with("/status/") => (p[8..].parse().unwrap_or(500), None, "status".into()),
        _ => (404, None, "not found".into()),
    };
    let mut resp = format!(
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(l) = location {
        resp.push_str(&format!("Location: {l}\r\n"));
    }
    resp.push_str("\r\n");
    if method != "HEAD" {
        resp.push_str(&body);
    }
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.shutdown().await;
}
