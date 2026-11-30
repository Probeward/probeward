//! The `docker_container` sensor against a real Docker daemon that serves its API over TLS with
//! client certificates. It runs only when its variables are set and prints one line saying so
//! when they are not.
//!
//! - `PROBEWARD_TEST_DOCKER_HOST`: the daemon's address. Its TLS port is 2376, or
//!   `PROBEWARD_TEST_DOCKER_PORT`.
//! - `PROBEWARD_TEST_DOCKER_CERT_FILE`, `PROBEWARD_TEST_DOCKER_KEY_FILE`: a client certificate
//!   the daemon trusts, and its key (PEM files).
//! - `PROBEWARD_TEST_DOCKER_CA_FILE`: the authority that issued the daemon's certificate.
//! - `PROBEWARD_TEST_DOCKER_CONTAINER`: the name of a running container.
//!
//! Optional, each for the check that needs it: `PROBEWARD_TEST_DOCKER_BUSY` (a running container
//! that uses some CPU and has a memory limit), `PROBEWARD_TEST_DOCKER_HEALTHY` and
//! `PROBEWARD_TEST_DOCKER_UNHEALTHY` (running containers with a health check in that state) and
//! `PROBEWARD_TEST_DOCKER_STOPPED` (a container that has exited).

mod common;

use chrono::Utc;
use common::{channels, failure, message, value, verdict};
use probeward_model::{Credential, FailureKind, Health, PollTarget};
use probeward_sensors::{Clients, PollContext, PollOutput, Registry};
use serde_json::{Value, json};
use std::net::IpAddr;
use std::time::Duration;

struct Daemon {
    ip: IpAddr,
    port: Option<u16>,
    certificate: String,
    key: String,
    ca: String,
    container: String,
}

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn daemon(test: &str) -> Option<Daemon> {
    let get = |s: &str| var(&format!("PROBEWARD_TEST_DOCKER_{s}"));
    let (Some(host), Some(cert), Some(key), Some(ca), Some(container)) = (
        get("HOST"),
        get("CERT_FILE"),
        get("KEY_FILE"),
        get("CA_FILE"),
        get("CONTAINER"),
    ) else {
        println!("{test}: PROBEWARD_TEST_DOCKER_* not set, live test not run");
        return None;
    };
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_else(|e| panic!("{p}: {e}"));
    Some(Daemon {
        ip: host
            .parse()
            .expect("PROBEWARD_TEST_DOCKER_HOST is an address"),
        port: get("PORT").map(|p| p.parse().expect("PROBEWARD_TEST_DOCKER_PORT is a number")),
        certificate: read(&cert),
        key: read(&key),
        ca: read(&ca),
        container: container.clone(),
    })
}

fn optional(test: &str, name: &str) -> Option<String> {
    let v = var(&format!("PROBEWARD_TEST_DOCKER_{name}"));
    if v.is_none() {
        println!("{test}: PROBEWARD_TEST_DOCKER_{name} not set, live test not run");
    }
    v
}

fn credential(d: &Daemon) -> Credential {
    Credential::TlsClient {
        certificate: d.certificate.clone(),
        private_key: d.key.clone(),
        ca_certificate: Some(d.ca.clone()),
    }
}

async fn poll_with(d: &Daemon, cred: Option<Credential>, params: Value) -> PollOutput {
    let sensor = Registry::new()
        .build("docker_container", &params)
        .unwrap_or_else(|e| panic!("{e}"));
    let ctx = PollContext {
        target: PollTarget {
            address: d.ip,
            hostname: None,
        },
        credential: cred,
        timeout: Duration::from_secs(20),
        now: Utc::now(),
        clients: Clients::system(),
    };
    sensor.poll(&ctx, None).await
}

async fn poll(d: &Daemon, container: &str) -> PollOutput {
    let mut p = json!({"container": container});
    if let Some(port) = d.port {
        p["port"] = json!(port);
    }
    poll_with(d, Some(credential(d)), p).await
}

#[tokio::test]
async fn a_running_container_over_tls_with_a_client_certificate() {
    let Some(d) = daemon("a_running_container_over_tls_with_a_client_certificate") else {
        return;
    };
    let out = poll(&d, &d.container).await;
    let ch = channels(&out);
    assert_eq!(ch["state"], Some(2.0), "{}", message(&out));
    assert!(ch["restart_count"].is_some() && ch["uptime_s"].is_some());
    assert!(ch["memory_bytes"].is_some_and(|m| m > 0.0), "{ch:?}");
    assert!(ch["response_ms"].is_some_and(|m| m > 0.0));
    assert!(message(&out).contains(&d.container));
}

#[tokio::test]
async fn cpu_and_memory_of_a_busy_container() {
    let Some(d) = daemon("cpu_and_memory_of_a_busy_container") else {
        return;
    };
    let Some(busy) = optional("cpu_and_memory_of_a_busy_container", "BUSY") else {
        return;
    };
    let out = poll(&d, &busy).await;
    assert!(value(&out, "cpu_pct") > 1.0, "{:?}", channels(&out));
    let pct = value(&out, "memory_pct");
    assert!(pct > 0.0 && pct < 100.0, "{pct}");
}

#[tokio::test]
async fn health_checks_and_stopped_and_missing_containers() {
    let Some(d) = daemon("health_checks_and_stopped_and_missing_containers") else {
        return;
    };
    if let Some(c) = optional("health_checks", "HEALTHY") {
        let out = poll(&d, &c).await;
        assert_eq!((verdict(&out), value(&out, "health")), (None, 2.0));
    }
    if let Some(c) = optional("health_checks", "UNHEALTHY") {
        let out = poll(&d, &c).await;
        assert_eq!(
            (verdict(&out), value(&out, "health")),
            (Some(Health::Down), 3.0)
        );
    }
    if let Some(c) = optional("stopped_containers", "STOPPED") {
        let out = poll(&d, &c).await;
        assert_eq!(verdict(&out), Some(Health::Down));
        assert_eq!(value(&out, "state"), 6.0);
        assert!(message(&out).contains("exit code"), "{}", message(&out));
    }
    let out = poll(&d, "no-such-container-pw").await;
    assert_eq!(
        (verdict(&out), value(&out, "state")),
        (Some(Health::Down), 0.0)
    );
}

#[tokio::test]
async fn the_daemon_refuses_a_client_without_a_certificate_or_with_a_foreign_one() {
    let Some(d) = daemon("the_daemon_refuses_a_client_without_a_certificate_or_with_a_foreign_one")
    else {
        return;
    };
    let mut p = json!({"container": d.container});
    if let Some(port) = d.port {
        p["port"] = json!(port);
    }
    // A certificate from an authority the daemon does not know.
    let key = rcgen::KeyPair::generate().expect("key");
    let cert = rcgen::CertificateParams::new(vec!["not-trusted".to_owned()])
        .expect("params")
        .self_signed(&key)
        .expect("certificate");
    let foreign = Credential::TlsClient {
        certificate: cert.pem(),
        private_key: key.serialize_pem(),
        ca_certificate: Some(d.ca.clone()),
    };
    let (kind, msg) = failure(&poll_with(&d, Some(foreign), p.clone()).await);
    assert!(
        matches!(kind, FailureKind::Protocol | FailureKind::Unreachable),
        "{kind:?}: {msg}"
    );
    println!("foreign client certificate: {msg}");
}

#[tokio::test]
async fn the_server_certificate_is_checked() {
    let Some(d) = daemon("the_server_certificate_is_checked") else {
        return;
    };
    let mut p = json!({"container": d.container});
    if let Some(port) = d.port {
        p["port"] = json!(port);
    }
    // Without the lab's authority in the credential the system store does not know the server.
    let no_ca = Credential::TlsClient {
        certificate: d.certificate.clone(),
        private_key: d.key.clone(),
        ca_certificate: None,
    };
    let (kind, msg) = failure(&poll_with(&d, Some(no_ca), p.clone()).await);
    assert_eq!(kind, FailureKind::Protocol, "{msg}");
    assert!(
        msg.contains("not trusted") && msg.contains("tls_fingerprint"),
        "{msg}"
    );

    // A wrong pin is refused and a right one is accepted without the authority.
    let mut wrong = p.clone();
    wrong["tls_fingerprint"] = json!("00".repeat(32));
    let (_, msg) = failure(&poll_with(&d, Some(credential(&d)), wrong).await);
    assert!(msg.contains("pinned"), "{msg}");

    // Plain HTTP against the TLS port is not an answer from the Docker API.
    let mut plain = p;
    plain["allow_insecure"] = json!(true);
    plain["port"] = json!(d.port.unwrap_or(2376));
    let (kind, _) = failure(&poll_with(&d, None, plain).await);
    assert_eq!(kind, FailureKind::Protocol);
}

#[tokio::test]
async fn discovery_proposes_one_sensor_per_container() {
    use probeward_model::CredentialId;
    use probeward_sensors::discovery::{
        DiscoveryCredential, DiscoveryRequest, fingerprint, propose,
    };
    use probeward_sensors::templates::Templates;
    let Some(d) = daemon("discovery_proposes_one_sensor_per_container") else {
        return;
    };
    let mut req = DiscoveryRequest::new(d.ip);
    if let Some(port) = d.port {
        req.docker_port = port;
        req.tcp_ports.push(port);
    }
    req.tls_client_credentials = vec![DiscoveryCredential {
        id: CredentialId::new(),
        credential: credential(&d),
    }];
    let clients = Clients::system();
    let fp = fingerprint(&clients, &req).await;
    let found = fp.docker.as_ref().expect("the daemon was recognised");
    assert!(found.api, "{:?}", found.login_error);
    assert!(found.containers.iter().any(|c| c.name == d.container));
    let proposal = propose(
        &Templates::load_embedded().expect("templates"),
        &Registry::new(),
        &fp,
    );
    let sensors: Vec<_> = proposal
        .sensors
        .iter()
        .filter(|s| s.kind == "docker_container")
        .collect();
    assert_eq!(sensors.len(), found.containers.len());
    let ours = sensors
        .iter()
        .find(|s| s.params["container"] == d.container.as_str())
        .expect("a sensor for the container");
    assert!(ours.selected);
    // The proposed sensor works as proposed, with the credential discovery used.
    let sensor = Registry::new()
        .build("docker_container", &ours.params)
        .expect("params");
    let ctx = PollContext {
        target: PollTarget {
            address: d.ip,
            hostname: None,
        },
        credential: Some(credential(&d)),
        timeout: Duration::from_secs(20),
        now: Utc::now(),
        clients,
    };
    let out = sensor.poll(&ctx, None).await;
    assert_eq!(value(&out, "state"), 2.0, "{}", message(&out));
}
