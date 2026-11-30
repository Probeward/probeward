//! The Proxmox sensors, and the Linux sensors over SSH and SNMP, against real machines.
//!
//! Set these to run them; without them each test prints one line saying so and returns. The
//! addresses and credentials of a test lab never go into the repository.
//!
//! Proxmox VE:
//! - `PROBEWARD_TEST_PVE_HOST` (address), `PROBEWARD_TEST_PVE_NODE` (default `pve`);
//! - `PROBEWARD_TEST_PVE_TOKEN_ID` (`user@realm!name`) and `PROBEWARD_TEST_PVE_TOKEN_SECRET`: a
//!   read-only token (the `PVEAuditor` role, on `/`), which is what the sensors are meant to use;
//! - `PROBEWARD_TEST_PVE_USER` (`user@realm`) and `PROBEWARD_TEST_PVE_PASSWORD`: a login used only
//!   to read what the host reports as the truth to compare with. It is never given to a sensor;
//! - optionally `PROBEWARD_TEST_PVE_NOPRIV_TOKEN_ID` and `_SECRET`: a token with no role;
//! - optionally `PROBEWARD_TEST_PVE_CLUSTER_STATE`, when the host is a member of a cluster: one of
//!   `healthy`, `one-offline` or `quorum-lost`, which `cluster_sensor_reads_the_real_cluster`
//!   then also checks the sensor against. Without it the test compares the sensor with the
//!   cluster's own answer, whatever state it is in. `PROBEWARD_TEST_PVE_NODE` is then the member
//!   the address belongs to.
//!
//! A Linux machine over SSH: `PROBEWARD_TEST_SSH_HOST`, `PROBEWARD_TEST_SSH_USER` and
//! `PROBEWARD_TEST_SSH_KEY_FILE` (an OpenSSH private key). Over SNMP: `PROBEWARD_TEST_SNMP_HOST`
//! with `PROBEWARD_TEST_SNMP_COMMUNITY` (v2c) or `PROBEWARD_TEST_SNMP_V3_USER`,
//! `PROBEWARD_TEST_SNMP_V3_AUTH` and `PROBEWARD_TEST_SNMP_V3_PRIV` (SHA and AES).
//!
//! Nothing here changes the targets: every request is a read.
//!
//! `PROBEWARD_TEST_PVE_RECORD_PATH` (an API path such as `/nodes`) makes `record_raw` print the
//! answer of the host to the token, which is how the fixtures in `fixtures/proxmox` were made
//! before scrubbing.

mod common;

use chrono::Utc;
use common::*;
use probeward_model::{
    Credential, FailureKind, PollTarget, SnmpAuthProtocol, SnmpPrivProtocol, SnmpV3Level,
};
use probeward_sensors::proto::web::{WebMethod, WebRequest};
use probeward_sensors::{Clients, PollContext, PollOutput};
use serde_json::{Value, json};
use std::net::IpAddr;
use std::time::Duration;

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

struct Pve {
    addr: IpAddr,
    node: String,
    token: String,
    login: Option<(String, String)>,
}

fn pve(test: &str) -> Option<Pve> {
    let (Some(host), Some(id), Some(secret)) = (
        var("PROBEWARD_TEST_PVE_HOST"),
        var("PROBEWARD_TEST_PVE_TOKEN_ID"),
        var("PROBEWARD_TEST_PVE_TOKEN_SECRET"),
    ) else {
        println!(
            "{test}: PROBEWARD_TEST_PVE_HOST/TOKEN_ID/TOKEN_SECRET not set, live Proxmox test not run"
        );
        return None;
    };
    let addr = host
        .parse()
        .expect("PROBEWARD_TEST_PVE_HOST must be an IP address");
    let login = var("PROBEWARD_TEST_PVE_USER").zip(var("PROBEWARD_TEST_PVE_PASSWORD"));
    Some(Pve {
        addr,
        node: var("PROBEWARD_TEST_PVE_NODE").unwrap_or_else(|| "pve".into()),
        token: format!("{id}={secret}"),
        login,
    })
}

fn ctx(addr: IpAddr, credential: Option<Credential>) -> PollContext {
    PollContext {
        target: PollTarget {
            address: addr,
            hostname: None,
        },
        credential,
        timeout: Duration::from_secs(10),
        now: Utc::now(),
        clients: Clients::system(),
    }
}

fn secret(v: &str) -> Credential {
    Credential::Secret { value: v.into() }
}

impl Pve {
    async fn poll(&self, kind: &str, params: Value, token: &str) -> PollOutput {
        let mut p = params;
        if p.get("verify_tls").is_none() {
            // The host's certificate is self-signed: see `default_verification_refuses_a_self_signed_certificate`.
            p["verify_tls"] = json!(false);
        }
        build(kind, p)
            .poll(&ctx(self.addr, Some(secret(token))), None)
            .await
    }

    /// What the host itself says, read with a password login, which is how the web interface
    /// reads it, and not with the token under test.
    /// One path read with the token under test, for what a sensor is checked against when no
    /// login is needed.
    async fn token_get(&self, path: &str) -> Value {
        let mut get = WebRequest::get(
            format!("https://{}:8006/api2/json{path}", self.addr),
            Duration::from_secs(10),
            4 << 20,
        );
        get.verify_tls = false;
        get.headers = vec![(
            "Authorization".into(),
            format!("PVEAPIToken={}", self.token),
        )];
        let resp = Clients::system().web.request(&get).await.expect("request");
        assert_eq!(resp.status, 200, "{path}");
        let doc: Value = serde_json::from_slice(&resp.body).expect("answer is JSON");
        doc["data"].clone()
    }

    async fn truth(&self, path: &str) -> Option<Value> {
        let (user, password) = self.login.as_ref()?;
        let web = Clients::system().web;
        let mut login = WebRequest::get(
            format!("https://{}:8006/api2/json/access/ticket", self.addr),
            Duration::from_secs(10),
            1 << 20,
        );
        login.method = WebMethod::Post;
        login.verify_tls = false;
        login.json_body = Some(json!({"username": user, "password": password}).to_string());
        let resp = web.request(&login).await.expect("login request");
        assert_eq!(resp.status, 200, "login with the lab account failed");
        let doc: Value = serde_json::from_slice(&resp.body).expect("login answer is JSON");
        let ticket = doc["data"]["ticket"].as_str().expect("ticket").to_owned();
        let mut get = WebRequest::get(
            format!("https://{}:8006/api2/json{path}", self.addr),
            Duration::from_secs(10),
            4 << 20,
        );
        get.verify_tls = false;
        get.headers = vec![("Cookie".into(), format!("PVEAuthCookie={ticket}"))];
        let resp = web.request(&get).await.expect("truth request");
        assert_eq!(resp.status, 200, "{path}");
        let doc: Value = serde_json::from_slice(&resp.body).expect("answer is JSON");
        Some(doc["data"].clone())
    }
}

fn close(a: f64, b: f64, tolerance: f64) -> bool {
    (a - b).abs() <= tolerance * b.abs().max(1.0)
}

#[tokio::test]
async fn record_raw() {
    let Some(p) = pve("record_raw") else { return };
    let Some(path) = var("PROBEWARD_TEST_PVE_RECORD_PATH") else {
        println!("record_raw: PROBEWARD_TEST_PVE_RECORD_PATH not set, nothing recorded");
        return;
    };
    let mut get = WebRequest::get(
        format!("https://{}:8006/api2/json{path}", p.addr),
        Duration::from_secs(10),
        4 << 20,
    );
    get.verify_tls = false;
    get.headers = vec![("Authorization".into(), format!("PVEAPIToken={}", p.token))];
    let resp = Clients::system().web.request(&get).await.expect("request");
    println!("HTTP {}\n{}", resp.status, resp.text());
}

// ------------------------------------------------------------------------ node

#[tokio::test]
async fn node_matches_what_the_host_reports() {
    let Some(p) = pve("node_matches_what_the_host_reports") else {
        return;
    };
    let out = p
        .poll("proxmox_node", json!({"node": p.node}), &p.token)
        .await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(value(&out, "online"), 1.0);
    assert_channels_declared("proxmox_node", &out);
    let Some(truth) = p.truth(&format!("/nodes/{}/status", p.node)).await else {
        println!("no lab login set: values not compared with the host");
        return;
    };
    let total = truth["memory"]["total"].as_f64().expect("memory total");
    assert_eq!(value(&out, "mem_total_bytes"), total);
    let used = truth["memory"]["used"].as_f64().expect("memory used");
    assert!(
        close(value(&out, "mem_used_bytes"), used, 0.05),
        "{} against {used}",
        value(&out, "mem_used_bytes")
    );
    assert_eq!(
        value(&out, "disk_total_bytes"),
        truth["rootfs"]["total"].as_f64().expect("rootfs total")
    );
    assert!(close(
        value(&out, "disk_used_bytes"),
        truth["rootfs"]["used"].as_f64().expect("rootfs used"),
        0.01
    ));
    let uptime = truth["uptime"].as_f64().expect("uptime");
    assert!(
        (value(&out, "uptime_s") - uptime).abs() < 30.0,
        "{} against {uptime}",
        value(&out, "uptime_s")
    );
    println!("{}", message(&out));
}

// ----------------------------------------------------------------------- guests

#[tokio::test]
async fn every_guest_reads_as_the_host_reports_it() {
    let Some(p) = pve("every_guest_reads_as_the_host_reports_it") else {
        return;
    };
    let Some(truth) = p.truth("/cluster/resources?type=vm").await else {
        println!("no lab login set: guests not compared with the host");
        return;
    };
    let guests = truth.as_array().expect("guest list").clone();
    assert!(!guests.is_empty(), "the lab host has no guests");
    // In a cluster, a node that is down leaves its guests listed as they were.
    let nodes = p.token_get("/cluster/resources?type=node").await;
    let node_offline = |name: &str| {
        nodes.as_array().is_some_and(|a| {
            a.iter()
                .any(|n| n["node"] == name && n["status"] == "offline")
        })
    };
    for g in &guests {
        let vmid = g["vmid"].as_u64().expect("vmid");
        let params = json!({"vmid": vmid, "expect_running": false});
        let out = p.poll("proxmox_guest", params, &p.token).await;
        let msg = message(&out);
        if node_offline(g["node"].as_str().expect("node")) {
            assert_eq!(value(&out, "status"), 3.0, "{vmid}: {msg}");
            assert!(is_unknown(&out, "cpu_pct") && is_unknown(&out, "uptime_s"));
            println!("{vmid}: {msg}");
            continue;
        }
        let running = g["status"] == "running";
        assert_eq!(
            value(&out, "status"),
            if running { 1.0 } else { 0.0 },
            "{vmid}: {msg}"
        );
        assert_eq!(
            value(&out, "mem_total_bytes"),
            g["maxmem"].as_f64().expect("maxmem"),
            "{vmid}"
        );
        assert_channels_declared("proxmox_guest", &out);
        if running {
            assert!(value(&out, "uptime_s") > 0.0, "{vmid}");
            if g["type"] == "qemu" {
                assert!(
                    is_unknown(&out, "disk_used_bytes"),
                    "{vmid}: a virtual machine has no disk use in the cluster list"
                );
            } else {
                assert!(
                    close(
                        value(&out, "disk_used_bytes"),
                        g["disk"].as_f64().expect("disk"),
                        0.05
                    ),
                    "{vmid}"
                );
            }
        } else {
            assert!(
                is_unknown(&out, "cpu_pct") && is_unknown(&out, "uptime_s"),
                "{vmid}"
            );
        }
        println!("{vmid}: {msg}");
    }
}

#[tokio::test]
async fn rates_appear_on_the_second_poll() {
    let Some(p) = pve("rates_appear_on_the_second_poll") else {
        return;
    };
    let Some(truth) = p.truth("/cluster/resources?type=vm").await else {
        println!("no lab login set: no guest to pick");
        return;
    };
    let Some(vmid) = truth
        .as_array()
        .and_then(|a| a.iter().find(|g| g["status"] == "running"))
        .and_then(|g| g["vmid"].as_u64())
    else {
        println!("no running guest on the lab host");
        return;
    };
    let params = json!({"vmid": vmid, "verify_tls": false});
    let first = build("proxmox_guest", params.clone())
        .poll(&ctx(p.addr, Some(secret(&p.token))), None)
        .await;
    assert!(is_unknown(&first, "net_in_bps"));
    tokio::time::sleep(Duration::from_secs(5)).await;
    let second = build("proxmox_guest", params)
        .poll(&ctx(p.addr, Some(secret(&p.token))), first.state.clone())
        .await;
    for key in [
        "net_in_bps",
        "net_out_bps",
        "disk_read_bps",
        "disk_write_bps",
    ] {
        assert!(value(&second, key) >= 0.0, "{key}");
    }
}

// --------------------------------------------------------------------- storage

#[tokio::test]
async fn every_storage_reads_as_the_host_reports_it() {
    let Some(p) = pve("every_storage_reads_as_the_host_reports_it") else {
        return;
    };
    let Some(truth) = p.truth(&format!("/nodes/{}/storage", p.node)).await else {
        println!("no lab login set: storage not compared with the host");
        return;
    };
    for s in truth.as_array().expect("storage list") {
        let id = s["storage"].as_str().expect("storage id");
        let out = p
            .poll(
                "proxmox_storage",
                json!({"node": p.node, "storage": id}),
                &p.token,
            )
            .await;
        let msg = message(&out);
        let active = s["active"] == 1;
        assert_eq!(
            value(&out, "active"),
            if active { 1.0 } else { 0.0 },
            "{id}: {msg}"
        );
        if active {
            assert_eq!(
                value(&out, "total_bytes"),
                s["total"].as_f64().expect("total"),
                "{id}"
            );
            assert!(close(
                value(&out, "used_bytes"),
                s["used"].as_f64().expect("used"),
                0.01
            ));
            assert_channels_declared("proxmox_storage", &out);
        }
        println!("{id}: {msg}");
    }
}

// -------------------------------------------------------------------- failures

#[tokio::test]
async fn failures_name_their_cause_and_never_the_secret() {
    let Some(p) = pve("failures_name_their_cause_and_never_the_secret") else {
        return;
    };
    let secret_part = p.token.split_once('=').expect("token form").1.to_owned();
    let check = |what: &str, out: &PollOutput, kind: FailureKind, needle: &str| {
        let (k, m) = failure(out);
        assert_eq!(k, kind, "{what}: {m}");
        assert!(m.contains(needle), "{what}: {m}");
        assert!(
            !m.contains(&secret_part),
            "{what}: the message holds the secret"
        );
        println!("{what}: {k:?}: {m}");
    };

    // A token that was never issued, and one of another realm.
    let (id, _) = p.token.split_once('=').expect("token form");
    let wrong = format!("{id}=00000000-0000-0000-0000-000000000000");
    check(
        "wrong secret",
        &p.poll("proxmox_node", json!({"node": p.node}), &wrong)
            .await,
        FailureKind::AuthFailed,
        "Proxmox refused the token",
    );
    let (user, rest) = id.split_once('@').expect("user@realm!name");
    let (_, name) = rest.split_once('!').expect("realm!name");
    let realm_wrong = format!("{user}@no-such-realm!{name}={secret_part}");
    check(
        "wrong realm",
        &p.poll("proxmox_node", json!({"node": p.node}), &realm_wrong)
            .await,
        FailureKind::AuthFailed,
        "realm",
    );

    // Names that do not exist.
    check(
        "wrong node",
        &p.poll("proxmox_node", json!({"node": "no-such-node"}), &p.token)
            .await,
        FailureKind::Protocol,
        "does not list a node named \"no-such-node\"",
    );
    check(
        "wrong node for a storage",
        &p.poll(
            "proxmox_storage",
            json!({"node": "no-such-node", "storage": "local"}),
            &p.token,
        )
        .await,
        FailureKind::Protocol,
        "hostname lookup 'no-such-node' failed",
    );
    check(
        "no such storage",
        &p.poll(
            "proxmox_storage",
            json!({"node": p.node, "storage": "no-such-storage"}),
            &p.token,
        )
        .await,
        FailureKind::Protocol,
        "No such storage",
    );
    check(
        "no such guest",
        &p.poll("proxmox_guest", json!({"vmid": 999_999}), &p.token)
            .await,
        FailureKind::Protocol,
        "no guest with id 999999",
    );

    // The API port is closed: the SSH port is open and does not speak TLS.
    check(
        "closed port",
        &p.poll("proxmox_node", json!({"node": p.node, "port": 1}), &p.token)
            .await,
        FailureKind::Unreachable,
        "connection refused",
    );
    check(
        "not TLS",
        &p.poll(
            "proxmox_node",
            json!({"node": p.node, "port": 22}),
            &p.token,
        )
        .await,
        FailureKind::Protocol,
        "does not speak TLS",
    );
}

#[tokio::test]
async fn default_verification_refuses_a_self_signed_certificate() {
    let Some(p) = pve("default_verification_refuses_a_self_signed_certificate") else {
        return;
    };
    // `verify_tls` is not given, so the default (on) applies. A fresh host has Proxmox's own
    // certificate authority's certificate, which no system trusts.
    let out = build("proxmox_node", json!({"node": p.node}))
        .poll(&ctx(p.addr, Some(secret(&p.token))), None)
        .await;
    let (k, m) = failure(&out);
    assert_eq!(k, FailureKind::Protocol);
    assert!(
        m.contains("the certificate is not trusted") && m.contains("verify_tls"),
        "{m}"
    );
    println!("{m}");
}

#[tokio::test]
async fn a_token_without_a_role_is_told_what_it_lacks() {
    let Some(p) = pve("a_token_without_a_role_is_told_what_it_lacks") else {
        return;
    };
    let (Some(id), Some(secret_value)) = (
        var("PROBEWARD_TEST_PVE_NOPRIV_TOKEN_ID"),
        var("PROBEWARD_TEST_PVE_NOPRIV_TOKEN_SECRET"),
    ) else {
        println!("a_token_without_a_role_is_told_what_it_lacks: no role-less token set, not run");
        return;
    };
    let token = format!("{id}={secret_value}");
    let node = p
        .poll("proxmox_node", json!({"node": p.node}), &token)
        .await;
    let (k, m) = failure(&node);
    assert_eq!(k, FailureKind::AuthFailed);
    assert!(m.contains("Sys.Audit"), "{m}");
    let storage = p
        .poll(
            "proxmox_storage",
            json!({"node": p.node, "storage": "local"}),
            &token,
        )
        .await;
    let (k, m) = failure(&storage);
    assert_eq!(k, FailureKind::AuthFailed);
    assert!(m.contains("Permission check failed"), "{m}");
    assert!(!format!("{m}{}", message(&node)).contains(&secret_value));
}

#[tokio::test]
async fn the_web_interface_certificate_is_read_even_though_it_is_untrusted() {
    let Some(p) = pve("the_web_interface_certificate_is_read_even_though_it_is_untrusted") else {
        return;
    };
    let out = build("tls_cert", json!({"port": 8006}))
        .poll(&ctx(p.addr, None), None)
        .await;
    assert!(value(&out, "days_remaining") > 0.0, "{}", message(&out));
    println!("{}", message(&out));
}

// --------------------------------------------------- pinning, discovery, backups, cluster

/// The fingerprint of the certificate the host presents, read without trusting it.
async fn presented_pin(p: &Pve) -> String {
    let peer = Clients::system()
        .tls
        .peer_chain(
            std::net::SocketAddr::new(p.addr, 8006),
            None,
            Duration::from_secs(5),
        )
        .await
        .expect("the host presents a certificate");
    probeward_sensors::proto::pin::fingerprint_of(&peer.chain_der[0])
}

#[tokio::test]
async fn a_pinned_sensor_works_without_verify_tls_and_a_wrong_pin_is_refused() {
    let Some(p) = pve("a_pinned_sensor_works_without_verify_tls_and_a_wrong_pin_is_refused") else {
        return;
    };
    let pin = presented_pin(&p).await;
    let ok = build(
        "proxmox_node",
        json!({"node": p.node, "tls_fingerprint": probeward_sensors::proto::pin::display_fingerprint(&pin)}),
    )
    .poll(&ctx(p.addr, Some(secret(&p.token))), None)
    .await;
    assert_eq!(verdict(&ok), None, "{}", message(&ok));
    assert_eq!(value(&ok, "online"), 1.0);
    // `verify_tls` is on by default and the certificate is self-signed: the pin is what lets it in.
    let wrong = build(
        "proxmox_node",
        json!({"node": p.node, "tls_fingerprint": "00".repeat(32)}),
    )
    .poll(&ctx(p.addr, Some(secret(&p.token))), None)
    .await;
    let (k, m) = failure(&wrong);
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("which is not the pinned 00:00:00"), "{m}");
    assert!(
        m.contains(&probeward_sensors::proto::pin::display_fingerprint(&pin)),
        "{m}"
    );
    // Without a pin the failure shows the fingerprint that could be pinned.
    let none = build("proxmox_node", json!({"node": p.node}))
        .poll(&ctx(p.addr, Some(secret(&p.token))), None)
        .await;
    assert!(
        failure(&none)
            .1
            .contains(&probeward_sensors::proto::pin::display_fingerprint(&pin)),
        "{}",
        failure(&none).1
    );
}

#[tokio::test]
async fn discovery_with_the_token_proposes_the_hosts_nodes_guests_and_storages() {
    use probeward_sensors::discovery::{
        DiscoveryCredential, DiscoveryRequest, fingerprint, propose,
    };
    let Some(p) = pve("discovery_with_the_token_proposes_the_hosts_nodes_guests_and_storages")
    else {
        return;
    };
    let (templates, registry) = (
        probeward_sensors::templates::Templates::load_embedded().expect("templates"),
        probeward_sensors::Registry::new(),
    );
    let mut req = DiscoveryRequest::new(p.addr);
    req.secret_credentials = vec![DiscoveryCredential {
        id: "00000000-0000-7000-8000-0000000000aa"
            .parse()
            .expect("uuid"),
        credential: secret(&p.token),
    }];
    let fp = fingerprint(&Clients::system(), &req).await;
    let found = fp.proxmox.as_ref().expect("the host answers as Proxmox");
    assert!(found.api, "{:?}", fp.checks);
    let pin = probeward_sensors::proto::pin::display_fingerprint(&presented_pin(&p).await);
    assert_eq!(found.fingerprint, pin);
    let proposal = propose(&templates, &registry, &fp);
    let proxmox: Vec<_> = proposal
        .sensors
        .iter()
        .filter(|s| s.kind.starts_with("proxmox_"))
        .collect();
    assert!(proxmox.iter().any(|s| s.kind == "proxmox_node"));
    assert!(proxmox.iter().any(|s| s.kind == "proxmox_cluster"));
    assert!(
        proxmox
            .iter()
            .all(|s| s.params["tls_fingerprint"] == pin.as_str())
    );
    // Every proposed sensor polls: that is the proof that discovery proposes working sensors.
    for s in &proxmox {
        let out = build(&s.kind, s.params.clone())
            .poll(&ctx(p.addr, Some(secret(&p.token))), None)
            .await;
        let m = message(&out);
        println!(
            "{} [{}]: {m}",
            s.name,
            if s.selected { "selected" } else { "listed" }
        );
        assert!(
            matches!(out.outcome, probeward_model::PollOutcome::Ok { .. }),
            "{}: {m}",
            s.name
        );
    }
    // A second run proposes the same sensors.
    let again = propose(
        &templates,
        &registry,
        &fingerprint(&Clients::system(), &req).await,
    );
    let keys = |p: &probeward_sensors::discovery::DiscoveryProposal| {
        p.sensors
            .iter()
            .map(|s| s.identity_key.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(keys(&proposal), keys(&again));
    // Without a token it says a token would find more.
    req.secret_credentials.clear();
    let bare = fingerprint(&Clients::system(), &req).await;
    assert!(
        bare.checks
            .iter()
            .any(|c| c.check == "proxmox" && c.detail.contains("offer a secret credential"))
    );
}

#[tokio::test]
async fn cluster_sensor_reads_the_real_cluster() {
    let Some(p) = pve("cluster_sensor_reads_the_real_cluster") else {
        return;
    };
    let status = p.token_get("/cluster/status").await;
    let items = status.as_array().expect("status list").clone();
    let Some(cluster) = items.iter().find(|i| i["type"] == "cluster") else {
        println!("cluster_sensor_reads_the_real_cluster: the host is not in a cluster, not run");
        return;
    };
    let nodes: Vec<&Value> = items.iter().filter(|i| i["type"] == "node").collect();
    let online = nodes.iter().filter(|n| n["online"] == 1).count() as f64;
    let quorate = cluster["quorate"] == 1;
    let out = p.poll("proxmox_cluster", json!({}), &p.token).await;
    assert_channels_declared("proxmox_cluster", &out);
    println!("cluster: {}", message(&out));
    assert_eq!(value(&out, "clustered"), 1.0);
    assert_eq!(value(&out, "quorate"), f64::from(u8::from(quorate)));
    assert_eq!(
        value(&out, "nodes_expected"),
        cluster["nodes"].as_f64().unwrap_or(-1.0)
    );
    assert_eq!(value(&out, "nodes_online"), online);
    assert_eq!(value(&out, "nodes_offline"), nodes.len() as f64 - online);
    let expected = if !quorate {
        Some(probeward_model::Health::Down)
    } else if online < nodes.len() as f64 {
        Some(probeward_model::Health::Warning)
    } else {
        None
    };
    assert_eq!(verdict(&out), expected, "{}", message(&out));
    if let Some(state) = var("PROBEWARD_TEST_PVE_CLUSTER_STATE") {
        let (want, offline) = match state.as_str() {
            "healthy" => (None, 0.0),
            "one-offline" => (Some(probeward_model::Health::Warning), 1.0),
            "quorum-lost" => (Some(probeward_model::Health::Down), 2.0),
            other => panic!("PROBEWARD_TEST_PVE_CLUSTER_STATE: unknown state {other:?}"),
        };
        assert_eq!(verdict(&out), want, "{}", message(&out));
        assert_eq!(value(&out, "nodes_offline"), offline);
    }
    // The node sensor agrees with the cluster about every member it can read.
    let listed = p.token_get("/nodes").await;
    for n in listed.as_array().expect("node list") {
        let name = n["node"].as_str().expect("node name");
        let node = p
            .poll("proxmox_node", json!({"node": name}), &p.token)
            .await;
        assert_channels_declared("proxmox_node", &node);
        assert_eq!(
            value(&node, "online"),
            f64::from(u8::from(n["status"] == "online")),
            "{name}: {}",
            message(&node)
        );
    }
}

#[tokio::test]
async fn backup_and_cluster_sensors_on_the_real_host() {
    let Some(p) = pve("backup_and_cluster_sensors_on_the_real_host") else {
        return;
    };
    let cluster = p.poll("proxmox_cluster", json!({}), &p.token).await;
    assert_channels_declared("proxmox_cluster", &cluster);
    println!("cluster: {}", message(&cluster));
    let backup = p
        .poll("proxmox_backup", json!({"node": p.node}), &p.token)
        .await;
    assert_channels_declared("proxmox_backup", &backup);
    println!("backups: {}", message(&backup));
    assert!(
        matches!(backup.outcome, probeward_model::PollOutcome::Ok { .. }),
        "{}",
        message(&backup)
    );
    if let Ok(vmid) = std::env::var("PROBEWARD_TEST_PVE_BACKUP_VMID") {
        // A guest the test backed up to a backup storage a moment ago.
        let vmid: u32 = vmid.parse().expect("a VMID");
        let one = p
            .poll(
                "proxmox_backup",
                json!({"node": p.node, "vmid": vmid}),
                &p.token,
            )
            .await;
        println!("guest {vmid}: {}", message(&one));
        assert_eq!(verdict(&one), None, "{}", message(&one));
        assert!(value(&one, "newest_age_h") < 1.0, "{}", message(&one));
        assert!(value(&one, "last_size_bytes") > 0.0);
        // Every other guest excluded: only the backed-up one is judged.
        if let Some(all) = p.truth("/cluster/resources?type=vm").await {
            let others: Vec<u64> = all
                .as_array()
                .expect("guest list")
                .iter()
                .filter_map(|g| g["vmid"].as_u64())
                .filter(|v| *v != u64::from(vmid))
                .collect();
            let only = p
                .poll(
                    "proxmox_backup",
                    json!({"node": p.node, "exclude_vmids": others}),
                    &p.token,
                )
                .await;
            println!("all but {vmid} excluded: {}", message(&only));
            assert_eq!(verdict(&only), None, "{}", message(&only));
            assert_eq!(value(&only, "guests_checked"), 1.0);
        }
    }
    if let Ok(vmid) = std::env::var("PROBEWARD_TEST_PVE_NO_BACKUP_VMID") {
        // A guest that was never backed up (or whose only backup failed).
        let vmid: u32 = vmid.parse().expect("a VMID");
        let none = p
            .poll(
                "proxmox_backup",
                json!({"node": p.node, "vmid": vmid}),
                &p.token,
            )
            .await;
        println!("guest {vmid}: {}", message(&none));
        assert_eq!(verdict(&none), Some(probeward_model::Health::Down));
        assert!(message(&none).starts_with("no successful backup in the last 14 days of"));
        assert_eq!(value(&none, "guests_without_backup"), 1.0);
    }
}

// ------------------------------------------------------------ Linux machines

fn ssh_credential() -> Option<(IpAddr, Credential)> {
    let host = var("PROBEWARD_TEST_SSH_HOST")?;
    let user = var("PROBEWARD_TEST_SSH_USER")?;
    let key = std::fs::read_to_string(var("PROBEWARD_TEST_SSH_KEY_FILE")?).ok()?;
    Some((
        host.parse().expect("PROBEWARD_TEST_SSH_HOST is an address"),
        Credential::SshKey {
            username: user,
            private_key: key,
            passphrase: None,
        },
    ))
}

fn snmp_credentials() -> Option<(IpAddr, Vec<Credential>)> {
    let host: IpAddr = var("PROBEWARD_TEST_SNMP_HOST")?
        .parse()
        .expect("PROBEWARD_TEST_SNMP_HOST is an address");
    let mut creds = Vec::new();
    if let Some(community) = var("PROBEWARD_TEST_SNMP_COMMUNITY") {
        creds.push(Credential::SnmpV2c { community });
    }
    if let (Some(user), Some(auth), Some(privacy)) = (
        var("PROBEWARD_TEST_SNMP_V3_USER"),
        var("PROBEWARD_TEST_SNMP_V3_AUTH"),
        var("PROBEWARD_TEST_SNMP_V3_PRIV"),
    ) {
        creds.push(Credential::SnmpV3 {
            username: user,
            level: SnmpV3Level::AuthPriv,
            auth_protocol: Some(SnmpAuthProtocol::Sha1),
            auth_password: Some(auth),
            priv_protocol: Some(SnmpPrivProtocol::Aes128),
            priv_password: Some(privacy),
        });
    }
    (!creds.is_empty()).then_some((host, creds))
}

#[tokio::test]
async fn ssh_sensors_on_a_linux_machine() {
    let Some((addr, cred)) = ssh_credential() else {
        println!(
            "ssh_sensors_on_a_linux_machine: PROBEWARD_TEST_SSH_HOST, _USER and _KEY_FILE (a readable file) \
             not set, live test not run"
        );
        return;
    };
    let run = |kind: &'static str, params: Value| {
        let cred = cred.clone();
        async move { build(kind, params).poll(&ctx(addr, Some(cred)), None).await }
    };
    for (kind, params) in [
        ("ssh_disk", json!({"mount": "/"})),
        ("ssh_inodes", json!({"mount": "/"})),
        ("ssh_load", json!({})),
        ("ssh_memory", json!({})),
        (
            "ssh_process",
            json!({"match_by": "name", "pattern": "sshd"}),
        ),
    ] {
        let out = run(kind, params).await;
        assert_channels_declared(kind, &out);
        println!("{kind}: {}", message(&out));
        assert!(
            matches!(out.outcome, probeward_model::PollOutcome::Ok { .. }),
            "{kind}: {}",
            message(&out)
        );
    }
    // Systemd is optional: a target without it must say so, not fail obscurely.
    let out = run("ssh_systemd", json!({"unit": "ssh.service"})).await;
    println!("ssh_systemd: {}", message(&out));
}

#[tokio::test]
async fn snmp_sensors_on_a_linux_machine() {
    let Some((addr, creds)) = snmp_credentials() else {
        println!(
            "snmp_sensors_on_a_linux_machine: PROBEWARD_TEST_SNMP_HOST with _COMMUNITY or with \
             _V3_USER, _V3_AUTH and _V3_PRIV not set, live test not run"
        );
        return;
    };
    for cred in creds {
        let kind_name = cred.kind();
        for (kind, params) in [
            ("snmp_cpu", json!({})),
            ("snmp_memory", json!({})),
            ("snmp_uptime", json!({})),
        ] {
            let out = build(kind, params)
                .poll(&ctx(addr, Some(cred.clone())), None)
                .await;
            assert_channels_declared(kind, &out);
            println!("{kind_name} {kind}: {}", message(&out));
            assert!(
                matches!(out.outcome, probeward_model::PollOutcome::Ok { .. }),
                "{kind_name} {kind}: {}",
                message(&out)
            );
        }
    }
}
