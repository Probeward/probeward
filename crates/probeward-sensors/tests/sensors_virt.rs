//! Proxmox VE and Redfish sensors against scripted answers.
//!
//! The Proxmox fixtures are recordings of a Proxmox VE 9.1 host, scrubbed (see
//! `fixtures/proxmox/README.md`), and of a three-node cluster for the answers of a node that is
//! down; the few answers neither could give (an inactive and a disabled storage) are written in
//! the tests and say so. `pve_live.rs` runs the
//! same sensors against a real host when one is configured. The Redfish sensor is also tested
//! against a real mockup server in `live.rs`.

mod common;

use common::*;
use probeward_model::{Credential, FailureKind, Health};
use probeward_sensors::ProtoError;
use probeward_sensors::proto::web::WebResponse;
use probeward_sensors::testing::{FakeWeb, Fakes, web_response};
use serde_json::{Value, json};
use std::sync::Arc;

const TOKEN: &str = "monitor@pve!probeward=00000000-0000-0000-0000-000000000000";

fn secret(v: &str) -> Credential {
    Credential::Secret { value: v.into() }
}

async fn run(
    kind: &str,
    params: Value,
    f: &Fakes,
    cred: Option<Credential>,
    secs: i64,
    prev: Option<Value>,
) -> probeward_sensors::PollOutput {
    build(kind, params).poll(&f.ctx(cred, at(secs)), prev).await
}

fn pve(routes: &[(&str, &str)]) -> Fakes {
    let mut web = FakeWeb::default();
    for (path, body) in routes {
        web = web.ok(&format!("https://192.0.2.10:8006/api2/json{path}"), body);
    }
    let mut f = Fakes::new();
    f.web = Arc::new(web);
    f
}

// ----------------------------------------------------------------------- node

fn recorded(rel: &str) -> Value {
    serde_json::from_str(&fixture(rel)).expect("fixture is JSON")
}

/// The entry of one guest in a recorded `/cluster/resources?type=vm` answer.
fn recorded_guest(doc: &Value, vmid: u64) -> Value {
    doc["data"]
        .as_array()
        .and_then(|a| a.iter().find(|g| g["vmid"] == vmid))
        .cloned()
        .expect("guest in the recording")
}

fn f64_of(v: &Value) -> f64 {
    v.as_f64().expect("number in the recording")
}

fn error_route(path: &str, status: u16, body: &str) -> Fakes {
    let mut f = Fakes::new();
    f.web = Arc::new(FakeWeb::default().route(
        &format!("https://192.0.2.10:8006/api2/json{path}"),
        Ok(web_response(status, body)),
    ));
    f
}

#[tokio::test]
async fn proxmox_node_online_and_offline() {
    let f = pve(&[("/nodes", &fixture("proxmox/nodes.json"))]);
    let out = run(
        "proxmox_node",
        json!({"node": "pve"}),
        &f,
        Some(secret(TOKEN)),
        0,
        None,
    )
    .await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(value(&out, "online"), 1.0);
    let n = &recorded("proxmox/nodes.json")["data"][0];
    assert_eq!(value(&out, "cpu_pct"), f64_of(&n["cpu"]) * 100.0);
    assert_eq!(value(&out, "mem_total_bytes"), 53_555_453_952.0);
    assert_eq!(
        value(&out, "mem_used_pct"),
        f64_of(&n["mem"]) / f64_of(&n["maxmem"]) * 100.0
    );
    assert_eq!(value(&out, "uptime_s"), f64_of(&n["uptime"]));
    // The root file system, as `df /` reported it when the answer was recorded.
    assert_eq!(value(&out, "disk_total_bytes"), 94_256_160_768.0);
    assert_eq!(value(&out, "disk_used_bytes"), f64_of(&n["disk"]));
    assert_eq!(
        value(&out, "disk_used_pct"),
        f64_of(&n["disk"]) / 94_256_160_768.0 * 100.0
    );
    assert!(
        message(&out).starts_with("pve is online, memory 6%, root disk 44%"),
        "{}",
        message(&out)
    );
    assert_channels_declared("proxmox_node", &out);

    // A node of the cluster that is down, as the cluster lists it: its name, status and the
    // sizes it had when it was last seen, but nothing it measures.
    let offline = pve(&[("/nodes", &fixture("proxmox/cluster-nodes-one-offline.json"))]);
    let off = run(
        "proxmox_node",
        json!({"node": "node2"}),
        &offline,
        Some(secret(TOKEN)),
        0,
        None,
    )
    .await;
    assert_eq!(verdict(&off), Some(Health::Down));
    assert_eq!(value(&off, "online"), 0.0);
    assert!(is_unknown(&off, "cpu_pct") && is_unknown(&off, "mem_used_pct"));
    assert!(is_unknown(&off, "uptime_s") && is_unknown(&off, "disk_used_pct"));
    assert_eq!(value(&off, "mem_total_bytes"), 3_047_424_000.0);
    assert_eq!(message(&off), "node2 is offline");
    assert_channels_declared("proxmox_node", &off);
    // The same cluster answer, read for a node that is up.
    let up = run(
        "proxmox_node",
        json!({"node": "node1"}),
        &offline,
        Some(secret(TOKEN)),
        0,
        None,
    )
    .await;
    assert_eq!(verdict(&up), None, "{}", message(&up));

    let none = run(
        "proxmox_node",
        json!({"node": "pve9"}),
        &f,
        Some(secret(TOKEN)),
        0,
        None,
    )
    .await;
    assert!(
        failure(&none)
            .1
            .contains("does not list a node named \"pve9\"")
    );
}

#[tokio::test]
async fn proxmox_node_seen_by_a_token_without_audit_rights_is_a_failure_naming_the_privilege() {
    // Recorded with a token that has no role: the node is listed, with no figures at all.
    let f = pve(&[("/nodes", &fixture("proxmox/nodes-no-audit.json"))]);
    let out = run(
        "proxmox_node",
        json!({"node": "pve"}),
        &f,
        Some(secret(TOKEN)),
        0,
        None,
    )
    .await;
    let (k, m) = failure(&out);
    assert_eq!(k, FailureKind::AuthFailed);
    assert!(m.contains("Sys.Audit") && m.contains("PVEAuditor"), "{m}");
    assert!(!m.contains("00000000-0000"));
}

#[tokio::test]
async fn proxmox_sends_the_token_in_the_documented_header_and_never_echoes_it() {
    let f = pve(&[("/nodes", &fixture("proxmox/nodes.json"))]);
    let out = run(
        "proxmox_node",
        json!({"node": "pve"}),
        &f,
        Some(secret(TOKEN)),
        0,
        None,
    )
    .await;
    let req = &f.web.requests()[0];
    assert!(
        req.headers
            .contains(&("Authorization".into(), format!("PVEAPIToken={TOKEN}")))
    );
    assert_eq!(req.url, "https://192.0.2.10:8006/api2/json/nodes");
    assert!(req.verify_tls);
    assert!(!format!("{out:?}{req:?}").contains("00000000-0000"));
    // A self-signed certificate is accepted only when the sensor says so.
    let _ = run(
        "proxmox_node",
        json!({"node": "pve", "verify_tls": false}),
        &f,
        Some(secret(TOKEN)),
        0,
        None,
    )
    .await;
    assert!(!f.web.requests()[1].verify_tls);
}

#[tokio::test]
async fn proxmox_credential_problems() {
    let f = pve(&[("/nodes", &fixture("proxmox/nodes.json"))]);
    let p = json!({"node": "pve"});
    assert_eq!(
        failure(&run("proxmox_node", p.clone(), &f, None, 0, None).await).0,
        FailureKind::Config
    );
    let (k, m) = failure(
        &run(
            "proxmox_node",
            p.clone(),
            &f,
            Some(secret("just-a-password")),
            0,
            None,
        )
        .await,
    );
    assert_eq!(k, FailureKind::Config);
    assert!(m.contains("user@realm!tokenid=secret"), "{m}");
    // A wrong, expired or revoked token, or one of another realm, all get the same empty
    // HTTP 401 from the real host.
    let denied = error_route("/nodes", 401, "");
    let (k, m) = failure(
        &run(
            "proxmox_node",
            p.clone(),
            &denied,
            Some(secret(TOKEN)),
            0,
            None,
        )
        .await,
    );
    assert_eq!(k, FailureKind::AuthFailed);
    assert!(
        m.contains("expired or been revoked") && m.contains("realm"),
        "{m}"
    );
    assert!(!m.contains("00000000-0000"));
    // The API is down.
    let mut down = Fakes::new();
    down.web = Arc::new(FakeWeb::default().route(
        "https://192.0.2.10:8006/api2/json/nodes",
        Err(ProtoError::unreachable(
            "cannot connect: connection refused",
        )),
    ));
    assert_eq!(
        failure(&run("proxmox_node", p, &down, Some(secret(TOKEN)), 0, None).await).0,
        FailureKind::Unreachable
    );
}

// ---------------------------------------------------------------------- guest

#[tokio::test]
async fn proxmox_guest_vm_and_container_and_rates() {
    let url = "/cluster/resources?type=vm";
    let f = pve(&[(url, &fixture("proxmox/cluster-resources-vm.json"))]);
    let before = recorded("proxmox/cluster-resources-vm.json");
    let first = run(
        "proxmox_guest",
        json!({"vmid": 9000}),
        &f,
        Some(secret(TOKEN)),
        0,
        None,
    )
    .await;
    let g = recorded_guest(&before, 9000);
    assert_eq!(verdict(&first), None);
    assert_eq!(value(&first, "status"), 1.0);
    assert_eq!(value(&first, "cpu_pct"), f64_of(&g["cpu"]) * 100.0);
    assert_eq!(value(&first, "mem_total_bytes"), 536_870_912.0);
    assert_eq!(
        value(&first, "mem_used_pct"),
        f64_of(&g["mem"]) / 536_870_912.0 * 100.0
    );
    // A container's disk use is a measurement: it matched `df` inside it.
    assert_eq!(value(&first, "disk_total_bytes"), 3_094_126_592.0);
    assert_eq!(value(&first, "disk_used_bytes"), f64_of(&g["disk"]));
    assert!(
        is_unknown(&first, "net_in_bps"),
        "the first poll has no rate"
    );
    assert!(
        message(&first).contains("lxc test-debian (9000) on pve is running"),
        "{}",
        message(&first)
    );
    assert_channels_declared("proxmox_guest", &first);

    // Twenty-nine seconds later (the guests' own uptime says so) the counters have moved.
    let after = recorded("proxmox/cluster-resources-vm-later.json");
    let g2 = recorded_guest(&after, 9000);
    let dt = f64_of(&g2["uptime"]) - f64_of(&g["uptime"]);
    assert_eq!(dt, 29.0);
    let f2 = pve(&[(url, &fixture("proxmox/cluster-resources-vm-later.json"))]);
    let second = run(
        "proxmox_guest",
        json!({"vmid": 9000}),
        &f2,
        Some(secret(TOKEN)),
        29,
        first.state.clone(),
    )
    .await;
    let rate = |a: &Value, b: &Value, key: &str| (f64_of(&b[key]) - f64_of(&a[key])) / dt;
    assert_eq!(
        value(&second, "net_in_bps"),
        rate(&g, &g2, "netin") * 8.0,
        "{}",
        message(&second)
    );
    assert_eq!(value(&second, "net_out_bps"), rate(&g, &g2, "netout") * 8.0);
    assert_eq!(value(&second, "disk_write_bps"), rate(&g, &g2, "diskwrite"));
    assert_eq!(value(&second, "disk_read_bps"), 0.0);
    assert!(value(&second, "net_in_bps") > 0.0);

    // The guest restarted: its counters start again and the rate is unknown, not negative.
    let mut doc = after.clone();
    for e in doc["data"].as_array_mut().expect("list") {
        if e["vmid"] == 9000 {
            e["netin"] = json!(1000);
        }
    }
    let f3 = pve(&[(url, &doc.to_string())]);
    let third = run(
        "proxmox_guest",
        json!({"vmid": 9000}),
        &f3,
        Some(secret(TOKEN)),
        58,
        second.state.clone(),
    )
    .await;
    assert!(is_unknown(&third, "net_in_bps"));
}

#[tokio::test]
async fn proxmox_virtual_machine_has_no_disk_use() {
    // The cluster list gives every virtual machine a disk use of 0, running or not, and its boot
    // disk's size as the size. Reporting 0 B used of 32 GiB would be a lie.
    let f = pve(&[(
        "/cluster/resources?type=vm",
        &fixture("proxmox/cluster-resources-vm.json"),
    )]);
    let out = run(
        "proxmox_guest",
        json!({"vmid": 101}),
        &f,
        Some(secret(TOKEN)),
        0,
        None,
    )
    .await;
    assert_eq!(verdict(&out), None);
    assert!(
        message(&out).contains("qemu vm-router (101) on pve is running"),
        "{}",
        message(&out)
    );
    assert_eq!(value(&out, "disk_total_bytes"), 34_359_738_368.0);
    assert!(is_unknown(&out, "disk_used_bytes"));
    assert!(value(&out, "mem_used_pct") > 0.0);
}

#[tokio::test]
async fn a_guest_on_a_crashed_node_is_unknown_not_running() {
    // Recorded after a node was powered off without warning: the cluster still lists its
    // container as running, with the figures it had, and says only in the node list that the
    // node is offline.
    let f = pve(&[
        (
            "/cluster/resources?type=vm",
            &fixture("proxmox/cluster-resources-vm-crashed-node.json"),
        ),
        (
            "/cluster/resources?type=node",
            &fixture("proxmox/cluster-resources-node-crashed-node.json"),
        ),
    ]);
    let listed = recorded_guest(
        &recorded("proxmox/cluster-resources-vm-crashed-node.json"),
        101,
    );
    assert_eq!(listed["status"], "running");
    let out = run(
        "proxmox_guest",
        json!({"vmid": 101}),
        &f,
        Some(secret(TOKEN)),
        0,
        None,
    )
    .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert_eq!(value(&out, "status"), 3.0);
    for key in ["cpu_pct", "mem_used_pct", "mem_used_bytes", "uptime_s"] {
        assert!(is_unknown(&out, key), "{key}");
    }
    assert!(is_unknown(&out, "net_in_bps") && is_unknown(&out, "disk_read_bps"));
    assert_eq!(
        message(&out),
        "lxc ct-two (101) on node2 cannot be read: node2 is offline"
    );
    assert_channels_declared("proxmox_guest", &out);
    // A guest on a node that is up is read as before.
    let fine = run(
        "proxmox_guest",
        json!({"vmid": 100}),
        &f,
        Some(secret(TOKEN)),
        0,
        None,
    )
    .await;
    assert_eq!(verdict(&fine), None);
    assert_eq!(value(&fine, "status"), 1.0);
    assert_eq!(message(&fine), "lxc ct-one (100) on node1 is running");
}

#[tokio::test]
async fn proxmox_guest_stopped_missing_and_expected_stopped() {
    let f = pve(&[(
        "/cluster/resources?type=vm",
        &fixture("proxmox/cluster-resources-vm.json"),
    )]);
    for vmid in [102, 103] {
        let down = run(
            "proxmox_guest",
            json!({"vmid": vmid}),
            &f,
            Some(secret(TOKEN)),
            0,
            None,
        )
        .await;
        assert_eq!(
            (verdict(&down), value(&down, "status")),
            (Some(Health::Down), 0.0),
            "{vmid}"
        );
        assert!(is_unknown(&down, "cpu_pct") && is_unknown(&down, "mem_used_pct"));
        assert!(is_unknown(&down, "uptime_s") && is_unknown(&down, "disk_used_bytes"));
        assert!(message(&down).ends_with("is stopped"), "{}", message(&down));
    }
    let fine = run(
        "proxmox_guest",
        json!({"vmid": 102, "expect_running": false}),
        &f,
        Some(secret(TOKEN)),
        0,
        None,
    )
    .await;
    assert_eq!(verdict(&fine), None);
    let missing = run(
        "proxmox_guest",
        json!({"vmid": 999}),
        &f,
        Some(secret(TOKEN)),
        0,
        None,
    )
    .await;
    let (k, m) = failure(&missing);
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("no guest with id 999"), "{m}");
    // A token with no role sees no guests at all, which reads the same as a deleted guest.
    let blind = pve(&[(
        "/cluster/resources?type=vm",
        &fixture("proxmox/cluster-resources-vm-no-audit.json"),
    )]);
    let (k, m) = failure(
        &run(
            "proxmox_guest",
            json!({"vmid": 100}),
            &blind,
            Some(secret(TOKEN)),
            0,
            None,
        )
        .await,
    );
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("VM.Audit"), "{m}");
    let r = probeward_sensors::Registry::new();
    assert!(r.validate("proxmox_guest", &json!({"vmid": 5})).is_err());
    assert!(r.validate("proxmox_guest", &json!({})).is_err());
}

// -------------------------------------------------------------------- storage

#[tokio::test]
async fn proxmox_storage_usage_inactive_and_hostile_names() {
    let f = pve(&[
        (
            "/nodes/pve/storage/local/status",
            &fixture("proxmox/storage-status-local.json"),
        ),
        (
            "/nodes/pve/storage/local-lvm/status",
            &fixture("proxmox/storage-status-local-lvm.json"),
        ),
    ]);
    let out = run(
        "proxmox_storage",
        json!({"node": "pve", "storage": "local"}),
        &f,
        Some(secret(TOKEN)),
        0,
        None,
    )
    .await;
    assert_eq!(verdict(&out), None);
    // `used` over `total`, as the host's own `df` reported it when the answer was recorded.
    assert_eq!(value(&out, "total_bytes"), 94_256_160_768.0);
    assert_eq!(value(&out, "used_bytes"), 41_178_177_536.0);
    assert_eq!(value(&out, "free_bytes"), 48_242_999_296.0);
    assert_eq!(
        value(&out, "used_pct"),
        41_178_177_536.0 / 94_256_160_768.0 * 100.0
    );
    assert_eq!(value(&out, "active"), 1.0);
    assert_eq!(message(&out), "storage local: 44% used");
    assert_channels_declared("proxmox_storage", &out);

    let lvm = run(
        "proxmox_storage",
        json!({"node": "pve", "storage": "local-lvm"}),
        &f,
        Some(secret(TOKEN)),
        0,
        None,
    )
    .await;
    assert_eq!(value(&lvm, "total_bytes"), 394_222_632_960.0);
    assert_eq!(message(&lvm), "storage local-lvm: 56% used");

    // An inactive and a disabled storage answer with fewer fields: written by hand, since the
    // recorded host has neither.
    let inactive = pve(&[(
        "/nodes/pve/storage/nfs/status",
        r#"{"data":{"active":0,"enabled":1,"type":"nfs"}}"#,
    )]);
    let out = run(
        "proxmox_storage",
        json!({"node": "pve", "storage": "nfs"}),
        &inactive,
        Some(secret(TOKEN)),
        0,
        None,
    )
    .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(is_unknown(&out, "used_pct"));
    assert!(message(&out).contains("not active"));
    let disabled = pve(&[(
        "/nodes/pve/storage/nfs/status",
        r#"{"data":{"active":0,"enabled":0,"type":"nfs"}}"#,
    )]);
    let out = run(
        "proxmox_storage",
        json!({"node": "pve", "storage": "nfs"}),
        &disabled,
        Some(secret(TOKEN)),
        0,
        None,
    )
    .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert_eq!(message(&out), "storage nfs is disabled");

    // Names go into a URL path, so anything that could change the path is refused.
    let r = probeward_sensors::Registry::new();
    for bad in ["../x", "a/b", "a?b", "a b", "", "a#b", "%2e%2e"] {
        assert!(
            r.validate("proxmox_storage", &json!({"node": "pve", "storage": bad}))
                .is_err(),
            "{bad}"
        );
        assert!(
            r.validate("proxmox_node", &json!({"node": bad})).is_err(),
            "{bad}"
        );
    }
}

#[tokio::test]
async fn proxmox_refusals_carry_the_explanation_the_host_gave() {
    let run_storage = |path: &str, status: u16, rel: &str, storage: &str, node: &str| {
        let f = error_route(path, status, &fixture(rel));
        let (storage, node) = (storage.to_owned(), node.to_owned());
        async move {
            failure(
                &run(
                    "proxmox_storage",
                    json!({"node": node, "storage": storage}),
                    &f,
                    Some(secret(TOKEN)),
                    0,
                    None,
                )
                .await,
            )
        }
    };
    // A token without Datastore.Audit: HTTP 403 and the privilege that is missing.
    let (k, m) = run_storage(
        "/nodes/pve/storage/local/status",
        403,
        "proxmox/error-no-privilege.json",
        "local",
        "pve",
    )
    .await;
    assert_eq!(k, FailureKind::AuthFailed);
    assert!(
        m.contains("Permission check failed (/storage/local, Datastore.Audit"),
        "{m}"
    );
    assert!(!m.contains('\n'), "{m:?}");
    // A storage that does not exist: HTTP 400.
    let (k, m) = run_storage(
        "/nodes/pve/storage/nosuch/status",
        400,
        "proxmox/error-no-such-storage.json",
        "nosuch",
        "pve",
    )
    .await;
    assert_eq!(k, FailureKind::Protocol);
    assert!(
        m.contains("HTTP 400") && m.contains("No such storage"),
        "{m}"
    );
    // A node name the host cannot resolve: HTTP 500.
    let (k, m) = run_storage(
        "/nodes/pve2/storage/local/status",
        500,
        "proxmox/error-wrong-node.json",
        "local",
        "pve2",
    )
    .await;
    assert_eq!(k, FailureKind::Protocol);
    assert!(
        m.contains("HTTP 500") && m.contains("hostname lookup 'pve2' failed"),
        "{m}"
    );
    // A body that is not Proxmox's JSON still gives the status.
    let f = error_route(
        "/nodes/pve/storage/local/status",
        502,
        "<html>bad gateway</html>",
    );
    let (_, m) = failure(
        &run(
            "proxmox_storage",
            json!({"node": "pve", "storage": "local"}),
            &f,
            Some(secret(TOKEN)),
            0,
            None,
        )
        .await,
    );
    assert_eq!(m, "the Proxmox API answered HTTP 502");
}

#[tokio::test]
async fn proxmox_permission_failure_on_one_node_is_unreachable_not_a_crash() {
    let mut f = Fakes::new();
    f.web = Arc::new(FakeWeb::default().route(
        "https://192.0.2.10:8006/api2/json/nodes/pve3/storage/local/status",
        Ok(WebResponse {
            status: 595,
            ..web_response(595, "")
        }),
    ));
    let out = run(
        "proxmox_storage",
        json!({"node": "pve3", "storage": "local"}),
        &f,
        Some(secret(TOKEN)),
        0,
        None,
    )
    .await;
    assert_eq!(failure(&out).0, FailureKind::Unreachable);
}

// ---------------------------------------------------------------------- Redfish

const BASE: &str = "https://192.0.2.10:443";

fn health(h: &str) -> Value {
    json!({"State": "Enabled", "Health": h, "HealthRollup": h})
}

/// A one-system, one-chassis controller. `tweak` can damage parts of it.
fn redfish_docs(tweak: impl FnOnce(&mut Vec<(String, Value)>)) -> Fakes {
    let mut docs: Vec<(String, Value)> = vec![
        (
            "/redfish/v1/Systems".into(),
            json!({"Members": [{"@odata.id": "/redfish/v1/Systems/1"}]}),
        ),
        (
            "/redfish/v1/Systems/1".into(),
            json!({"Id": "1", "Name": "Main", "PowerState": "On", "Status": health("OK")}),
        ),
        (
            "/redfish/v1/Chassis".into(),
            json!({"Members": [{"@odata.id": "/redfish/v1/Chassis/1"}]}),
        ),
        (
            "/redfish/v1/Chassis/1".into(),
            json!({"Id": "1", "Name": "Chassis", "Status": health("OK"),
            "Thermal": {"@odata.id": "/redfish/v1/Chassis/1/Thermal"}, "Power": {"@odata.id": "/redfish/v1/Chassis/1/Power"}}),
        ),
        (
            "/redfish/v1/Chassis/1/Thermal".into(),
            json!({
            "Temperatures": [
                {"Name": "CPU1 Temp", "ReadingCelsius": 41, "Status": {"State": "Enabled", "Health": "OK"}},
                {"Name": "Intake Temp", "ReadingCelsius": 25, "Status": {"State": "Enabled", "Health": "OK"}},
                {"Name": "CPU2 Temp", "Status": {"State": "Disabled"}}],
            "Fans": [
                {"Name": "Fan A", "Reading": 2100, "ReadingUnits": "RPM", "Status": {"State": "Enabled", "Health": "OK"}},
                {"Name": "Fan B", "Reading": 1900, "ReadingUnits": "RPM", "Status": {"State": "Enabled", "Health": "OK"}}]}),
        ),
        (
            "/redfish/v1/Chassis/1/Power".into(),
            json!({
            "PowerControl": [{"PowerConsumedWatts": 312}],
            "PowerSupplies": [
                {"Name": "PSU 1", "Status": {"State": "Enabled", "Health": "OK"}},
                {"Name": "PSU 2", "Status": {"State": "Enabled", "Health": "OK"}},
                {"Name": "PSU 3", "Status": {"State": "Absent"}}]}),
        ),
    ];
    tweak(&mut docs);
    let mut web = FakeWeb::default();
    for (path, doc) in docs {
        web = web.ok(&format!("{BASE}{path}"), &doc.to_string());
    }
    let mut f = Fakes::new();
    f.web = Arc::new(web);
    f
}

fn set(docs: &mut [(String, Value)], path: &str, f: impl FnOnce(&mut Value)) {
    let d = docs.iter_mut().find(|(p, _)| p == path).expect("path");
    f(&mut d.1);
}

#[tokio::test]
async fn redfish_healthy_server() {
    let f = redfish_docs(|_| {});
    let out = run("redfish", json!({}), &f, Some(secret("admin:pw")), 0, None).await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(value(&out, "health"), 0.0);
    assert_eq!(value(&out, "power_on"), 1.0);
    assert_eq!(value(&out, "temp_max_c"), 41.0);
    assert_eq!(value(&out, "fan_min_reading"), 1900.0);
    assert_eq!(value(&out, "power_watts"), 312.0);
    assert_eq!(
        value(&out, "temps_unhealthy")
            + value(&out, "fans_unhealthy")
            + value(&out, "psus_unhealthy"),
        0.0
    );
    assert_channels_declared("redfish", &out);
    // Basic authentication, with the login encoded and never printed.
    let req = &f.web.requests()[0];
    assert!(
        req.headers
            .contains(&("Authorization".into(), "Basic YWRtaW46cHc=".into()))
    );
    assert!(!format!("{req:?}{out:?}").contains("YWRtaW46cHc="));
    // No per-part channels unless asked for.
    assert!(
        !channels(&out)
            .keys()
            .any(|k| k.starts_with("fan_a") || k.starts_with("psu_"))
    );
}

#[tokio::test]
async fn redfish_components_become_channels_when_asked() {
    let f = redfish_docs(|_| {});
    let out = run(
        "redfish",
        json!({"components": true}),
        &f,
        Some(secret("admin:pw")),
        0,
        None,
    )
    .await;
    let c = channels(&out);
    assert_eq!(c["temp_cpu1_temp"], Some(41.0));
    assert_eq!(c["temp_intake_temp"], Some(25.0));
    assert_eq!(c["fan_fan_a"], Some(2100.0));
    assert_eq!(c["psu_psu_1"], Some(0.0));
    assert!(
        !c.contains_key("psu_psu_3"),
        "an empty bay is not a power supply"
    );
    assert!(
        !c.contains_key("temp_cpu2_temp"),
        "a disabled sensor has no reading"
    );
}

#[tokio::test]
async fn redfish_warning_critical_psu_fan_and_power_off() {
    let f = redfish_docs(|d| {
        set(d, "/redfish/v1/Chassis/1/Power", |p| {
            p["PowerSupplies"][1]["Status"]["Health"] = json!("Critical")
        });
        set(d, "/redfish/v1/Chassis/1", |c| {
            c["Status"]["HealthRollup"] = json!("Critical")
        });
    });
    let out = run("redfish", json!({}), &f, Some(secret("a:b")), 0, None).await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert_eq!(value(&out, "health"), 2.0);
    assert_eq!(value(&out, "psus_unhealthy"), 1.0);
    assert!(
        message(&out).contains("power supply PSU 2 is Critical"),
        "{}",
        message(&out)
    );

    let f = redfish_docs(|d| {
        set(d, "/redfish/v1/Chassis/1/Thermal", |t| {
            t["Fans"][0]["Status"]["Health"] = json!("Warning")
        });
    });
    let out = run("redfish", json!({}), &f, Some(secret("a:b")), 0, None).await;
    assert_eq!(verdict(&out), Some(Health::Warning));
    assert_eq!(value(&out, "fans_unhealthy"), 1.0);

    let f = redfish_docs(|d| {
        set(d, "/redfish/v1/Systems/1", |s| {
            s["PowerState"] = json!("Off")
        });
    });
    let out = run("redfish", json!({}), &f, Some(secret("a:b")), 0, None).await;
    assert_eq!(
        (verdict(&out), value(&out, "power_on")),
        (Some(Health::Down), 0.0)
    );
    assert!(message(&out).starts_with("the system is powered off"));
}

#[tokio::test]
async fn redfish_optional_resources_and_failures() {
    // A controller without the legacy Thermal and Power resources still reports health.
    let f = redfish_docs(|d| {
        set(d, "/redfish/v1/Chassis/1", |c| {
            c.as_object_mut().expect("object").remove("Thermal");
            c.as_object_mut().expect("object").remove("Power");
        });
    });
    let out = run("redfish", json!({}), &f, Some(secret("a:b")), 0, None).await;
    assert_eq!(value(&out, "health"), 0.0);
    assert!(is_unknown(&out, "temp_max_c"));
    // A linked resource that answers 404 is skipped, not an error.
    let mut f = redfish_docs(|_| {});
    f.web = Arc::new(FakeWeb::default().ok(&format!("{BASE}/redfish/v1/Systems"), r#"{"Members":[]}"#)
        .ok(&format!("{BASE}/redfish/v1/Chassis"), r#"{"Members":[{"@odata.id":"/redfish/v1/Chassis/1"}]}"#)
        .ok(&format!("{BASE}/redfish/v1/Chassis/1"), r#"{"Name":"C","Status":{"Health":"OK"},"Thermal":{"@odata.id":"/redfish/v1/Chassis/1/Thermal"}}"#)
        .route(&format!("{BASE}/redfish/v1/Chassis/1/Thermal"), Ok(web_response(404, "{}"))));
    assert_eq!(
        value(
            &run("redfish", json!({}), &f, Some(secret("a:b")), 0, None).await,
            "health"
        ),
        0.0
    );

    // Not a Redfish service.
    let mut f = Fakes::new();
    f.web = Arc::new(FakeWeb::default().route(
        &format!("{BASE}/redfish/v1/Systems"),
        Ok(web_response(404, "nope")),
    ));
    let (k, m) = failure(&run("redfish", json!({}), &f, Some(secret("a:b")), 0, None).await);
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("is this a Redfish service"), "{m}");
    // Wrong credential.
    let mut f = Fakes::new();
    f.web = Arc::new(FakeWeb::default().route(
        &format!("{BASE}/redfish/v1/Systems"),
        Ok(web_response(401, "{}")),
    ));
    assert_eq!(
        failure(&run("redfish", json!({}), &f, Some(secret("a:b")), 0, None).await).0,
        FailureKind::AuthFailed
    );
    // No credential, or a secret that is not user:password.
    let f = redfish_docs(|_| {});
    assert_eq!(
        failure(&run("redfish", json!({}), &f, None, 0, None).await).0,
        FailureKind::Config
    );
    assert_eq!(
        failure(&run("redfish", json!({}), &f, Some(secret("nocolon")), 0, None).await).0,
        FailureKind::Config
    );
}

#[tokio::test]
async fn redfish_session_login_uses_the_token_and_logs_out() {
    let sessions = format!("{BASE}/redfish/v1/SessionService/Sessions");
    let mut created = web_response(201, "{}");
    created.headers = vec![
        ("x-auth-token".into(), "tok-abc".into()),
        (
            "location".into(),
            "/redfish/v1/SessionService/Sessions/7".into(),
        ),
    ];
    let f = redfish_docs(|_| {});
    // Add the session routes to the scripted controller.
    let web = Arc::new(
        FakeWeb::default()
            .route(&sessions, Ok(created))
            .route(
                &format!("{BASE}/redfish/v1/SessionService/Sessions/7"),
                Ok(web_response(204, "")),
            )
            .route(
                &format!("{BASE}/redfish/v1/Systems"),
                Ok(web_response(200, r#"{"Members":[]}"#)),
            )
            .route(
                &format!("{BASE}/redfish/v1/Chassis"),
                Ok(web_response(200, r#"{"Members":[]}"#)),
            ),
    );
    let mut f2 = Fakes::new();
    f2.web = web.clone();
    drop(f);
    let out = run(
        "redfish",
        json!({"auth": "session"}),
        &f2,
        Some(secret("admin:pw")),
        0,
        None,
    )
    .await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    let seen = web.requests();
    // Login carries the credentials in the body and no Authorization header.
    assert_eq!(
        seen[0].method,
        probeward_sensors::proto::web::WebMethod::Post
    );
    assert!(seen[0].headers.iter().all(|(k, _)| k != "Authorization"));
    assert!(
        seen[0]
            .json_body
            .as_deref()
            .is_some_and(|b| b.contains("admin") && b.contains("pw"))
    );
    // Later requests carry the token, and the session is deleted at the end.
    assert!(
        seen[1]
            .headers
            .contains(&("X-Auth-Token".into(), "tok-abc".into()))
    );
    let last = seen.last().expect("requests");
    assert_eq!(
        last.method,
        probeward_sensors::proto::web::WebMethod::Delete
    );
    assert!(last.url.ends_with("/Sessions/7"));
    assert!(!format!("{out:?}").contains("tok-abc"));
}
