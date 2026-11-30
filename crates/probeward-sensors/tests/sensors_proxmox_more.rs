//! `proxmox_backup` and `proxmox_cluster`.
//!
//! The guest list, the backup task history and logs, and the standalone cluster answer are
//! recordings of a Proxmox VE 9.1 host (real `vzdump` runs of its test containers, one of them
//! failing). The clustered `/cluster/status` answers are recordings of a three-node Proxmox VE 9.3
//! cluster in three states: healthy, one node shut down, and two nodes shut down (quorum lost).

mod common;

use common::*;
use probeward_model::{Credential, FailureKind, Health};
use probeward_sensors::proto::web::WebResponse;
use probeward_sensors::testing::{FakeWeb, Fakes, web_response};
use serde_json::{Value, json};
use std::sync::Arc;

const TOKEN: &str = "monitor@pve!probeward=00000000-0000-0000-0000-000000000000";
const BASE: &str = "https://192.0.2.10:8006/api2/json";

fn secret() -> Credential {
    Credential::Secret {
        value: TOKEN.into(),
    }
}

fn pve(routes: &[(&str, &str)]) -> Fakes {
    let mut web = FakeWeb::default();
    for (path, body) in routes {
        web = web.ok(&format!("{BASE}{path}"), body);
    }
    let mut f = Fakes::new();
    f.web = Arc::new(web);
    f
}

async fn run(kind: &str, params: Value, f: &Fakes) -> probeward_sensors::PollOutput {
    build(kind, params)
        .poll(&f.ctx(Some(secret()), t0()), None)
        .await
}

const RESOURCES: &str = "/cluster/resources?type=vm";
// The recording's clock zero is `t0()`; the default history is 14 days.
const HISTORY_SINCE: u64 = 1_800_000_000 - 14 * 86_400;

/// The upids of the three recorded tasks, newest first.
const UPID_FAILED: &str =
    "UPID%3Apve%3A00000003%3A00000003%3A00000003%3Avzdump%3A9001%3Amonitor%40pve%3A";
const UPID_MULTI: &str =
    "UPID%3Apve%3A00000002%3A00000002%3A00000002%3Avzdump%3A%3Amonitor%40pve%3A";
const UPID_SINGLE: &str =
    "UPID%3Apve%3A00000001%3A00000001%3A00000001%3Avzdump%3A9000%3Amonitor%40pve%3A";

fn tasks_path(since: u64) -> String {
    format!("/nodes/pve/tasks?typefilter=vzdump&limit=500&since={since}")
}

fn log_path(upid: &str) -> String {
    format!("/nodes/pve/tasks/{upid}/log?start=0&limit=5000")
}

/// The host as recorded: two backups (a single-guest one of 9000 and a job of 9000 and 9002),
/// and a backup of 9001 that failed at once. Guests 100, 101 and the rest were never backed up.
fn backups(since: u64) -> Fakes {
    pve(&[
        (RESOURCES, &fixture("proxmox/cluster-resources-vm.json")),
        (&tasks_path(since), &fixture("proxmox/backup-tasks.json")),
        (
            &log_path(UPID_SINGLE),
            &fixture("proxmox/backup-log-single.json"),
        ),
        (
            &log_path(UPID_MULTI),
            &fixture("proxmox/backup-log-multi.json"),
        ),
        (
            &log_path(UPID_FAILED),
            &fixture("proxmox/backup-log-failed.json"),
        ),
    ])
}

async fn run_at(kind: &str, params: Value, f: &Fakes, secs: i64) -> probeward_sensors::PollOutput {
    build(kind, params)
        .poll(&f.ctx(Some(secret()), at(secs)), None)
        .await
}

// ---------------------------------------------------------------------------- backup

#[tokio::test]
async fn one_guest_reads_the_age_and_size_of_its_newest_backup() {
    let f = backups(HISTORY_SINCE + 3600);
    // An hour after the recording. The newest successful backup of guest 9000 is the one in the
    // job of 9000 and 9002 (it started 47 seconds before the recording moment), not the older
    // single-guest one; its size is in the job's log, as Proxmox rounded it.
    let out = run_at(
        "proxmox_backup",
        json!({"node": "pve", "vmid": 9000}),
        &f,
        3600,
    )
    .await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert!((value(&out, "newest_age_h") - 3647.0 / 3600.0).abs() < 1e-9);
    assert_eq!(value(&out, "last_size_bytes"), 214.0 * 1024.0 * 1024.0);
    assert_eq!(value(&out, "guests_checked"), 1.0);
    assert_eq!(value(&out, "guests_without_backup"), 0.0);
    // The failed backup was of another guest: it is not this guest's failure.
    assert_eq!(value(&out, "failed_jobs"), 0.0);
    assert_eq!(value(&out, "last_job_ok"), 1.0);
    assert_eq!(
        message(&out),
        "newest backup of test-debian (9000) finished 1.0 h ago, last backup about 214 MiB; \
         no failed job in 48 h"
    );
    assert_channels_declared("proxmox_backup", &out);

    // 9002 was only ever in the job.
    let out = run_at(
        "proxmox_backup",
        json!({"node": "pve", "vmid": 9002}),
        &backups(HISTORY_SINCE),
        0,
    )
    .await;
    assert_eq!(value(&out, "last_size_bytes"), 8.0 * 1024.0 * 1024.0);
    assert!(
        message(&out).contains("test-rocky (9002) finished 0.0 h ago"),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn a_guest_whose_only_job_failed_has_no_backup_and_the_failure_is_counted() {
    let f = backups(HISTORY_SINCE);
    let out = run_at(
        "proxmox_backup",
        json!({"node": "pve", "vmid": 9001}),
        &f,
        0,
    )
    .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(is_unknown(&out, "newest_age_h"));
    assert_eq!(value(&out, "guests_without_backup"), 1.0);
    assert_eq!(value(&out, "failed_jobs"), 1.0);
    assert_eq!(value(&out, "last_job_ok"), 0.0);
    assert_eq!(
        message(&out),
        "no successful backup in the last 14 days of test-alpine (9001); 1 failed job(s) in 48 h"
    );
    // A guest that was never in a job.
    let out = run_at("proxmox_backup", json!({"node": "pve", "vmid": 102}), &f, 0).await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(
        message(&out).starts_with("no successful backup in the last 14 days of vm-desktop (102)")
    );
}

#[tokio::test]
async fn all_guests_of_a_node_are_judged_by_the_stalest_and_exclusions_are_honoured() {
    let f = backups(HISTORY_SINCE);
    let out = run_at("proxmox_backup", json!({"node": "pve"}), &f, 0).await;
    // Eleven guests on the recorded host; nine have no successful backup.
    assert_eq!(verdict(&out), Some(Health::Down));
    assert_eq!(value(&out, "guests_checked"), 11.0);
    assert_eq!(value(&out, "guests_without_backup"), 9.0);
    let m = message(&out);
    assert!(
        m.contains("of ct-gateway (100), vm-router (101), vm-desktop (102)"),
        "{m}"
    );
    assert!(m.contains("and 4 more"), "{m}");

    // The guests that are deliberately not backed up are listed, and the rest is judged.
    let out = run_at(
        "proxmox_backup",
        json!({"node": "pve", "exclude_vmids": [100, 101, 102, 103, 104, 105, 106, 107, 9001]}),
        &backups(HISTORY_SINCE + 3600),
        3600,
    )
    .await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(value(&out, "guests_checked"), 2.0);
    assert_eq!(value(&out, "guests_without_backup"), 0.0);
    assert!((value(&out, "newest_age_h") - 3647.0 / 3600.0).abs() < 1e-9);
    // The failed backup of the excluded guest still counts as a failed job of the node.
    assert_eq!(value(&out, "failed_jobs"), 1.0);
    assert!(
        message(&out)
            .starts_with("2 guests backed up, the stalest is test-debian (9000) at 1.0 h ago"),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn a_backup_older_than_the_history_window_is_no_backup() {
    // Fifteen days later nothing in the recording is inside 14 days any more.
    let later = 15 * 86_400;
    let f = backups(HISTORY_SINCE + later as u64);
    let out = run_at(
        "proxmox_backup",
        json!({"node": "pve", "vmid": 9000}),
        &f,
        later,
    )
    .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(
        message(&out).starts_with("no successful backup in the last 14 days of test-debian (9000)")
    );
    // With a longer history the same backup is found and is 15 days old.
    let f = backups(1_800_000_000 + later as u64 - 30 * 86_400);
    let out = run_at(
        "proxmox_backup",
        json!({"node": "pve", "vmid": 9000, "history_days": 30}),
        &f,
        later,
    )
    .await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert!((value(&out, "newest_age_h") - (later as f64 - -47.0) / 3600.0).abs() < 1e-6);
}

#[tokio::test]
async fn the_sensor_reads_only_what_a_pveauditor_token_can_read() {
    // Recorded with a PVEAuditor token: the backup storage's content listing is empty although
    // backups exist there, because backup volumes are hidden from a user without VM.Backup on
    // the guest or Datastore.Allocate on the storage. So the sensor must not depend on it.
    let listing: Value =
        serde_json::from_str(&fixture("proxmox/backup-content-auditor.json")).expect("json");
    assert_eq!(listing["data"], json!([]));
    let f = backups(HISTORY_SINCE);
    let _ = run_at("proxmox_backup", json!({"node": "pve"}), &f, 0).await;
    for r in f.web.requests() {
        assert!(!r.url.contains("/content"), "{}", r.url);
        assert!(!r.url.contains("/storage"), "{}", r.url);
    }
}

#[tokio::test]
async fn templates_are_not_expected_to_have_backups() {
    let mut doc: Value =
        serde_json::from_str(&fixture("proxmox/cluster-resources-vm.json")).expect("json");
    for g in doc["data"].as_array_mut().expect("list") {
        if g["vmid"].as_u64() != Some(9000) && g["vmid"].as_u64() != Some(9002) {
            g["template"] = json!(1);
        }
    }
    let f = pve(&[
        (RESOURCES, &doc.to_string()),
        (
            &tasks_path(HISTORY_SINCE),
            &fixture("proxmox/backup-tasks.json"),
        ),
        (
            &log_path(UPID_MULTI),
            &fixture("proxmox/backup-log-multi.json"),
        ),
    ]);
    let out = run_at("proxmox_backup", json!({"node": "pve"}), &f, 0).await;
    assert_eq!(verdict(&out), None, "{}", message(&out));
    assert_eq!(value(&out, "guests_checked"), 2.0);
}

#[tokio::test]
async fn backup_failures_name_their_cause() {
    let f = backups(HISTORY_SINCE);
    let (k, m) = failure(&run("proxmox_backup", json!({"node": "pve", "vmid": 999}), &f).await);
    assert_eq!(k, FailureKind::Protocol);
    assert!(m.contains("no guest with id 999 on node \"pve\""), "{m}");

    // A token that may not read the task history.
    let mut denied = Fakes::new();
    denied.web = Arc::new(
        FakeWeb::default()
            .ok(
                &format!("{BASE}{RESOURCES}"),
                &fixture("proxmox/cluster-resources-vm.json"),
            )
            .route(
                &format!("{BASE}{}", tasks_path(HISTORY_SINCE)),
                Ok(web_response(
                    403,
                    &fixture("proxmox/error-no-privilege.json"),
                )),
            ),
    );
    let (k, m) = failure(
        &run_at(
            "proxmox_backup",
            json!({"node": "pve", "vmid": 9000}),
            &denied,
            0,
        )
        .await,
    );
    assert_eq!(k, FailureKind::AuthFailed);
    assert!(m.contains("Permission check failed"), "{m}");
    assert!(!m.contains("00000000-0000"));
}

#[test]
fn backup_parameters_are_validated_with_clear_messages() {
    let r = probeward_sensors::Registry::new();
    let msg = |p: Value| {
        r.validate("proxmox_backup", &p)
            .expect_err("refused")
            .to_string()
    };
    assert!(
        r.validate("proxmox_backup", &json!({"node": "pve"}))
            .is_ok()
    );
    assert!(msg(json!({})).contains("node"));
    assert!(msg(json!({"node": "a/b"})).contains("node"));
    assert!(msg(json!({"node": "pve", "vmid": 5})).contains("vmid"));
    assert!(msg(json!({"node": "pve", "lookback_hours": 0})).contains("lookback_hours"));
    assert!(msg(json!({"node": "pve", "lookback_hours": 721})).contains("lookback_hours"));
    assert!(msg(json!({"node": "pve", "history_days": 0})).contains("history_days"));
    assert!(msg(json!({"node": "pve", "history_days": 91})).contains("history_days"));
    assert!(msg(json!({"node": "pve", "exclude_vmids": [3]})).contains("exclude_vmids"));
    let both = msg(json!({"node": "pve", "vmid": 100, "exclude_vmids": [101]}));
    assert!(
        both.contains("exclude_vmids") && both.contains("all-guests"),
        "{both}"
    );
    assert!(msg(json!({"node": "pve", "bogus": 1})).contains("bogus"));
    // `storage` is gone: the sensor does not read storage content.
    assert!(msg(json!({"node": "pve", "storage": "local"})).contains("storage"));
    let a = r
        .identity_key("proxmox_backup", &json!({"node": "pve"}))
        .expect("key");
    let b = r
        .identity_key(
            "proxmox_backup",
            &json!({"node": "pve", "lookback_hours": 24}),
        )
        .expect("key");
    let c = r
        .identity_key("proxmox_backup", &json!({"node": "pve", "vmid": 100}))
        .expect("key");
    assert_eq!(a, b);
    assert_ne!(a, c);
}

// --------------------------------------------------------------------------- cluster

#[tokio::test]
async fn a_single_node_is_healthy_and_standalone() {
    let f = pve(&[(
        "/cluster/status",
        &fixture("proxmox/cluster-status-standalone.json"),
    )]);
    let out = run("proxmox_cluster", json!({}), &f).await;
    assert_eq!(verdict(&out), None);
    assert_eq!(value(&out, "clustered"), 0.0);
    assert_eq!(value(&out, "nodes_online"), 1.0);
    assert_eq!(value(&out, "nodes_offline"), 0.0);
    assert!(is_unknown(&out, "quorate") && is_unknown(&out, "nodes_expected"));
    assert_eq!(
        message(&out),
        "pve is a standalone node, not part of a cluster"
    );
    assert_channels_declared("proxmox_cluster", &out);
}

/// The recorded `/cluster/status` of the three-node cluster in one of its states.
fn cluster(state: &str) -> Fakes {
    pve(&[(
        "/cluster/status",
        &fixture(&format!("proxmox/cluster-status-{state}.json")),
    )])
}

#[tokio::test]
async fn a_cluster_with_quorum_and_every_node_is_up() {
    let out = run("proxmox_cluster", json!({}), &cluster("healthy")).await;
    assert_eq!(verdict(&out), None);
    assert_eq!(
        (
            value(&out, "clustered"),
            value(&out, "quorate"),
            value(&out, "nodes_expected"),
            value(&out, "nodes_online"),
            value(&out, "nodes_offline")
        ),
        (1.0, 1.0, 3.0, 3.0, 0.0)
    );
    assert_eq!(message(&out), "cluster lab has quorum, all 3 nodes online");
    assert_channels_declared("proxmox_cluster", &out);
}

#[tokio::test]
async fn an_offline_node_is_a_warning_while_quorum_holds() {
    let out = run("proxmox_cluster", json!({}), &cluster("one-offline")).await;
    assert_eq!(verdict(&out), Some(Health::Warning));
    assert_eq!(
        (
            value(&out, "quorate"),
            value(&out, "nodes_online"),
            value(&out, "nodes_offline")
        ),
        (1.0, 2.0, 1.0)
    );
    assert_eq!(
        message(&out),
        "cluster lab has quorum, but a node is offline: node2"
    );
    assert_channels_declared("proxmox_cluster", &out);
}

#[tokio::test]
async fn lost_quorum_is_down_and_names_the_nodes_in_a_fixed_order() {
    let out = run("proxmox_cluster", json!({}), &cluster("quorum-lost")).await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert_eq!(
        (
            value(&out, "quorate"),
            value(&out, "nodes_online"),
            value(&out, "nodes_offline")
        ),
        (0.0, 1.0, 2.0)
    );
    assert_eq!(
        message(&out),
        "cluster lab has lost quorum: 1 of 3 nodes online"
    );

    // The cluster lists its nodes in a different order each time (the recording of the lost
    // quorum has node3 before node2), and the message of nodes being down must not change with
    // it, or every poll would look like a new event. Quorum is put back by hand here.
    let mut doc: Value =
        serde_json::from_str(&fixture("proxmox/cluster-status-quorum-lost.json")).expect("json");
    doc["data"][0]["quorate"] = json!(1);
    let held = pve(&[("/cluster/status", &doc.to_string())]);
    let out = run("proxmox_cluster", json!({}), &held).await;
    assert_eq!(
        message(&out),
        "cluster lab has quorum, but nodes are offline: node2, node3"
    );
}

#[tokio::test]
async fn cluster_failures_name_their_cause() {
    let mut f = Fakes::new();
    f.web = Arc::new(FakeWeb::default().route(
        &format!("{BASE}/cluster/status"),
        Ok(WebResponse {
            status: 401,
            ..web_response(401, "")
        }),
    ));
    let (k, m) = failure(&run("proxmox_cluster", json!({}), &f).await);
    assert_eq!(k, FailureKind::AuthFailed);
    assert!(m.contains("Proxmox refused the token"), "{m}");
    let none = build("proxmox_cluster", json!({}))
        .poll(&f.ctx(None, t0()), None)
        .await;
    assert_eq!(failure(&none).0, FailureKind::Config);
    let r = probeward_sensors::Registry::new();
    assert!(r.validate("proxmox_cluster", &json!({"port": 0})).is_err());
    assert!(
        r.validate("proxmox_cluster", &json!({"node": "pve"}))
            .is_err()
    );
}
