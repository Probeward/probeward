//! Discovery of a Kubernetes cluster through the API: a job takes a `kubernetes` credential and
//! the namespaces to read, refuses namespaces that cannot be, and applying a cluster's proposal
//! stores the credential that worked on the device, never its token in what is answered.

use crate::common::{App, R};
use crate::expect;
use axum::http::StatusCode;
use probeward_store::{DiscoveryJobId, DiscoveryStatus};
use serde_json::{Value, json};

const TOKEN: &str = "made-up-service-account-token-for-the-api-tests";

fn id(v: &Value) -> String {
    v["id"].as_str().unwrap_or_default().to_owned()
}

async fn kubernetes_credential(c: &mut crate::common::Client) -> String {
    let r = c
        .post(
            "/api/v1/credentials",
            json!({"name": "cluster reader", "credential": {"kind": "kubernetes", "token": TOKEN,
                   "ca_certificate": null}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    id(&r.json)
}

#[tokio::test]
async fn a_job_takes_a_kubernetes_credential_and_the_namespaces_to_read() -> R {
    let app = App::new().await;
    let mut c = app.admin().await;
    let cred = kubernetes_credential(&mut c).await;
    let ok = expect!(
        c.post(
            "/api/v1/discovery/jobs",
            json!({"ranges": ["192.0.2.50"], "credential_ids": [cred],
                   "options": {"kubernetes_namespaces": ["pwlab", "kube-system"],
                               "kubernetes_port": 443, "tcp_ports": [22, 443]}})
        )
        .await,
        StatusCode::CREATED
    );
    assert_eq!(ok.json["credential_ids"][0], cred);
    assert!(!ok.text.contains(TOKEN));
    // The runner reads the options from the stored job.
    let job = app
        .state
        .store
        .discovery()
        .job(DiscoveryJobId(id(&ok.json).parse()?))
        .await?;
    assert_eq!(
        job.options["kubernetes_namespaces"],
        json!(["pwlab", "kube-system"])
    );
    assert_eq!(job.options["kubernetes_port"], 443);

    // A name that is not a namespace's, too many of them, and port 0 are refused by field.
    let many: Vec<String> = (0..33).map(|i| format!("ns-{i}")).collect();
    for (options, field) in [
        (
            json!({"kubernetes_namespaces": ["pwlab", "Not/A_Namespace"]}),
            "options.kubernetes_namespaces[1]",
        ),
        (
            json!({"kubernetes_namespaces": many}),
            "options.kubernetes_namespaces",
        ),
        (json!({"kubernetes_port": 0}), "options.kubernetes_port"),
    ] {
        let bad = expect!(
            c.post(
                "/api/v1/discovery/jobs",
                json!({"ranges": ["192.0.2.50"], "credential_ids": [cred], "options": options})
            )
            .await,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            bad.json["error"]["fields"][0]["field"], field,
            "{}",
            bad.text
        );
    }
    // Credentials no discovery step uses are still refused, and the message lists Kubernetes.
    let smtp = expect!(
        c.post(
            "/api/v1/credentials",
            json!({"name": "mail", "credential": {"kind": "smtp", "username": "u", "password": "p"}})
        )
        .await,
        StatusCode::CREATED
    );
    let bad = expect!(
        c.post(
            "/api/v1/discovery/jobs",
            json!({"ranges": ["192.0.2.50"], "credential_ids": [id(&smtp.json)]})
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert!(
        bad.text
            .contains("SNMP, SSH, Windows, vSphere, TLS client, secret or Kubernetes credential"),
        "{}",
        bad.text
    );
    Ok(())
}

#[tokio::test]
async fn applying_a_cluster_stores_the_credential_and_skips_nodes_that_are_not_ready() -> R {
    let app = App::new().await;
    let mut c = app.admin().await;
    let cred = kubernetes_credential(&mut c).await;
    let job = expect!(
        c.post(
            "/api/v1/discovery/jobs",
            json!({"ranges": ["192.0.2.50"], "credential_ids": [cred]})
        )
        .await,
        StatusCode::CREATED
    );
    let job_id = DiscoveryJobId(id(&job.json).parse()?);
    let repo = app.state.store.discovery();
    let now = app.state.now();
    repo.start(job_id, now, 1).await?;
    // What the runtime stores for the lab cluster, in short: the port check, the cluster, two
    // nodes (one not ready, so not selected) and two workloads.
    let proposal = json!({
        "device": {"name": "192.0.2.50", "protocol": "http", "addons": ["Kubernetes cluster"],
                   "kubernetes_credential_id": cred},
        "sensors": [
            {"discovery_key": "tcp_port:6443", "kind": "tcp_port",
             "name": "Kubernetes API (TCP 6443)", "params": {"port": 6443}},
            {"discovery_key": "k8s_cluster", "kind": "k8s_cluster", "name": "Cluster",
             "params": {}},
            {"discovery_key": "k8s_node:k8s-w1", "kind": "k8s_node", "name": "Node k8s-w1",
             "params": {"node": "k8s-w1"}},
            {"discovery_key": "k8s_node:k8s-w2", "kind": "k8s_node", "name": "Node k8s-w2",
             "params": {"node": "k8s-w2"}, "selected": false},
            {"discovery_key": "k8s_workload:pwlab/deployment/web-ok", "kind": "k8s_workload",
             "name": "Deployment pwlab/web-ok",
             "params": {"namespace": "pwlab", "kind": "deployment", "name": "web-ok"}},
            {"discovery_key": "k8s_workload:pwlab/statefulset/db", "kind": "k8s_workload",
             "name": "StatefulSet pwlab/db",
             "params": {"namespace": "pwlab", "kind": "statefulset", "name": "db"}}
        ],
        "master_check": "tcp_port:6443",
        "checks": [{"check": "kubernetes", "ok": true,
                    "detail": "Kubernetes v1.37.3+k3s1: 2 node(s), 2 workload(s) read"}]
    });
    repo.record_result(
        job_id,
        "192.0.2.50".parse()?,
        true,
        &json!({}),
        &proposal,
        now,
    )
    .await?;
    repo.finish(job_id, now, DiscoveryStatus::Finished, None)
        .await?;

    let pv = expect!(
        c.get(&format!("/api/v1/discovery/jobs/{job_id}/preview"))
            .await,
        StatusCode::OK
    );
    let a = &pv.json["addresses"][0];
    assert_eq!(a["optional"], json!(["k8s_node:k8s-w2"]), "{}", pv.text);

    let r = expect!(
        c.post(&format!("/api/v1/discovery/jobs/{job_id}/apply"), json!({}))
            .await,
        StatusCode::OK
    );
    let applied = &r.json["applied"][0];
    assert_eq!(applied["sensors_created"], 5, "{}", r.text);
    assert_eq!(applied["credentials_set"], true);
    assert_eq!(applied["skipped"], json!([]), "{}", r.text);
    let device_id = applied["device_id"].as_str().unwrap_or_default().to_owned();
    let device = expect!(
        c.get(&format!("/api/v1/devices/{device_id}")).await,
        StatusCode::OK
    );
    assert_eq!(
        device.json["device"]["settings"]["kubernetes_credential"], cred,
        "{}",
        device.text
    );
    let tree = expect!(c.get("/api/v1/tree").await, StatusCode::OK);
    let mut names: Vec<&str> = tree.json["sensors"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter_map(|s| s["name"].as_str())
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "Cluster",
            "Deployment pwlab/web-ok",
            "Kubernetes API (TCP 6443)",
            "Node k8s-w1",
            "StatefulSet pwlab/db"
        ]
    );
    for text in [&pv.text, &r.text, &device.text, &tree.text] {
        assert!(!text.contains(TOKEN));
    }
    Ok(())
}
