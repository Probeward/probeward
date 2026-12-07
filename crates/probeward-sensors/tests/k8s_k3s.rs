//! The six Kubernetes sensors against a single-node k3s cluster that the test starts in a Docker
//! container, through the real client and the read-only service account of
//! `docs/sensors/kubernetes.md`. `tests/containers/k3s/cluster.sh` starts the cluster, creates the
//! account from the YAML of that page and waits until the workloads of `scenarios.yaml` are in
//! their states: a healthy deployment, a stalled rollout, a crash loop, a container killed for
//! memory, a bound and a pending claim, two cron jobs of which one fails, a pod that cannot be
//! scheduled, and the one node cordoned.
//!
//! Starting the cluster takes a minute or two, so the test runs only when `PROBEWARD_TEST_K3S=1`
//! (`just k3s-test` sets it); without it the test prints one line and returns. When it is set and
//! Docker is missing the test fails, unless `PROBEWARD_SKIP_DAEMON_TESTS=1` asks for a skip.
//! `PROBEWARD_TEST_K3S_CPUS` limits the container's CPUs (default 2). The container is removed
//! when the test ends, whether it passed or panicked.

mod common;

use chrono::Utc;
use common::daemons::{find_binary, unavailable};
use common::*;
use probeward_model::{Credential, FailureKind, Health, PollOutcome, PollTarget};
use probeward_sensors::{Clients, PollContext, PollOutput};
use serde_json::{Value, json};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const NS: &str = "pwlab";
const NODE: &str = "k8s-cp1";
const GIB: f64 = 1_073_741_824.0;

fn script() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/containers/k3s/cluster.sh")
}

/// The container, removed when dropped: at the end of the test, and when it panics.
struct Guard {
    name: String,
}

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", "-v", &self.name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

struct Cluster {
    guard: Guard,
    // Holds the token and the authority; deleted with the cluster.
    _dir: tempfile::TempDir,
    addr: IpAddr,
    port: u16,
    token: String,
    ca: String,
}

/// Starts the cluster, or says why not: `None` means the test should return.
fn start() -> Option<Cluster> {
    if std::env::var("PROBEWARD_TEST_K3S").ok().as_deref() != Some("1") {
        println!("k3s_scenarios: PROBEWARD_TEST_K3S not set to 1, k3s test not run");
        return None;
    }
    let docker_runs = find_binary("docker").is_some_and(|d| {
        Command::new(d)
            .args(["info", "--format", "{{.ServerVersion}}"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    });
    if !docker_runs {
        unavailable(
            "docker",
            "Install Docker, and start its daemon, to run the k3s cluster container.",
        );
        return None;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let guard = Guard {
        name: format!("probeward-k3s-test-{}-{nanos:x}", std::process::id()),
    };
    let dir = tempfile::tempdir().expect("temporary directory");
    let started = Instant::now();
    let status = Command::new("sh")
        .arg(script())
        .args(["start", &guard.name])
        .arg(dir.path())
        .stdin(Stdio::null())
        .status()
        .expect("run cluster.sh");
    assert!(status.success(), "cluster.sh start failed: {status}");
    println!("k3s_scenarios: cluster ready in {:?}", started.elapsed());
    let read = |f: &str| {
        std::fs::read_to_string(dir.path().join(f))
            .unwrap_or_else(|e| panic!("{f}: {e}"))
            .trim()
            .to_owned()
    };
    let url = url::Url::parse(&read("url")).expect("the cluster's URL");
    let addr = url
        .host_str()
        .and_then(|h| h.parse().ok())
        .expect("an address as host");
    Some(Cluster {
        addr,
        port: url.port().expect("a port"),
        token: read("token"),
        ca: read("ca.crt"),
        _dir: dir,
        guard,
    })
}

impl Cluster {
    /// kubectl in the container, as the cluster's administrator: only to change the cluster
    /// between polls, never to read what a sensor reads.
    fn kubectl(&self, args: &[&str]) -> String {
        let out = Command::new("docker")
            .args(["exec", &self.guard.name, "kubectl"])
            .args(args)
            .stdin(Stdio::null())
            .output()
            .expect("run docker exec");
        assert!(
            out.status.success(),
            "kubectl {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    async fn poll_as(
        &self,
        kind: &str,
        params: Value,
        token: &str,
        ca: Option<String>,
        previous: Option<Value>,
    ) -> PollOutput {
        let mut p = params;
        p["port"] = json!(self.port);
        let ctx = PollContext {
            target: PollTarget {
                address: self.addr,
                hostname: None,
            },
            credential: Some(Credential::Kubernetes {
                token: token.to_owned(),
                ca_certificate: ca,
            }),
            timeout: Duration::from_secs(20),
            now: Utc::now(),
            clients: Clients::system(),
        };
        let o = build(kind, p).poll(&ctx, previous).await;
        let shown = format!("{:?}", o.outcome);
        assert!(!shown.contains(&self.token), "the token is in the output");
        assert!(!shown.contains(token), "the token is in the output");
        o
    }

    async fn poll(&self, kind: &str, params: Value, previous: Option<Value>) -> PollOutput {
        let o = self
            .poll_as(kind, params, &self.token, Some(self.ca.clone()), previous)
            .await;
        assert_channels_declared(kind, &o);
        o
    }

    async fn ns_poll(&self, kind: &str, mut params: Value) -> PollOutput {
        params["namespace"] = json!(NS);
        self.poll(kind, params, None).await
    }
}

#[tokio::test]
async fn k3s_scenarios() {
    let Some(c) = start() else {
        return;
    };
    let started = Instant::now();
    cluster(&c).await;
    node(&c).await;
    workload(&c).await;
    pod(&c).await;
    pvc(&c).await;
    cronjob(&c).await;
    println!("k3s_scenarios: sensors polled in {:?}", started.elapsed());
}

async fn cluster(c: &Cluster) {
    let o = c.poll("k8s_cluster", json!({}), None).await;
    let m = message(&o);
    assert_eq!(value(&o, "ready"), 1.0, "{m}");
    assert_eq!(value(&o, "checks_failing"), 0.0, "{m}");
    // The image is pinned to k3s v1.37.
    assert_eq!(value(&o, "minor_version"), 37.0, "{m}");
    assert!(value(&o, "cert_days_remaining") > 300.0, "{m}");
    assert_eq!(value(&o, "nodes_total"), 1.0, "{m}");
    assert_eq!(value(&o, "nodes_not_ready"), 0.0, "{m}");
    assert_eq!(value(&o, "nodes_cordoned"), 1.0, "{m}");
    assert!(m.contains(NODE), "{m}");
    // pending-pod and the two replicas of web-stalled.
    assert!(value(&o, "pods_pending") >= 3.0, "{m}");
    assert!(m.contains("pending-pod"), "{m}");
    // cluster.sh waited for metrics-server.
    let cpu = value(&o, "cpu_used_pct");
    let mem = value(&o, "mem_used_pct");
    assert!(cpu > 0.0 && cpu <= 100.0, "{m}");
    assert!(mem > 0.0 && mem <= 100.0, "{m}");
    println!("k8s_cluster: {m}");

    let o = c.poll("k8s_cluster", json!({"namespace": NS}), None).await;
    let m = message(&o);
    assert!(value(&o, "pods_pending") >= 3.0, "{m}");
    assert!(m.contains(&format!("in {NS} ")), "{m}");
    assert!(!m.contains(&format!("{NS}/")), "{m}");
    println!("k8s_cluster in {NS}: {m}");

    // The shape of a service account token, signed by nobody the server trusts.
    let wrong = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJub2JvZHkifQ.c2lnbmF0dXJl"; // gitleaks:allow
    let o = c
        .poll_as("k8s_cluster", json!({}), wrong, Some(c.ca.clone()), None)
        .await;
    let (kind, m) = failure(&o);
    assert_eq!(kind, FailureKind::AuthFailed, "{m}");
    assert!(m.contains("HTTP 401"), "{m}");
    println!("k8s_cluster, wrong token: {m}");

    // A real token of an account that no role is bound to.
    c.kubectl(&[
        "-n",
        "probeward",
        "create",
        "serviceaccount",
        "probeward-nobody",
    ]);
    let nobody = c.kubectl(&["-n", "probeward", "create", "token", "probeward-nobody"]);
    let o = c
        .poll_as("k8s_cluster", json!({}), &nobody, Some(c.ca.clone()), None)
        .await;
    let (kind, m) = failure(&o);
    assert_eq!(kind, FailureKind::AuthFailed, "{m}");
    assert!(m.contains("the service account may not "), "{m}");
    assert!(
        m.contains("(HTTP 403); add that permission to its role"),
        "{m}"
    );
    println!("k8s_cluster, no role: {m}");

    let key = rcgen::KeyPair::generate().expect("key");
    let other = rcgen::CertificateParams::new(vec!["someone-else".to_owned()])
        .expect("params")
        .self_signed(&key)
        .expect("certificate");
    let o = c
        .poll_as("k8s_cluster", json!({}), &c.token, Some(other.pem()), None)
        .await;
    match &o.outcome {
        PollOutcome::Failed { message, .. } => {
            assert!(message.to_lowercase().contains("certificate"), "{message}")
        }
        other => panic!("a server the authority did not sign was accepted: {other:?}"),
    }
}

async fn node(c: &Cluster) {
    let o = c.poll("k8s_node", json!({"node": NODE}), None).await;
    let m = message(&o);
    // Cordoned is the channel's warning limit, not the sensor's verdict.
    assert_eq!(verdict(&o), None, "{m}");
    assert_eq!(value(&o, "ready"), 1.0, "{m}");
    assert_eq!(value(&o, "cordoned"), 1.0, "{m}");
    assert!(
        m.contains("cordoned: no new pods are scheduled on it"),
        "{m}"
    );
    // A cordoned node keeps the pods it had.
    assert!(value(&o, "pods") >= 8.0, "{m}");
    assert!(value(&o, "cpu_used_pct") > 0.0, "{m}");
    assert!(value(&o, "mem_used_pct") > 0.0, "{m}");
    println!("k8s_node, cordoned: {m}");

    c.kubectl(&["uncordon", NODE]);
    let o = c.poll("k8s_node", json!({"node": NODE}), None).await;
    c.kubectl(&["cordon", NODE]);
    let m = message(&o);
    assert_eq!(verdict(&o), None, "{m}");
    assert_eq!(value(&o, "cordoned"), 0.0, "{m}");
    for k in ["memory_pressure", "disk_pressure", "pid_pressure"] {
        assert_eq!(value(&o, k), 0.0, "{k}: {m}");
    }
    assert!(value(&o, "pods_capacity") >= value(&o, "pods"), "{m}");
    assert!(
        m.starts_with(&format!("{NODE} is ready; schedulable;")),
        "{m}"
    );
    println!("k8s_node, schedulable: {m}");

    let o = c
        .poll("k8s_node", json!({"node": "no-such-node"}), None)
        .await;
    assert_eq!(verdict(&o), Some(Health::Down));
    assert!(is_unknown(&o, "ready"));
    assert!(
        message(&o).starts_with("there is no node no-such-node in the cluster"),
        "{}",
        message(&o)
    );
}

async fn workload(c: &Cluster) {
    let w = |kind: &str, name: &str| json!({"kind": kind, "name": name});

    let o = c.ns_poll("k8s_workload", w("deployment", "web-ok")).await;
    let m = message(&o);
    assert_eq!(verdict(&o), None, "{m}");
    for k in [
        "replicas_desired",
        "replicas_ready",
        "replicas_available",
        "replicas_updated",
    ] {
        assert_eq!(value(&o, k), 2.0, "{k}: {m}");
    }
    assert_eq!(value(&o, "rollout"), 0.0, "{m}");
    println!("k8s_workload web-ok: {m}");

    let o = c
        .ns_poll("k8s_workload", w("deployment", "web-stalled"))
        .await;
    let m = message(&o);
    assert_eq!(verdict(&o), Some(Health::Down), "{m}");
    assert_eq!(value(&o, "rollout"), 3.0, "{m}");
    assert_eq!(value(&o, "replicas_ready"), 0.0, "{m}");
    assert!(m.contains("rollout stalled: "), "{m}");
    // The kubelet tries the pull again between back-offs.
    assert!(
        m.contains("ImagePullBackOff") || m.contains("ErrImagePull"),
        "{m}"
    );
    println!("k8s_workload web-stalled: {m}");

    let o = c.ns_poll("k8s_workload", w("deployment", "web-zero")).await;
    let m = message(&o);
    assert_eq!(verdict(&o), None, "{m}");
    assert_eq!(value(&o, "replicas_desired"), 0.0, "{m}");
    assert_eq!(value(&o, "replicas_unready"), 0.0, "{m}");
    assert!(m.contains("scaled to 0"), "{m}");
    println!("k8s_workload web-zero: {m}");

    let o = c.ns_poll("k8s_workload", w("deployment", "crashy")).await;
    let m = message(&o);
    assert_eq!(verdict(&o), Some(Health::Down), "{m}");
    assert_eq!(value(&o, "replicas_desired"), 1.0, "{m}");
    assert_eq!(value(&o, "replicas_ready"), 0.0, "{m}");
    assert!(m.contains("not ready: crashy-"), "{m}");
    assert!(m.contains("restarts"), "{m}");
    println!("k8s_workload crashy: {m}");

    let o = c.ns_poll("k8s_workload", w("statefulset", "db")).await;
    let m = message(&o);
    assert_eq!(verdict(&o), None, "{m}");
    assert_eq!(value(&o, "replicas_ready"), 1.0, "{m}");
    assert_eq!(value(&o, "rollout"), 0.0, "{m}");
    println!("k8s_workload db: {m}");

    let o = c
        .ns_poll("k8s_workload", w("DaemonSet", "node-agent"))
        .await;
    let m = message(&o);
    assert_eq!(verdict(&o), None, "{m}");
    assert_eq!(value(&o, "replicas_desired"), 1.0, "{m}");
    assert_eq!(value(&o, "replicas_ready"), 1.0, "{m}");
    println!("k8s_workload node-agent: {m}");

    let o = c
        .ns_poll("k8s_workload", w("statefulset", "no-such-statefulset"))
        .await;
    assert_eq!(verdict(&o), Some(Health::Down));
    assert!(is_unknown(&o, "replicas_desired"));
}

async fn pod(c: &Cluster) {
    let p = json!({"namespace": NS, "selector": "app=web-ok"});
    let first = c.poll("k8s_pod", p.clone(), None).await;
    let m = message(&first);
    assert_eq!(verdict(&first), None, "{m}");
    assert_eq!(value(&first, "pods"), 2.0, "{m}");
    assert_eq!(value(&first, "pods_ready"), 2.0, "{m}");
    assert_eq!(value(&first, "problem"), 0.0, "{m}");
    assert!(value(&first, "memory_bytes") > 0.0, "{m}");
    assert!(is_unknown(&first, "restarts_new"), "{m}");
    let second = c.poll("k8s_pod", p, first.state.clone()).await;
    assert_eq!(value(&second, "restarts_new"), 0.0, "{}", message(&second));
    println!("k8s_pod web-ok: {}", message(&second));

    let o = c
        .ns_poll("k8s_pod", json!({"selector": "app=crashy"}))
        .await;
    let m = message(&o);
    assert!(value(&o, "restarts") >= 1.0, "{m}");
    assert_eq!(value(&o, "last_termination"), 2.0, "{m}");
    assert!(m.contains(" Error, exit code 1"), "{m}");
    // Between two back-offs the container runs for two seconds; otherwise it waits.
    let problem = value(&o, "problem");
    assert!(problem == 4.0 || problem == 0.0, "{m}");
    println!("k8s_pod crashy: {m}");

    let o = c.ns_poll("k8s_pod", json!({"selector": "app=oomer"})).await;
    let m = message(&o);
    assert_eq!(value(&o, "last_termination"), 3.0, "{m}");
    assert!(
        m.contains("OOMKilled (out of memory), exit code 137"),
        "{m}"
    );
    println!("k8s_pod oomer: {m}");

    let o = c
        .ns_poll("k8s_pod", json!({"selector": "app=web-stalled"}))
        .await;
    let m = message(&o);
    assert_eq!(verdict(&o), Some(Health::Down), "{m}");
    assert_eq!(value(&o, "problem"), 5.0, "{m}");
    assert_eq!(value(&o, "pods_pending"), 2.0, "{m}");
    println!("k8s_pod web-stalled: {m}");

    let o = c
        .ns_poll("k8s_pod", json!({"selector": "app=probeward-no-such-app"}))
        .await;
    assert_eq!(verdict(&o), Some(Health::Down));
    assert_eq!(
        message(&o),
        format!("no pod in {NS} matches app=probeward-no-such-app")
    );
}

async fn pvc(c: &Cluster) {
    let o = c.ns_poll("k8s_pvc", json!({"claim": "data-db-0"})).await;
    let m = message(&o);
    assert_eq!(verdict(&o), None, "{m}");
    assert_eq!(value(&o, "phase"), 1.0, "{m}");
    assert_eq!(value(&o, "capacity_bytes"), GIB, "{m}");
    assert_eq!(value(&o, "pods_mounting"), 1.0, "{m}");
    let used = value(&o, "used_bytes");
    let size = value(&o, "size_bytes");
    assert!(used > 0.0 && used < size, "{m}");
    // A local-path volume is a directory, so the kubelet reports the disk under it.
    assert!(size > 1.5 * GIB, "{m}");
    assert!(
        m.contains("the figures are those of the node's disk"),
        "{m}"
    );
    println!("k8s_pvc data-db-0: {m}");

    let o = c.ns_poll("k8s_pvc", json!({"claim": "orphan-claim"})).await;
    let m = message(&o);
    assert_eq!(verdict(&o), Some(Health::Down), "{m}");
    assert_eq!(value(&o, "phase"), 4.0, "{m}");
    assert!(m.contains("ProvisioningFailed"), "{m}");
    assert!(is_unknown(&o, "used_pct"), "{m}");
    println!("k8s_pvc orphan-claim: {m}");

    let o = c
        .ns_poll("k8s_pvc", json!({"claim": "probeward-no-such-claim"}))
        .await;
    assert_eq!(value(&o, "phase"), 0.0);
    assert_eq!(verdict(&o), Some(Health::Down));
}

async fn cronjob(c: &Cluster) {
    let o = c
        .ns_poll("k8s_cronjob", json!({"cronjob": "backup-ok"}))
        .await;
    let m = message(&o);
    assert_eq!(verdict(&o), None, "{m}");
    assert_eq!(value(&o, "last_run"), 1.0, "{m}");
    assert_eq!(value(&o, "suspended"), 0.0, "{m}");
    assert!(value(&o, "since_success_s") < 600.0, "{m}");
    println!("k8s_cronjob backup-ok: {m}");

    let o = c
        .ns_poll("k8s_cronjob", json!({"cronjob": "backup-fail"}))
        .await;
    let m = message(&o);
    assert_eq!(verdict(&o), Some(Health::Down), "{m}");
    assert_eq!(value(&o, "last_run"), 2.0, "{m}");
    assert!(m.contains("last run failed: backup-fail-"), "{m}");
    println!("k8s_cronjob backup-fail: {m}");

    let o = c
        .ns_poll("k8s_cronjob", json!({"cronjob": "probeward-no-such-job"}))
        .await;
    assert_eq!(value(&o, "last_run"), 0.0);
    assert_eq!(verdict(&o), Some(Health::Down));
}
