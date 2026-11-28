//! Against a real OpenTelemetry Collector in a container, which checks the wire format the
//! way a user's collector would. Skipped, with a message, when Docker is not available.

use crate::support::{Session, serial};
use std::process::Command;
use std::time::{Duration, Instant};

const IMAGE: &str = "otel/opentelemetry-collector:0.116.1";

const CONFIG: &str = "receivers:
  otlp:
    protocols:
      http:
        endpoint: 0.0.0.0:4318
exporters:
  debug:
    verbosity: detailed
service:
  telemetry:
    metrics:
      level: none
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [debug]
    metrics:
      receivers: [otlp]
      exporters: [debug]
    logs:
      receivers: [otlp]
      exporters: [debug]
";

struct Container(String);

impl Drop for Container {
    fn drop(&mut self) {
        let _ = Command::new("docker").args(["rm", "-f", &self.0]).output();
    }
}

fn docker(args: &[&str]) -> Option<String> {
    let out = Command::new("docker").args(args).output().ok()?;
    out.status.success().then(|| {
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
    })
}

#[tokio::test]
async fn a_real_collector_accepts_and_understands_all_three_signals() {
    let _serial = serial().await;
    if docker(&["info"]).is_none() {
        eprintln!("skipped: Docker is not available, so the collector end-to-end test cannot run");
        return;
    }
    if docker(&["image", "inspect", IMAGE]).is_none() && docker(&["pull", "-q", IMAGE]).is_none() {
        eprintln!("skipped: the image {IMAGE} is not present and cannot be pulled");
        return;
    }
    let dir = tempfile::tempdir().expect("dir");
    let cfg = dir.path().join("collector.yaml");
    std::fs::write(&cfg, CONFIG).expect("config");
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("port");
        l.local_addr().expect("addr").port()
    };
    let name = format!("probeward-otel-e2e-{}-{port}", std::process::id());
    let started = docker(&[
        "run",
        "-d",
        "--name",
        &name,
        "-p",
        &format!("127.0.0.1:{port}:4318"),
        "-v",
        &format!("{}:/etc/otelcol/config.yaml:ro", cfg.display()),
        IMAGE,
        "--config",
        "/etc/otelcol/config.yaml",
    ]);
    let container = Container(name.clone());
    assert!(started.is_some(), "the collector container did not start");
    let up = Instant::now();
    loop {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        assert!(
            up.elapsed() < Duration::from_secs(30),
            "the collector never listened"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;

    let endpoint = format!("http://127.0.0.1:{port}");
    let session = Session::start(&[
        ("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint.as_str()),
        ("OTEL_TRACES_SAMPLER", "always_on"),
        ("OTEL_BSP_SCHEDULE_DELAY", "50"),
        ("OTEL_METRIC_EXPORT_INTERVAL", "300"),
        ("OTEL_SERVICE_NAME", "probeward-e2e"),
        ("OTEL_EXPORTER_OTLP_HEADERS", "x-test=1"),
    ])
    .expect("telemetry starts");
    {
        let span = probeward_server::otel_span!(
            "e2e.span",
            probeward.test = "the-attribute",
            probeward.count = 7_i64
        );
        let _in = span.enter();
        tracing::warn!(detail = "the-detail", "hello from the end-to-end test");
    }
    probeward_server::telemetry::poll_finished("ping", "ok", 0.012);

    let mut seen = String::new();
    let wait = Instant::now();
    while wait.elapsed() < Duration::from_secs(20) {
        seen = docker(&["logs", &name]).unwrap_or_default();
        if seen.contains("e2e.span")
            && seen.contains("hello from the end-to-end test")
            && seen.contains("probeward.poll.duration")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    session.finish().await;
    let seen_final = docker(&["logs", &name]).unwrap_or(seen);
    drop(container);
    for want in [
        "e2e.span",
        "the-attribute",
        "service.name: Str(probeward-e2e)",
        "hello from the end-to-end test",
        "the-detail",
        "probeward.poll.duration",
        "probeward.build.info",
    ] {
        assert!(
            seen_final.contains(want),
            "{want} is not in the collector's output:\n{seen_final}"
        );
    }
    assert!(
        !seen_final.to_lowercase().contains("error"),
        "the collector reported an error:\n{seen_final}"
    );
}
