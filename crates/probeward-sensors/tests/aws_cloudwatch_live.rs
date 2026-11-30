//! The CloudWatch sensor against a CloudWatch-compatible endpoint: AWS Emulator, or any service
//! that speaks the same API. Set these to run it; without them each test prints one line saying
//! so and returns. The test seeds its own metrics (PutMetricData, signed by the same signer the
//! sensor uses) in a namespace of its own, and only reads otherwise.
//!
//! - `PROBEWARD_TEST_AWS_ENDPOINT`: the service's URL with an IP address as host, for example
//!   `https://192.0.2.10:9297`;
//! - `PROBEWARD_TEST_AWS_REGION`: the region to sign for, for example `us-east-1`;
//! - `PROBEWARD_TEST_AWS_KEY_ID` and `PROBEWARD_TEST_AWS_SECRET`: an access key the endpoint accepts;
//! - `PROBEWARD_TEST_AWS_PIN`: the SHA-256 fingerprint of its certificate, when that is
//!   self-signed (without it the system's trust store decides).
//!
//! The wrong-secret test expects the endpoint to check signatures. AWS Emulator does.

mod common;

use chrono::Utc;
use common::*;
use probeward_model::{Credential, FailureKind, Health, PollTarget};
use probeward_sensors::proto::sigv4::{Signer, Unsigned};
use probeward_sensors::proto::web::{WebBody, WebMethod, WebRequest};
use probeward_sensors::{Clients, PollContext, PollOutput};
use serde_json::{Value, json};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

struct Lab {
    endpoint: String,
    addr: IpAddr,
    port: u16,
    region: String,
    key_id: String,
    secret: String,
    pin: Option<String>,
    namespace: String,
}

fn lab(test: &str) -> Option<Lab> {
    let (Some(endpoint), Some(region), Some(key_id), Some(secret)) = (
        var("PROBEWARD_TEST_AWS_ENDPOINT"),
        var("PROBEWARD_TEST_AWS_REGION"),
        var("PROBEWARD_TEST_AWS_KEY_ID"),
        var("PROBEWARD_TEST_AWS_SECRET"),
    ) else {
        println!(
            "{test}: PROBEWARD_TEST_AWS_ENDPOINT/REGION/KEY_ID/SECRET not set, live CloudWatch test not run"
        );
        return None;
    };
    let url = url::Url::parse(&endpoint).expect("PROBEWARD_TEST_AWS_ENDPOINT must be a URL");
    let addr: IpAddr = url
        .host_str()
        .and_then(|h| h.parse().ok())
        .expect("PROBEWARD_TEST_AWS_ENDPOINT must have an IP address as host");
    Some(Lab {
        endpoint: endpoint.trim_end_matches('/').to_owned(),
        addr,
        port: url.port_or_known_default().expect("port"),
        region,
        key_id,
        secret,
        pin: var("PROBEWARD_TEST_AWS_PIN"),
        namespace: format!(
            "PwTest/{}-{}",
            std::process::id(),
            Utc::now().timestamp_millis()
        ),
    })
}

impl Lab {
    fn ctx(&self, key_id: &str, secret: &str) -> PollContext {
        PollContext {
            target: PollTarget {
                address: self.addr,
                hostname: None,
            },
            credential: Some(Credential::Aws {
                access_key_id: key_id.to_owned(),
                secret_access_key: secret.to_owned(),
                session_token: None,
            }),
            timeout: Duration::from_secs(15),
            now: Utc::now(),
            clients: Clients::system(),
        }
    }

    fn params(&self, queries: Value, look_back: u32) -> Value {
        let mut p = json!({
            "region": self.region,
            "endpoint": self.endpoint,
            "look_back_minutes": look_back,
            "queries": queries,
        });
        if let Some(pin) = &self.pin {
            p["tls_fingerprint"] = json!(pin);
        }
        p
    }

    async fn poll(&self, queries: Value, look_back: u32, secret: &str) -> PollOutput {
        build("aws_cloudwatch", self.params(queries, look_back))
            .poll(&self.ctx(&self.key_id, secret), None)
            .await
    }

    /// PutMetricData, signed here, so the test needs no AWS tool.
    async fn put(&self, metric: &str, dimensions: Value, points: &[(i64, f64)]) {
        let data: Vec<Value> = points
            .iter()
            .map(|(t, v)| {
                json!({"MetricName": metric, "Dimensions": dimensions, "Timestamp": t, "Value": v})
            })
            .collect();
        let payload = serde_json::to_vec(&json!({"Namespace": self.namespace, "MetricData": data}))
            .expect("json");
        let target = "GraniteServiceVersion20100801.PutMetricData";
        let url = url::Url::parse(&self.endpoint).expect("url");
        let host = format!("{}:{}", url.host_str().expect("host"), self.port);
        let signed = Signer {
            access_key_id: &self.key_id,
            secret_access_key: &self.secret,
            session_token: None,
            region: &self.region,
            service: "monitoring",
        }
        .sign(
            &Unsigned {
                method: "POST",
                host: &host,
                path: "/",
                query: "",
                headers: &[
                    ("content-type", "application/x-amz-json-1.0"),
                    ("x-amz-target", target),
                    ("x-amzn-query-mode", "true"),
                ],
                body: &payload,
            },
            Utc::now(),
        );
        let mut req = WebRequest::get(
            format!("{}/", self.endpoint),
            Duration::from_secs(15),
            1 << 20,
        );
        req.method = WebMethod::Post;
        req.connect_addr = Some(SocketAddr::new(self.addr, self.port));
        req.tls_fingerprint = self
            .pin
            .as_deref()
            .and_then(|p| probeward_sensors::proto::pin::normalise_fingerprint(p).ok());
        req.headers = vec![
            ("X-Amz-Target".into(), target.into()),
            ("x-amzn-query-mode".into(), "true".into()),
        ];
        req.headers.extend(signed.headers);
        req.body = Some(WebBody {
            content_type: "application/x-amz-json-1.0".into(),
            data: payload,
        });
        let resp = Clients::system()
            .web
            .request(&req)
            .await
            .expect("PutMetricData reached the endpoint");
        assert_eq!(resp.status, 200, "PutMetricData: {}", resp.text());
    }
}

fn query(ns: &str, key: &str, metric: &str, stat: &str, period: u32) -> Value {
    json!({"key": key, "namespace": ns, "metric_name": metric,
           "dimensions": [{"name": "Host", "value": "web1"}], "stat": stat, "period_secs": period})
}

#[tokio::test]
async fn a_metric_with_values_is_read() {
    let Some(lab) = lab("a_metric_with_values_is_read") else {
        return;
    };
    let now = Utc::now().timestamp();
    lab.put(
        "Requests",
        json!([{"Name": "Host", "Value": "web1"}]),
        &[(now - 60, 42.0)],
    )
    .await;
    let out = lab
        .poll(
            json!([query(&lab.namespace, "requests", "Requests", "Maximum", 60)]),
            10,
            &lab.secret,
        )
        .await;
    assert_eq!(value(&out, "requests"), 42.0, "{}", message(&out));
    assert_eq!(verdict(&out), None);
}

#[tokio::test]
async fn a_statistic_is_computed_over_its_period() {
    let Some(lab) = lab("a_statistic_is_computed_over_its_period") else {
        return;
    };
    // A whole five-minute bucket that has ended, so the datapoints cannot straddle two.
    let bucket = Utc::now().timestamp() / 300 * 300 - 300;
    lab.put(
        "Latency",
        json!([{"Name": "Host", "Value": "web1"}]),
        &[(bucket + 10, 1.0), (bucket + 20, 2.0), (bucket + 30, 6.0)],
    )
    .await;
    let queries = json!([
        query(&lab.namespace, "total", "Latency", "Sum", 300),
        query(&lab.namespace, "mean", "Latency", "Average", 300),
        query(&lab.namespace, "most", "Latency", "Maximum", 300),
        query(&lab.namespace, "count", "Latency", "SampleCount", 300),
    ]);
    let out = lab.poll(queries, 15, &lab.secret).await;
    assert_eq!(value(&out, "total"), 9.0, "{}", message(&out));
    assert_eq!(value(&out, "mean"), 3.0);
    assert_eq!(value(&out, "most"), 6.0);
    assert_eq!(value(&out, "count"), 3.0);
}

#[tokio::test]
async fn a_metric_with_no_data_is_unknown_and_says_why() {
    let Some(lab) = lab("a_metric_with_no_data_is_unknown_and_says_why") else {
        return;
    };
    // One that exists but is quiet in the window, and one that was never reported.
    let long_ago = Utc::now().timestamp() - 2 * 3600;
    lab.put(
        "Quiet",
        json!([{"Name": "Host", "Value": "web1"}]),
        &[(long_ago, 5.0)],
    )
    .await;
    let queries = json!([
        query(&lab.namespace, "quiet", "Quiet", "Sum", 60),
        query(&lab.namespace, "never", "NeverReported", "Sum", 60),
    ]);
    let out = lab.poll(queries, 5, &lab.secret).await;
    assert!(is_unknown(&out, "quiet"), "{:?}", channels(&out));
    assert!(is_unknown(&out, "never"));
    let text = message(&out);
    assert!(
        text.contains("never: ") && text.contains("does not exist"),
        "{text}"
    );
    assert_eq!(verdict(&out), Some(Health::Warning), "{text}");
}

#[tokio::test]
async fn a_wrong_secret_is_an_authentication_failure() {
    let Some(lab) = lab("a_wrong_secret_is_an_authentication_failure") else {
        return;
    };
    let wrong = format!("{}-wrong", lab.secret);
    let out = lab
        .poll(
            json!([query(&lab.namespace, "requests", "Requests", "Sum", 60)]),
            5,
            &wrong,
        )
        .await;
    let (kind, text) = failure(&out);
    assert_eq!(kind, FailureKind::AuthFailed, "{text}");
    assert!(text.contains("SignatureDoesNotMatch"), "{text}");
    assert!(
        !text.contains(&lab.secret) && !text.contains(&wrong),
        "{text}"
    );
}

#[tokio::test]
async fn an_unknown_key_id_is_an_authentication_failure() {
    let Some(lab) = lab("an_unknown_key_id_is_an_authentication_failure") else {
        return;
    };
    let out = build(
        "aws_cloudwatch",
        lab.params(
            json!([query(&lab.namespace, "requests", "Requests", "Sum", 60)]),
            5,
        ),
    )
    .poll(&lab.ctx("AKIAUNKNOWNKEY00000", &lab.secret), None)
    .await;
    let (kind, text) = failure(&out);
    assert_eq!(kind, FailureKind::AuthFailed, "{text}");
}
