//! The CloudWatch sensor against a scripted service that checks the SigV4 signature of every
//! request with the same signer the sensor uses. The shapes of the answers are those AWS
//! Emulator gave (see `aws_cloudwatch_live.rs`); the error answers of the real service are
//! written by hand here.

mod common;

use async_trait::async_trait;
use common::*;
use probeward_model::{Credential, FailureKind, Health, PollTarget};
use probeward_sensors::proto::sigv4::{Signer, Unsigned};
use probeward_sensors::proto::web::{WebClient, WebRequest, WebResponse};
use probeward_sensors::testing::web_response;
use probeward_sensors::{Clients, PollContext, ProtoError};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const KEY_ID: &str = "AKIDEXAMPLEKEY0001";
const SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
const TOKEN: &str = "FwoGZXIvYXdzEXAMPLETOKENVALUE";

/// Answers by operation, after checking the signature against `secret`.
struct Aws {
    secret: String,
    answers: Mutex<Vec<(String, WebResponse)>>,
    seen: Mutex<Vec<WebRequest>>,
}

impl Aws {
    fn new() -> Self {
        Self {
            secret: SECRET.into(),
            answers: Mutex::new(Vec::new()),
            seen: Mutex::new(Vec::new()),
        }
    }
    fn on(self, operation: &str, status: u16, body: Value) -> Self {
        let mut r = web_response(status, &body.to_string());
        if status >= 400 {
            r.headers
                .push(("content-type".into(), "application/x-amz-json-1.0".into()));
        }
        self.answers
            .lock()
            .expect("lock")
            .push((operation.to_owned(), r));
        self
    }
    fn requests(&self) -> Vec<WebRequest> {
        self.seen.lock().expect("lock").clone()
    }
}

fn header<'a>(req: &'a WebRequest, name: &str) -> Option<&'a str> {
    req.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

#[async_trait]
impl WebClient for Aws {
    async fn request(&self, req: &WebRequest) -> Result<WebResponse, ProtoError> {
        self.seen.lock().expect("lock").push(req.clone());
        let body = req.body.as_ref().expect("a body");
        let target = header(req, "x-amz-target").expect("a target");
        let date = header(req, "x-amz-date").expect("a date");
        let url = url::Url::parse(&req.url).expect("url");
        let host = match url.port() {
            Some(p) => format!("{}:{p}", url.host_str().expect("host")),
            None => url.host_str().expect("host").to_owned(),
        };
        // Recompute the signature as the service would, from what was sent.
        let when = chrono::NaiveDateTime::parse_from_str(date, "%Y%m%dT%H%M%SZ")
            .expect("amz date")
            .and_utc();
        let token = header(req, "x-amz-security-token");
        let auth = header(req, "authorization").expect("authorization");
        let region = auth
            .split("Credential=")
            .nth(1)
            .and_then(|c| c.split('/').nth(2))
            .expect("scope");
        let signer = Signer {
            access_key_id: KEY_ID,
            secret_access_key: &self.secret,
            session_token: token,
            region,
            service: "monitoring",
        };
        let signed = signer.sign(
            &Unsigned {
                method: "POST",
                host: &host,
                path: "/",
                query: "",
                headers: &[
                    ("content-type", body.content_type.as_str()),
                    ("x-amz-target", target),
                    ("x-amzn-query-mode", "true"),
                ],
                body: &body.data,
            },
            when,
        );
        let sent_key = auth.split("Credential=").nth(1).unwrap_or("");
        let mut answer = if !sent_key.starts_with(KEY_ID) {
            error_answer(
                403,
                "UnrecognizedClientException",
                "The security token included in the request is invalid.",
            )
        } else if !auth.ends_with(&format!("Signature={}", signed.signature)) {
            error_answer(
                403,
                "SignatureDoesNotMatch",
                "The request signature we calculated does not match the signature you provided.",
            )
        } else {
            let operation = target.rsplit('.').next().unwrap_or("");
            let answers = self.answers.lock().expect("lock");
            answers
                .iter()
                .find(|(o, _)| o == operation)
                .map(|(_, r)| r.clone())
                .unwrap_or_else(|| error_answer(400, "InvalidAction", "no such operation"))
        };
        answer.elapsed = Duration::from_millis(12);
        Ok(answer)
    }
}

fn error_answer(status: u16, kind: &str, message: &str) -> WebResponse {
    web_response(
        status,
        &json!({"__type": kind, "message": message}).to_string(),
    )
}

fn credential(secret: &str, token: Option<&str>) -> Credential {
    Credential::Aws {
        access_key_id: KEY_ID.into(),
        secret_access_key: secret.into(),
        session_token: token.map(str::to_owned),
    }
}

fn ctx(aws: &Arc<Aws>, credential: Option<Credential>) -> PollContext {
    let mut clients: Clients = probeward_sensors::testing::Fakes::new().clients();
    clients.web = aws.clone();
    PollContext {
        target: PollTarget {
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            hostname: None,
        },
        credential,
        timeout: Duration::from_secs(5),
        now: t0(),
        clients,
    }
}

fn params() -> Value {
    json!({
        "region": "eu-west-1",
        "queries": [
            {"key": "requests", "name": "Requests", "namespace": "App/Web", "metric_name": "Requests",
             "dimensions": [{"name": "Host", "value": "web1"}], "stat": "Sum", "period_secs": 300,
             "unit": "Count"},
            {"key": "cache_kb", "namespace": "App/Web", "metric_name": "CacheSize", "stat": "Average",
             "unit": "Kilobytes"},
        ]
    })
}

fn datapoints(id: &str, points: &[(f64, f64)]) -> Value {
    json!({
        "Id": id, "Label": "x", "StatusCode": "Complete", "Messages": [],
        "Timestamps": points.iter().map(|p| p.0).collect::<Vec<_>>(),
        "Values": points.iter().map(|p| p.1).collect::<Vec<_>>(),
    })
}

async fn poll(aws: &Arc<Aws>, p: Value, cred: Option<Credential>) -> probeward_sensors::PollOutput {
    build("aws_cloudwatch", p).poll(&ctx(aws, cred), None).await
}

fn healthy() -> Aws {
    Aws::new().on(
        "GetMetricData",
        200,
        json!({"MetricDataResults": [
            datapoints("q0", &[(1_799_999_700.0, 10.0), (1_799_999_400.0, 50.0)]),
            datapoints("q1", &[(1_799_999_940.0, 2.0)]),
        ], "Messages": []}),
    )
}

#[tokio::test]
async fn the_newest_datapoint_of_each_query_fills_its_channel_in_the_base_unit() {
    let aws = Arc::new(healthy());
    let out = poll(&aws, params(), Some(credential(SECRET, None))).await;
    assert_eq!(value(&out, "requests"), 10.0);
    // 2 kilobytes, reported in bytes.
    assert_eq!(value(&out, "cache_kb"), 2048.0);
    assert_eq!(value(&out, "response_ms"), 12.0);
    assert_eq!(verdict(&out), None);
    let sent = aws.requests();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].url, "https://monitoring.eu-west-1.amazonaws.com/");
    assert_eq!(
        sent[0].connect_addr.map(|a| a.to_string()).as_deref(),
        Some("192.0.2.10:443")
    );
    let body: Value =
        serde_json::from_slice(&sent[0].body.as_ref().expect("body").data).expect("json");
    assert_eq!(body["ScanBy"], "TimestampDescending");
    assert_eq!(body["EndTime"], 1_800_000_000);
    assert_eq!(body["StartTime"], 1_800_000_000 - 900);
    let q0 = &body["MetricDataQueries"][0]["MetricStat"];
    assert_eq!(q0["Metric"]["Namespace"], "App/Web");
    assert_eq!(q0["Metric"]["Dimensions"][0]["Name"], "Host");
    assert_eq!(
        (q0["Period"].as_u64(), q0["Stat"].as_str()),
        (Some(300), Some("Sum"))
    );
    // The credential's parts are not in the request's debug text, nor in the URL.
    let shown = format!("{:?}", sent[0]);
    for hidden in [SECRET, TOKEN] {
        assert!(!shown.contains(hidden), "{shown}");
    }
    assert!(!message(&out).contains(SECRET));
}

#[tokio::test]
async fn a_session_token_is_signed_and_sent() {
    let aws = Arc::new(healthy());
    let out = poll(&aws, params(), Some(credential(SECRET, Some(TOKEN)))).await;
    assert_eq!(value(&out, "requests"), 10.0);
    assert_eq!(
        header(&aws.requests()[0], "x-amz-security-token"),
        Some(TOKEN)
    );
}

#[tokio::test]
async fn an_endpoint_override_sets_the_url_and_the_connection_port() {
    let aws = Arc::new(healthy());
    let mut p = params();
    p["endpoint"] = json!("https://192.0.2.10:9297");
    let out = poll(&aws, p, Some(credential(SECRET, None))).await;
    assert_eq!(value(&out, "requests"), 10.0);
    let sent = aws.requests();
    assert_eq!(sent[0].url, "https://192.0.2.10:9297/");
    assert_eq!(
        sent[0].connect_addr.map(|a| a.to_string()).as_deref(),
        Some("192.0.2.10:9297")
    );
}

#[tokio::test]
async fn no_datapoint_in_the_window_is_unknown_never_zero() {
    let aws = Arc::new(
        Aws::new()
            .on(
                "GetMetricData",
                200,
                json!({"MetricDataResults": [
                    datapoints("q0", &[(1_799_999_700.0, 10.0)]),
                    datapoints("q1", &[]),
                ]}),
            )
            .on(
                "ListMetrics",
                200,
                json!({"Metrics": [{"Namespace": "App/Web", "MetricName": "CacheSize", "Dimensions": []}]}),
            ),
    );
    let out = poll(&aws, params(), Some(credential(SECRET, None))).await;
    assert_eq!(value(&out, "requests"), 10.0);
    assert!(is_unknown(&out, "cache_kb"));
    // The metric exists, it is only quiet: no warning.
    assert_eq!(verdict(&out), None);
    assert!(
        message(&out).contains("no datapoint in the last 15 minutes"),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn a_metric_that_does_not_exist_is_unknown_with_a_warning_and_the_reason() {
    let aws = Arc::new(
        Aws::new()
            .on(
                "GetMetricData",
                200,
                json!({"MetricDataResults": [datapoints("q0", &[(1.0, 1.0)]), datapoints("q1", &[])]}),
            )
            .on("ListMetrics", 200, json!({"Metrics": []})),
    );
    let out = poll(&aws, params(), Some(credential(SECRET, None))).await;
    assert!(is_unknown(&out, "cache_kb"));
    assert_eq!(verdict(&out), Some(Health::Warning));
    assert!(
        message(&out).contains("does not exist in region eu-west-1"),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn a_metric_with_other_dimensions_says_which() {
    let aws = Arc::new(
        Aws::new()
            .on(
                "GetMetricData",
                200,
                json!({"MetricDataResults": [datapoints("q0", &[]), datapoints("q1", &[(1.0, 1.0)])]}),
            )
            .on(
                "ListMetrics",
                200,
                json!({"Metrics": [{"Namespace": "App/Web", "MetricName": "Requests",
                    "Dimensions": [{"Name": "Host", "Value": "web1"}, {"Name": "Az", "Value": "a"}]}]}),
            ),
    );
    let out = poll(&aws, params(), Some(credential(SECRET, None))).await;
    assert!(is_unknown(&out, "requests"));
    assert_eq!(verdict(&out), Some(Health::Warning));
    assert!(message(&out).contains("Az+Host"), "{}", message(&out));
}

#[tokio::test]
async fn a_wrong_secret_is_a_signature_failure_and_the_secret_is_never_shown() {
    let aws = Arc::new(healthy());
    let out = poll(
        &aws,
        params(),
        Some(credential("not-the-secret-key-at-all", None)),
    )
    .await;
    let (kind, text) = failure(&out);
    assert_eq!(kind, FailureKind::AuthFailed);
    assert!(text.contains("SignatureDoesNotMatch"), "{text}");
    assert!(text.contains("secret access key"), "{text}");
    assert!(!text.contains("not-the-secret-key-at-all"), "{text}");
    assert!(!text.contains(KEY_ID), "{text}");
}

#[tokio::test]
async fn an_unknown_key_id_is_an_authentication_failure() {
    let aws = Arc::new(healthy());
    let cred = Credential::Aws {
        access_key_id: "AKIDOTHERKEY0000002".into(),
        secret_access_key: SECRET.into(),
        session_token: None,
    };
    let out = poll(&aws, params(), Some(cred)).await;
    let (kind, text) = failure(&out);
    assert_eq!(kind, FailureKind::AuthFailed);
    assert!(text.contains("does not know the access key id"), "{text}");
    assert!(!text.contains("AKIDOTHERKEY0000002"), "{text}");
}

#[tokio::test]
async fn what_the_service_refuses_gets_a_message_that_says_what_to_do() {
    let cases = [
        (
            403,
            "ExpiredTokenException",
            "The security token included in the request is expired",
            FailureKind::AuthFailed,
            "session token has expired",
        ),
        (
            403,
            "AccessDeniedException",
            "User: arn:aws:iam::123456789012:user/pw is not authorized to perform: cloudwatch:GetMetricData",
            FailureKind::AuthFailed,
            "cloudwatch:GetMetricData",
        ),
        (
            400,
            "Throttling",
            "Rate exceeded",
            FailureKind::Protocol,
            "throttling",
        ),
        (
            400,
            "InvalidSignatureException",
            "Credential should be scoped to a valid region, not 'xx-nowhere-1'.",
            FailureKind::Config,
            "does not accept region",
        ),
        (
            400,
            "InvalidSignatureException",
            "Signature expired: 20260101T000000Z is now earlier than 20260101T000500Z",
            FailureKind::AuthFailed,
            "clock",
        ),
        (
            400,
            "ValidationError",
            "The parameter MetricDataQueries.member.1.MetricStat.Stat is invalid.",
            FailureKind::Config,
            "MetricStat.Stat",
        ),
        (
            500,
            "InternalFailure",
            "",
            FailureKind::Protocol,
            "HTTP 500",
        ),
    ];
    for (status, kind, said, want_kind, want_text) in cases {
        let aws = Arc::new(Aws::new().on(
            "GetMetricData",
            status,
            json!({"__type": format!("com.amazon.coral.service#{kind}"), "message": said}),
        ));
        let out = poll(&aws, params(), Some(credential(SECRET, None))).await;
        let (k, text) = failure(&out);
        assert_eq!(k, want_kind, "{kind}: {text}");
        assert!(text.contains(want_text), "{kind}: {text}");
    }
}

#[tokio::test]
async fn a_forbidden_result_and_a_missing_credential_are_reported() {
    let aws = Arc::new(Aws::new().on(
        "GetMetricData",
        200,
        json!({"MetricDataResults": [{"Id": "q0", "StatusCode": "Forbidden", "Timestamps": [], "Values": []}]}),
    ));
    let out = poll(&aws, params(), Some(credential(SECRET, None))).await;
    assert_eq!(failure(&out).0, FailureKind::AuthFailed);

    let out = poll(&aws, params(), None).await;
    let (kind, text) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(text.contains("aws credential"), "{text}");
    let out = poll(
        &aws,
        params(),
        Some(Credential::Secret { value: "x".into() }),
    )
    .await;
    assert!(failure(&out).1.contains("but the one assigned is secret"));
}

#[tokio::test]
async fn parameters_are_checked_before_anything_is_sent() {
    let reg = probeward_sensors::Registry::new();
    let bad = |edit: &dyn Fn(&mut Value)| {
        let mut p = params();
        edit(&mut p);
        reg.validate("aws_cloudwatch", &p).expect_err("refused")
    };
    assert_eq!(
        bad(&|p| p["region"] = json!("EU WEST")).field.as_deref(),
        Some("region")
    );
    assert_eq!(
        bad(&|p| p["endpoint"] = json!("http://192.0.2.10:9297"))
            .field
            .as_deref(),
        Some("endpoint")
    );
    assert_eq!(
        bad(&|p| p["queries"] = json!([])).field.as_deref(),
        Some("queries")
    );
    assert!(
        bad(&|p| p["queries"][0]["period_secs"] = json!(45))
            .message
            .contains("period")
    );
    assert!(
        bad(&|p| p["queries"][1]["key"] = json!("requests"))
            .message
            .contains("twice")
    );
    assert!(
        bad(&|p| p["queries"][0]["key"] = json!("response_ms"))
            .message
            .contains("reserved")
    );
    assert!(
        bad(&|p| p["look_back_minutes"] = json!(1440))
            .message
            .contains("periods")
    );
    assert!(
        bad(&|p| p["queries"][0]["unknown"] = json!(1))
            .message
            .contains("unknown")
    );
    let mut ok = params();
    ok["endpoint"] = json!("http://192.0.2.10:4566");
    ok["allow_insecure_http"] = json!(true);
    reg.validate("aws_cloudwatch", &ok)
        .expect("allowed once asked for");
}

#[tokio::test]
async fn the_channels_are_declared_with_the_unit_the_values_are_in() {
    let reg = probeward_sensors::Registry::new();
    let d = reg.declared_channels("aws_cloudwatch", &params());
    let by: std::collections::BTreeMap<_, _> = d
        .iter()
        .map(|c| (c.key.to_string(), (c.name.clone(), c.unit.clone())))
        .collect();
    assert_eq!(by["requests"], ("Requests".into(), "#".into()));
    assert_eq!(by["cache_kb"], ("cache_kb".into(), "B".into()));
}
