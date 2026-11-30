//! Amazon CloudWatch metrics: `aws_cloudwatch`. One channel per query, each the newest datapoint
//! of a namespace, metric, dimensions and statistic.
//!
//! The requests are signed with [`crate::proto::sigv4`] and sent over the product's own web
//! client, so the certificate rules (system store, `verify_tls`, a pinned fingerprint) are the
//! ones every other sensor has. Like the other web sensors, the connection goes to the device's
//! stored address; the endpoint decides only what is signed and sent.
//!
//! Checked against AWS Emulator (the tests in `tests/aws_cloudwatch_live.rs`) and against
//! recorded answers (`tests/sensors_aws.rs`). Not seen: the real service.

use super::prometheus::valid_channel_key;
use super::web_common::{apply_tls, validate_fingerprint};
use crate::error::ProtoError;
use crate::proto::sigv4::{Signer, Unsigned};
use crate::proto::web::{WebBody, WebMethod, WebRequest, WebResponse};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use probeward_model::{ChannelDescriptor, ChannelValue, Credential, FailureKind, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;

const MAX_QUERIES: usize = 20;
const MAX_DIMENSIONS: usize = 30;
const MAX_POINTS_PER_QUERY: u64 = 500;
const MAX_BODY: usize = 4 * 1024 * 1024;
const RESERVED: &[&str] = &["response_ms"];
const SERVICE: &str = "monitoring";
const CONTENT_TYPE: &str = "application/x-amz-json-1.0";
const TARGET_PREFIX: &str = "GraniteServiceVersion20100801";

fn default_true() -> bool {
    true
}
fn default_look_back() -> u32 {
    15
}
fn default_period() -> u32 {
    60
}
fn default_scale() -> f64 {
    1.0
}

/// One dimension of a metric: a name and a value, which together with the others identify it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Dimension {
    pub name: String,
    pub value: String,
}

/// One metric to read, and the channel it fills.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Query {
    /// Channel key: lower case letters, digits and `_`, at most 40 characters.
    pub key: String,
    /// The name shown for the channel. Defaults to the key.
    #[serde(default)]
    pub name: Option<String>,
    /// The namespace, for example `AWS/EC2` or `AWS/RDS`.
    pub namespace: String,
    /// The metric's name, for example `CPUUtilization`.
    pub metric_name: String,
    /// All the dimensions the metric has, exactly: CloudWatch keeps a metric with other
    /// dimensions apart. At most 30.
    #[serde(default)]
    pub dimensions: Vec<Dimension>,
    /// The statistic: `Average`, `Sum`, `Minimum`, `Maximum`, `SampleCount`, or a percentile
    /// such as `p99`.
    pub stat: String,
    /// The length of one datapoint in seconds: 1, 5, 10, 20 or 30 for high resolution metrics,
    /// otherwise a multiple of 60.
    #[serde(default = "default_period")]
    pub period_secs: u32,
    /// The unit CloudWatch reports the metric in, for example `Bytes`, `Seconds`,
    /// `Milliseconds`, `Percent`, `Count` or `Bytes/Second`. It sets the channel's unit and
    /// scales a value that is not in the base unit (`Kilobytes` becomes bytes). A name this
    /// does not know is kept as the channel's unit without scaling.
    #[serde(default)]
    pub unit: Option<String>,
    /// Multiply the value by this, after the unit has been applied.
    #[serde(default = "default_scale")]
    pub scale: f64,
}

/// Parameters of the `aws_cloudwatch` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AwsCloudwatchParams {
    /// The AWS region the metrics are in, for example `eu-west-1`. It is signed into every
    /// request and, without `endpoint`, names the service's host.
    pub region: String,
    /// The service's URL, for an emulator, a VPC endpoint or a region whose host name
    /// differs, for example `https://192.0.2.10:9297`. Only a scheme, a host and a port: no
    /// user name, path or query. Empty: `https://monitoring.<region>.amazonaws.com`.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// Allow an `endpoint` that starts with `http://`. The request carries no secret, only a
    /// signature, but the answers and the metric names are then readable on the way. Off
    /// unless you turn it on.
    #[serde(default)]
    pub allow_insecure_http: bool,
    /// Verify the server certificate.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// Trust exactly the one certificate with this SHA-256 fingerprint (64 hexadecimal digits,
    /// with or without colons, in either case), whatever its chain, dates or name say. For an
    /// emulator with a self-signed certificate.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
    /// How far back to look for a datapoint, in minutes (1 to 1440). The newest datapoint in
    /// the window is the reading.
    #[serde(default = "default_look_back")]
    pub look_back_minutes: u32,
    /// The metrics to read (1 to 20), one channel each.
    pub queries: Vec<Query>,
}

pub struct AwsCloudwatch;

/// A CloudWatch unit as the interface spells it, and what to multiply by to get there.
fn unit_of(cloudwatch: &str) -> Option<(&'static str, f64)> {
    const K: f64 = 1024.0;
    Some(match cloudwatch {
        "Seconds" => ("s", 1.0),
        "Microseconds" => ("ms", 0.001),
        "Milliseconds" => ("ms", 1.0),
        "Bytes" => ("B", 1.0),
        "Kilobytes" => ("B", K),
        "Megabytes" => ("B", K * K),
        "Gigabytes" => ("B", K * K * K),
        "Terabytes" => ("B", K * K * K * K),
        "Bits" => ("bit", 1.0),
        "Kilobits" => ("bit", 1e3),
        "Megabits" => ("bit", 1e6),
        "Gigabits" => ("bit", 1e9),
        "Terabits" => ("bit", 1e12),
        "Percent" => ("%", 1.0),
        "Count" => ("#", 1.0),
        "Bytes/Second" => ("B/s", 1.0),
        "Kilobytes/Second" => ("B/s", K),
        "Megabytes/Second" => ("B/s", K * K),
        "Gigabytes/Second" => ("B/s", K * K * K),
        "Terabytes/Second" => ("B/s", K * K * K * K),
        "Bits/Second" => ("bit/s", 1.0),
        "Kilobits/Second" => ("bit/s", 1e3),
        "Megabits/Second" => ("bit/s", 1e6),
        "Gigabits/Second" => ("bit/s", 1e9),
        "Terabits/Second" => ("bit/s", 1e12),
        "Count/Second" => ("#/s", 1.0),
        "None" => ("", 1.0),
        _ => return None,
    })
}

impl Query {
    fn factor(&self) -> f64 {
        self.unit
            .as_deref()
            .and_then(unit_of)
            .map_or(1.0, |(_, f)| f)
            * self.scale
    }
    fn shown_unit(&self) -> &str {
        match self.unit.as_deref() {
            Some(u) => unit_of(u).map_or(u, |(shown, _)| shown),
            None => "",
        }
    }
}

fn plain_text(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 255 && !s.chars().any(char::is_control)
}

fn valid_region(r: &str) -> bool {
    (2..=32).contains(&r.len())
        && r.starts_with(|c: char| c.is_ascii_lowercase())
        && r.ends_with(|c: char| c.is_ascii_alphanumeric())
        && r.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Where requests go: the scheme, the host as signed, and the port.
#[derive(Debug, PartialEq, Eq)]
struct Endpoint {
    https: bool,
    host: String,
    /// The port in the URL, when it is not the scheme's default.
    port: Option<u16>,
}

impl Endpoint {
    fn url(&self) -> String {
        format!("{}/", self.authority_url())
    }
    fn authority_url(&self) -> String {
        format!(
            "{}://{}",
            if self.https { "https" } else { "http" },
            self.host_header()
        )
    }
    /// The `Host` header: what is signed has to equal what is sent.
    fn host_header(&self) -> String {
        match self.port {
            Some(p) => format!("{}:{p}", self.host),
            None => self.host.clone(),
        }
    }
    fn connect_port(&self) -> u16 {
        self.port.unwrap_or(if self.https { 443 } else { 80 })
    }
}

fn endpoint_of(p: &AwsCloudwatchParams) -> Result<Endpoint, ParamError> {
    let bad = |m: &str| ParamError::field("endpoint", m.to_owned());
    let given = p
        .endpoint
        .as_deref()
        .map(str::trim)
        .filter(|e| !e.is_empty());
    let Some(given) = given else {
        let suffix = if p.region.starts_with("cn-") {
            "amazonaws.com.cn"
        } else {
            "amazonaws.com"
        };
        return Ok(Endpoint {
            https: true,
            host: format!("monitoring.{}.{suffix}", p.region),
            port: None,
        });
    };
    let url = url::Url::parse(given)
        .map_err(|_| bad("is not a URL, for example https://192.0.2.10:9297"))?;
    let https = match url.scheme() {
        "https" => true,
        "http" if p.allow_insecure_http => false,
        "http" => {
            return Err(bad(
                "uses http, which sends the requests and answers in clear; use https, or set \
                 `allow_insecure_http` if the network is yours",
            ));
        }
        _ => return Err(bad("must start with https://")),
    };
    if !url.username().is_empty() || url.password().is_some() {
        return Err(bad("must not carry a user name or password"));
    }
    if url.query().is_some() || url.fragment().is_some() || !matches!(url.path(), "" | "/") {
        return Err(bad(
            "must be only a scheme, a host and a port, with no path or query",
        ));
    }
    let Some(host) = url.host_str() else {
        return Err(bad("has no host"));
    };
    Ok(Endpoint {
        https,
        host: host.to_owned(),
        port: url.port(),
    })
}

fn valid_stat(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '(' | ')' | ':' | '%'))
}

fn valid_period(p: u32) -> bool {
    matches!(p, 1 | 5 | 10 | 20 | 30) || (p >= 60 && p.is_multiple_of(60) && p <= 86_400)
}

impl KindSpec for AwsCloudwatch {
    const KIND: &'static str = "aws_cloudwatch";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Aws;
    type Params = AwsCloudwatchParams;
    const DECLARES_CHANNELS: bool = true;

    fn declared_channels(p: &AwsCloudwatchParams) -> Vec<ChannelDescriptor> {
        p.queries
            .iter()
            .map(|q| {
                ChannelDescriptor::new(
                    q.key.as_str(),
                    q.name.as_deref().unwrap_or_default(),
                    q.shown_unit(),
                )
            })
            .collect()
    }

    fn validate(p: &AwsCloudwatchParams) -> Result<(), ParamError> {
        if !valid_region(&p.region) {
            return Err(ParamError::field(
                "region",
                "must be an AWS region name such as `eu-west-1`",
            ));
        }
        endpoint_of(p)?;
        validate_fingerprint("tls_fingerprint", &p.tls_fingerprint)?;
        if !(1..=1440).contains(&p.look_back_minutes) {
            return Err(ParamError::field(
                "look_back_minutes",
                "must be between 1 and 1440",
            ));
        }
        if p.queries.is_empty() || p.queries.len() > MAX_QUERIES {
            return Err(ParamError::field(
                "queries",
                format!("needs 1 to {MAX_QUERIES} entries"),
            ));
        }
        let mut keys = BTreeSet::new();
        for q in &p.queries {
            let bad = |m: String| ParamError::field("queries", format!("query {:?}: {m}", q.key));
            if !valid_channel_key(&q.key) {
                return Err(bad(
                    "the key must be 1 to 40 characters of a-z, 0-9 and `_`".into(),
                ));
            }
            if RESERVED.contains(&q.key.as_str()) {
                return Err(bad("the key is reserved".into()));
            }
            if !keys.insert(&q.key) {
                return Err(bad("the key is used twice".into()));
            }
            if !plain_text(&q.namespace)
                || !q.namespace.chars().all(|c| {
                    c.is_ascii_alphanumeric()
                        || matches!(c, '.' | '-' | '_' | '/' | '#' | ':' | ' ')
                })
            {
                return Err(bad(
                    "the namespace is 1 to 255 characters of letters, digits and `. - _ / # : `"
                        .into(),
                ));
            }
            if !plain_text(&q.metric_name) {
                return Err(bad("the metric name is 1 to 255 characters".into()));
            }
            if q.dimensions.len() > MAX_DIMENSIONS {
                return Err(bad(format!("at most {MAX_DIMENSIONS} dimensions")));
            }
            let mut names = BTreeSet::new();
            for d in &q.dimensions {
                if !plain_text(&d.name) || !plain_text(&d.value) {
                    return Err(bad(
                        "a dimension needs a name and a value of 1 to 255 characters".into(),
                    ));
                }
                if !names.insert(&d.name) {
                    return Err(bad(format!("the dimension {:?} is given twice", d.name)));
                }
            }
            if !valid_stat(&q.stat) {
                return Err(bad(
                    "the statistic is a name such as `Average`, `Sum` or `p99`".into(),
                ));
            }
            if !valid_period(q.period_secs) {
                return Err(bad(
                    "the period is 1, 5, 10, 20 or 30 seconds, or a multiple of 60 up to 86400"
                        .into(),
                ));
            }
            if u64::from(p.look_back_minutes) * 60 / u64::from(q.period_secs) > MAX_POINTS_PER_QUERY
            {
                return Err(bad(format!(
                    "the look-back holds more than {MAX_POINTS_PER_QUERY} periods; shorten it or \
                     lengthen the period"
                )));
            }
            if let Some(u) = &q.unit
                && (u.is_empty() || u.len() > 32 || u.chars().any(char::is_control))
            {
                return Err(bad("the unit is a short name such as `Bytes`".into()));
            }
            if !q.scale.is_finite() || q.scale == 0.0 {
                return Err(bad("`scale` must be a non-zero number".into()));
            }
        }
        Ok(())
    }

    fn identity(p: &AwsCloudwatchParams) -> String {
        let keys: Vec<&str> = p.queries.iter().map(|q| q.key.as_str()).collect();
        format!("aws_cloudwatch:{}:{}", p.region, keys.join(","))
    }

    fn build(p: AwsCloudwatchParams) -> Box<dyn Sensor> {
        Box::new(AwsCloudwatchSensor(p))
    }
}

struct AwsCloudwatchSensor(AwsCloudwatchParams);

struct Keys<'a> {
    id: &'a str,
    secret: &'a str,
    token: Option<&'a str>,
}

fn keys(ctx: &PollContext) -> Result<Keys<'_>, ProtoError> {
    match &ctx.credential {
        Some(Credential::Aws {
            access_key_id,
            secret_access_key,
            session_token,
        }) => Ok(Keys {
            id: access_key_id,
            secret: secret_access_key,
            token: session_token.as_deref(),
        }),
        Some(other) => Err(ProtoError::config(format!(
            "this sensor needs an aws credential but the one assigned is {}",
            other.kind()
        ))),
        None => Err(ProtoError::config(
            "this sensor needs an aws credential and none is assigned to it or inherited",
        )),
    }
}

/// Remove the credential's own text from a message that came from the network, in case a server
/// repeats what it was sent.
fn scrub(text: &str, k: &Keys<'_>) -> String {
    let mut out: String = text.chars().filter(|c| !c.is_control()).take(300).collect();
    for secret in [Some(k.id), Some(k.secret), k.token].into_iter().flatten() {
        if secret.len() >= 8 {
            out = out.replace(secret, "<hidden>");
        }
    }
    out
}

struct Call<'a> {
    p: &'a AwsCloudwatchParams,
    ctx: &'a PollContext,
    keys: &'a Keys<'a>,
    endpoint: Endpoint,
}

impl Call<'_> {
    /// One signed request. A non-2xx answer becomes a classified failure.
    async fn send(
        &self,
        operation: &str,
        body: &Value,
    ) -> Result<(Value, WebResponse), ProtoError> {
        let payload = serde_json::to_vec(body)
            .map_err(|e| ProtoError::internal(format!("could not encode the request: {e}")))?;
        let target = format!("{TARGET_PREFIX}.{operation}");
        let host = self.endpoint.host_header();
        let extra = [
            ("content-type", CONTENT_TYPE),
            ("x-amz-target", target.as_str()),
            ("x-amzn-query-mode", "true"),
        ];
        let signer = Signer {
            access_key_id: self.keys.id,
            secret_access_key: self.keys.secret,
            session_token: self.keys.token,
            region: &self.p.region,
            service: SERVICE,
        };
        let signed = signer.sign(
            &Unsigned {
                method: "POST",
                host: &host,
                path: "/",
                query: "",
                headers: &extra,
                body: &payload,
            },
            self.ctx.now,
        );
        let mut req = WebRequest::get(self.endpoint.url(), step_timeout(self.ctx), MAX_BODY);
        req.method = WebMethod::Post;
        req.connect_addr = Some(std::net::SocketAddr::new(
            self.ctx.target.address,
            self.endpoint.connect_port(),
        ));
        apply_tls(&mut req, self.p.verify_tls, &self.p.tls_fingerprint);
        req.headers = vec![
            ("X-Amz-Target".into(), target),
            ("x-amzn-query-mode".into(), "true".into()),
        ];
        req.headers.extend(signed.headers);
        req.body = Some(WebBody {
            content_type: CONTENT_TYPE.into(),
            data: payload,
        });
        let resp = self.ctx.clients.web.request(&req).await?;
        if (200..300).contains(&resp.status) {
            if resp.truncated {
                return Err(ProtoError::protocol(
                    "the answer is larger than 4 MiB; read fewer queries or a shorter look-back",
                ));
            }
            let doc = serde_json::from_slice(&resp.body).map_err(|_| {
                ProtoError::protocol(format!(
                    "the answer to {operation} is not JSON (HTTP {}): this is not a CloudWatch endpoint",
                    resp.status
                ))
            })?;
            return Ok((doc, resp));
        }
        Err(classify(
            operation,
            &resp,
            self.keys,
            &self.p.region,
            &self.endpoint,
        ))
    }
}

/// Turn an error answer into a failure that says what to do. The error type comes from the
/// body's `__type` or from the `x-amzn-query-error` header.
fn classify(
    operation: &str,
    resp: &WebResponse,
    k: &Keys<'_>,
    region: &str,
    endpoint: &Endpoint,
) -> ProtoError {
    let doc: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
    let from_body = doc
        .get("__type")
        .and_then(Value::as_str)
        .map(|t| t.rsplit('#').next().unwrap_or(t).to_owned());
    let from_header = resp
        .header("x-amzn-query-error")
        .and_then(|h| h.split(';').next())
        .map(str::to_owned);
    let kind = from_body.or(from_header).unwrap_or_default();
    let said = doc
        .get("message")
        .or_else(|| doc.get("Message"))
        .and_then(Value::as_str)
        .map(|m| scrub(m, k))
        .unwrap_or_default();
    let lower = format!("{kind} {said}").to_ascii_lowercase();
    let with = |head: String| {
        if said.is_empty() {
            head
        } else {
            format!("{head} (AWS says: {said})")
        }
    };

    if lower.contains("signaturedoesnotmatch") {
        return ProtoError::auth(with(format!(
            "AWS rejected the signature (SignatureDoesNotMatch): the secret access key is not \
             the one that belongs to this access key id, or the request was signed for region \
             {region} and the endpoint {} expects another",
            endpoint.host_header()
        )));
    }
    if lower.contains("expiredtoken") {
        return ProtoError::auth(with(
            "the session token has expired: put a new access key, secret and session token in \
             the aws credential"
                .into(),
        ));
    }
    if lower.contains("requestexpired")
        || lower.contains("requesttimetooskewed")
        || lower.contains("signature expired")
        || lower.contains("too far in the")
    {
        return ProtoError::auth(with(
            "AWS refused the request because this machine's clock differs from its clock by \
             more than five minutes: set the clock"
                .into(),
        ));
    }
    if lower.contains("valid region")
        || lower.contains("unknown region")
        || lower.contains("scoped to")
    {
        return ProtoError::config(with(format!(
            "AWS does not accept region {region:?}: check the spelling, and that the endpoint \
             belongs to that region"
        )));
    }
    if lower.contains("invalidclienttokenid")
        || lower.contains("unrecognizedclient")
        || lower.contains("security token included in the request is invalid")
    {
        return ProtoError::auth(with(
            "AWS does not know the access key id, or the session token does not belong to it: \
             check the aws credential"
                .into(),
        ));
    }
    if lower.contains("accessdenied") || lower.contains("not authorized") || resp.status == 403 {
        let needed = if operation == "ListMetrics" {
            "cloudwatch:ListMetrics"
        } else {
            "cloudwatch:GetMetricData"
        };
        return ProtoError::auth(with(format!(
            "AWS knows the key but refused the request ({kind}); the key needs the IAM \
             permission {needed}",
            kind = if kind.is_empty() { "HTTP 403" } else { &kind }
        )));
    }
    if lower.contains("throttl")
        || lower.contains("requestlimitexceeded")
        || lower.contains("rate exceeded")
        || resp.status == 429
    {
        return ProtoError::protocol(with(
            "AWS is throttling the requests (Throttling): lengthen the sensor's interval, or \
             read fewer metrics with it"
                .into(),
        ));
    }
    if lower.contains("validation")
        || lower.contains("invalidparameter")
        || lower.contains("missingparameter")
    {
        return ProtoError::config(with(format!(
            "AWS refused a parameter of the {operation} request ({kind})"
        )));
    }
    if resp.status >= 500 {
        return ProtoError::protocol(with(format!(
            "AWS answered HTTP {} to {operation}; it may be having trouble",
            resp.status
        )));
    }
    ProtoError::protocol(with(format!(
        "AWS answered HTTP {} to {operation}{}",
        resp.status,
        if kind.is_empty() {
            String::new()
        } else {
            format!(" ({kind})")
        }
    )))
}

/// The newest datapoint of one result: timestamps are seconds since 1970.
fn newest(result: &Value) -> Option<(f64, f64)> {
    let times = result.get("Timestamps")?.as_array()?;
    let values = result.get("Values")?.as_array()?;
    times
        .iter()
        .zip(values)
        .filter_map(|(t, v)| Some((t.as_f64()?, v.as_f64()?)))
        .filter(|(_, v)| v.is_finite())
        .max_by(|a, b| a.0.total_cmp(&b.0))
}

fn dimension_list(dims: &[Dimension]) -> Value {
    Value::Array(
        dims.iter()
            .map(|d| json!({"Name": d.name, "Value": d.value}))
            .collect(),
    )
}

/// What `ListMetrics` says about a metric that returned no datapoints.
enum Existence {
    /// The metric exists with exactly these dimensions, so there is only nothing in the window.
    Exists,
    /// It exists, but with other dimensions: the sets it has, by name.
    OtherDimensions(Vec<String>),
    Missing,
}

async fn existence(call: &Call<'_>, q: &Query) -> Result<Existence, ProtoError> {
    let mut body = json!({"Namespace": q.namespace, "MetricName": q.metric_name});
    if !q.dimensions.is_empty() {
        body["Dimensions"] = json!(
            q.dimensions
                .iter()
                .map(|d| json!({"Name": d.name}))
                .collect::<Vec<_>>()
        );
    }
    let (doc, _) = call.send("ListMetrics", &body).await?;
    let metrics = doc
        .get("Metrics")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let want: BTreeSet<&str> = q.dimensions.iter().map(|d| d.name.as_str()).collect();
    let mut others = BTreeSet::new();
    for m in &metrics {
        let names: BTreeSet<&str> = m
            .get("Dimensions")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|d| d.get("Name").and_then(Value::as_str))
                    .collect()
            })
            .unwrap_or_default();
        if names == want {
            return Ok(Existence::Exists);
        }
        others.insert(if names.is_empty() {
            "no dimensions".to_owned()
        } else {
            names.into_iter().collect::<Vec<_>>().join("+")
        });
    }
    if others.is_empty() {
        Ok(Existence::Missing)
    } else {
        Ok(Existence::OtherDimensions(
            others.into_iter().take(3).collect(),
        ))
    }
}

#[async_trait]
impl Sensor for AwsCloudwatchSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let keys = match keys(ctx) {
            Ok(k) => k,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let endpoint = match endpoint_of(p) {
            Ok(e) => e,
            Err(e) => return PollOutput::from_error(ProtoError::config(e.message), previous),
        };
        let call = Call {
            p,
            ctx,
            keys: &keys,
            endpoint,
        };

        let end = ctx.now.timestamp();
        let start = end - i64::from(p.look_back_minutes) * 60;
        let queries: Vec<Value> = p
            .queries
            .iter()
            .enumerate()
            .map(|(i, q)| {
                json!({
                    "Id": format!("q{i}"),
                    "ReturnData": true,
                    "MetricStat": {
                        "Metric": {
                            "Namespace": q.namespace,
                            "MetricName": q.metric_name,
                            "Dimensions": dimension_list(&q.dimensions),
                        },
                        "Period": q.period_secs,
                        "Stat": q.stat,
                    },
                })
            })
            .collect();
        let body = json!({
            "StartTime": start,
            "EndTime": end,
            "ScanBy": "TimestampDescending",
            "MetricDataQueries": queries,
        });
        let (doc, resp) = match call.send("GetMetricData", &body).await {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let results = doc
            .get("MetricDataResults")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let mut channels = vec![ChannelValue::new("response_ms", ms(resp.elapsed))];
        let mut said = Vec::new();
        let mut verdict = None;
        for (i, q) in p.queries.iter().enumerate() {
            let id = format!("q{i}");
            let result = results
                .iter()
                .find(|r| r.get("Id").and_then(Value::as_str) == Some(id.as_str()));
            match result
                .and_then(|r| r.get("StatusCode"))
                .and_then(Value::as_str)
            {
                Some("Forbidden") => {
                    return PollOutput::from_error(
                        ProtoError::auth(format!(
                            "AWS answered Forbidden for {}: the key needs the IAM permission \
                             cloudwatch:GetMetricData for it",
                            q.metric_name
                        )),
                        previous,
                    );
                }
                Some("InternalError") => {
                    return PollOutput::failed(
                        FailureKind::Protocol,
                        format!("AWS reported an internal error reading {}", q.metric_name),
                        previous,
                    );
                }
                _ => {}
            }
            if let Some((_, value)) = result.and_then(newest) {
                let v = value * q.factor();
                channels.push(ChannelValue::new(q.key.as_str(), v));
                said.push(format!("{}={}", q.key, shown(v)));
                continue;
            }
            // Nothing in the window. Unknown, never zero: a metric that was not reported in
            // the window has no value, and 0 would say the thing measured was zero.
            channels.push(ChannelValue::unknown(q.key.as_str()));
            let what = format!("{}/{}", q.namespace, q.metric_name);
            let why = match existence(&call, q).await {
                Ok(Existence::Exists) => format!(
                    "{what} has no datapoint in the last {} minutes",
                    p.look_back_minutes
                ),
                Ok(Existence::OtherDimensions(sets)) => {
                    verdict = Some(Health::Warning);
                    format!(
                        "{what} has no datapoints with exactly the dimensions given; it exists \
                         with {}",
                        sets.join(" or ")
                    )
                }
                Ok(Existence::Missing) => {
                    verdict = Some(Health::Warning);
                    format!(
                        "{what} does not exist in region {}: check the namespace and the \
                         metric name (a metric is listed some minutes after its first datapoint)",
                        p.region
                    )
                }
                // The first call worked, so a failed second one only costs the explanation.
                Err(e) => format!("{what} has no datapoint in the window ({})", e.message),
            };
            said.push(format!("{}: {why}", q.key));
        }
        PollOutput::ok(channels, verdict, Some(said.join("; ")), previous)
    }
}

fn shown(v: f64) -> String {
    if v.abs() >= 1000.0 || v.fract() == 0.0 {
        format!("{v:.0}")
    } else {
        format!("{v:.3}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(endpoint: Option<&str>, insecure: bool) -> AwsCloudwatchParams {
        AwsCloudwatchParams {
            region: "eu-west-1".into(),
            endpoint: endpoint.map(str::to_owned),
            allow_insecure_http: insecure,
            verify_tls: true,
            tls_fingerprint: None,
            look_back_minutes: 15,
            queries: Vec::new(),
        }
    }

    #[test]
    fn the_endpoint_defaults_to_the_regions_host_and_is_checked() {
        let e = endpoint_of(&params(None, false)).unwrap();
        assert_eq!(e.url(), "https://monitoring.eu-west-1.amazonaws.com/");
        let mut cn = params(None, false);
        cn.region = "cn-north-1".into();
        assert_eq!(
            endpoint_of(&cn).unwrap().host,
            "monitoring.cn-north-1.amazonaws.com.cn"
        );
        let e = endpoint_of(&params(Some("https://192.0.2.10:9297"), false)).unwrap();
        assert_eq!(
            (e.host_header().as_str(), e.connect_port()),
            ("192.0.2.10:9297", 9297)
        );
        // The scheme's own port is not part of the host that is signed.
        let e = endpoint_of(&params(Some("https://vpce.example.org:443/"), false)).unwrap();
        assert_eq!(e.host_header(), "vpce.example.org");
        for refused in [
            "http://192.0.2.10:9297",
            "ftp://192.0.2.10",
            "https://user:pw@192.0.2.10",
            "https://192.0.2.10/path",
            "https://192.0.2.10/?a=b",
            "192.0.2.10",
        ] {
            assert!(
                endpoint_of(&params(Some(refused), false)).is_err(),
                "{refused}"
            );
        }
        assert!(endpoint_of(&params(Some("http://192.0.2.10:4566"), true)).is_ok());
    }

    #[test]
    fn units_map_onto_the_interfaces_and_scale() {
        let q = |unit: &str| Query {
            key: "k".into(),
            name: None,
            namespace: "n".into(),
            metric_name: "m".into(),
            dimensions: vec![],
            stat: "Sum".into(),
            period_secs: 60,
            unit: Some(unit.into()),
            scale: 1.0,
        };
        assert_eq!(
            (q("Kilobytes").shown_unit(), q("Kilobytes").factor()),
            ("B", 1024.0)
        );
        assert_eq!(q("Microseconds").shown_unit(), "ms");
        assert_eq!(q("Bytes/Second").shown_unit(), "B/s");
        // A name nobody knows is shown as given and left unscaled.
        assert_eq!(
            (q("Widgets").shown_unit(), q("Widgets").factor()),
            ("Widgets", 1.0)
        );
    }

    #[test]
    fn the_newest_datapoint_wins_whatever_the_order() {
        let r = json!({"Timestamps": [100.0, 300.0, 200.0], "Values": [1.0, 3.0, 2.0]});
        assert_eq!(newest(&r), Some((300.0, 3.0)));
        assert_eq!(newest(&json!({"Timestamps": [], "Values": []})), None);
    }

    #[test]
    fn periods_and_regions_are_checked() {
        assert!(valid_period(1) && valid_period(60) && valid_period(300) && valid_period(86_400));
        assert!(!valid_period(0) && !valid_period(45) && !valid_period(90));
        assert!(valid_region("us-gov-west-1") && valid_region("eu-central-1"));
        assert!(!valid_region("EU") && !valid_region("a") && !valid_region("eu west"));
    }
}
