//! Telemetry settings, read from the standard OpenTelemetry environment variables plus one of
//! our own, `PROBEWARD_OTEL_SIGNALS`. Nothing here reads the environment itself: the caller
//! passes a lookup, so the rules are testable and a probe can read its settings file too.
//!
//! Export is off unless at least one signal has an endpoint. A value that cannot be used stops
//! the process at start with a message that names the variable and never repeats the value:
//! headers and endpoints can carry secrets.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

pub const SERVICE_CORE: &str = "probeward";
pub const SERVICE_PROBE: &str = "probeward-probe";

/// What a process is, for the default service name and the resource attributes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Core,
    Probe,
}

impl Role {
    pub fn default_service(self) -> &'static str {
        match self {
            Role::Core => SERVICE_CORE,
            Role::Probe => SERVICE_PROBE,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Role::Core => "core",
            Role::Probe => "probe",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Signal {
    Traces,
    Metrics,
    Logs,
}

impl Signal {
    pub const ALL: [Signal; 3] = [Signal::Traces, Signal::Metrics, Signal::Logs];

    pub fn as_str(self) -> &'static str {
        match self {
            Signal::Traces => "traces",
            Signal::Metrics => "metrics",
            Signal::Logs => "logs",
        }
    }

    fn infix(self) -> &'static str {
        match self {
            Signal::Traces => "TRACES",
            Signal::Metrics => "METRICS",
            Signal::Logs => "LOGS",
        }
    }

    fn path(self) -> &'static str {
        match self {
            Signal::Traces => "v1/traces",
            Signal::Metrics => "v1/metrics",
            Signal::Logs => "v1/logs",
        }
    }

    fn parse(s: &str) -> Option<Signal> {
        Signal::ALL.into_iter().find(|x| x.as_str() == s)
    }
}

/// Request headers for a collector, usually an authorisation token. The values are secrets:
/// `Debug` shows names only.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Headers(Vec<(String, String)>);

impl Headers {
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Headers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<String> = self
            .0
            .iter()
            .map(|(k, _)| format!("{k}=<redacted>"))
            .collect();
        write!(f, "Headers[{}]", names.join(", "))
    }
}

/// Where one signal goes.
#[derive(Clone, PartialEq, Eq)]
pub struct Target {
    pub url: url::Url,
    pub headers: Headers,
}

/// A path or a query can carry a token, so a dump shows the host only.
impl fmt::Debug for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Target")
            .field("host", &self.host_label())
            .field("url", &"<redacted>")
            .field("headers", &self.headers)
            .finish()
    }
}

impl Target {
    /// `host` or `host:port`: the only part of the endpoint shown anywhere.
    pub fn host_label(&self) -> String {
        let host = self.url.host_str().unwrap_or("?");
        match self.url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_owned(),
        }
    }
}

/// What the head sampler decides for a trace that has no parent.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum RootSampler {
    On,
    Off,
    Ratio(f64),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Sampler {
    /// A span with a parent follows the parent's decision.
    pub parent_based: bool,
    pub root: RootSampler,
}

impl Sampler {
    /// One trace in a hundred.
    pub const DEFAULT_RATIO: f64 = 0.01;
}

impl Default for Sampler {
    fn default() -> Self {
        Sampler {
            parent_based: true,
            root: RootSampler::Ratio(Sampler::DEFAULT_RATIO),
        }
    }
}

#[derive(Clone, Debug)]
pub struct TelemetryConfig {
    pub role: Role,
    pub service_name: String,
    /// `OTEL_RESOURCE_ATTRIBUTES`, without `service.name`.
    pub resource: Vec<(String, String)>,
    pub targets: BTreeMap<Signal, Target>,
    pub sampler: Sampler,
    pub timeout: Duration,
    pub ca_file: Option<PathBuf>,
    pub metric_interval: Duration,
    pub batch_delay: Duration,
    pub batch_size: usize,
    pub span_queue: usize,
    pub log_queue: usize,
}

impl TelemetryConfig {
    pub fn signals(&self) -> Vec<Signal> {
        self.targets.keys().copied().collect()
    }

    pub fn wants(&self, s: Signal) -> bool {
        self.targets.contains_key(&s)
    }

    /// The hosts the signals go to, without repeats, for the status page.
    pub fn host_label(&self) -> String {
        let mut hosts: Vec<String> = self.targets.values().map(Target::host_label).collect();
        hosts.sort();
        hosts.dedup();
        hosts.join(", ")
    }

    /// Read the settings. `Ok(None)` is the normal case: nothing is configured, or the SDK is
    /// switched off, and the process does nothing at all for telemetry.
    pub fn parse(
        role: Role,
        get: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Option<TelemetryConfig>, String> {
        let get = |k: &str| {
            get(k)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        if let Some(v) = get("OTEL_SDK_DISABLED")
            && parse_bool("OTEL_SDK_DISABLED", &v)?
        {
            return Ok(None);
        }
        let explicit = match get("PROBEWARD_OTEL_SIGNALS") {
            Some(v) => Some(parse_signals(&v)?),
            None => None,
        };
        let base = get("OTEL_EXPORTER_OTLP_ENDPOINT");
        let base_headers = get("OTEL_EXPORTER_OTLP_HEADERS");
        let base_protocol = get("OTEL_EXPORTER_OTLP_PROTOCOL");
        if let Some(v) = get("OTEL_EXPORTER_OTLP_COMPRESSION")
            && v != "none"
        {
            return Err("OTEL_EXPORTER_OTLP_COMPRESSION: compression is not supported".into());
        }
        for var in [
            "OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE",
            "OTEL_EXPORTER_OTLP_CLIENT_KEY",
        ] {
            if get(var).is_some() {
                return Err(format!("{var}: client certificates are not supported"));
            }
        }
        let mut targets = BTreeMap::new();
        for signal in Signal::ALL {
            let i = signal.infix();
            let chosen = explicit.as_ref().is_none_or(|list| list.contains(&signal));
            let exporter_var = format!("OTEL_{i}_EXPORTER");
            let exporter_on = match get(&exporter_var).as_deref() {
                None | Some("otlp") => true,
                Some("none") => false,
                Some(_) => return Err(format!("{exporter_var} must be otlp or none")),
            };
            let own_var = format!("OTEL_EXPORTER_OTLP_{i}_ENDPOINT");
            let endpoint = match (get(&own_var), base.as_deref()) {
                (Some(u), _) => Some((own_var.as_str(), u)),
                (None, Some(b)) => Some((
                    "OTEL_EXPORTER_OTLP_ENDPOINT",
                    format!("{}/{}", b.trim_end_matches('/'), signal.path()),
                )),
                (None, None) => None,
            };
            let Some((var, raw)) = endpoint else {
                if chosen && exporter_on && explicit.is_some() {
                    return Err(format!(
                        "PROBEWARD_OTEL_SIGNALS lists {} but no endpoint is set for it \
                         (OTEL_EXPORTER_OTLP_ENDPOINT or {own_var})",
                        signal.as_str()
                    ));
                }
                continue;
            };
            if !chosen || !exporter_on {
                continue;
            }
            let protocol_var = format!("OTEL_EXPORTER_OTLP_{i}_PROTOCOL");
            let (pvar, protocol) = match get(&protocol_var) {
                Some(p) => (protocol_var, Some(p)),
                None => (
                    "OTEL_EXPORTER_OTLP_PROTOCOL".to_owned(),
                    base_protocol.clone(),
                ),
            };
            match protocol.as_deref() {
                None | Some("http/protobuf") => {}
                Some("grpc") => {
                    return Err(format!(
                        "{pvar}: grpc is not supported; use http/protobuf (a collector listens \
                         for it on port 4318)"
                    ));
                }
                Some("http/json") => {
                    return Err(format!(
                        "{pvar}: http/json is not supported; use http/protobuf"
                    ));
                }
                Some(_) => return Err(format!("{pvar} must be http/protobuf")),
            }
            let url = parse_endpoint(var, &raw)?;
            let hvar = format!("OTEL_EXPORTER_OTLP_{i}_HEADERS");
            let headers = match (get(&hvar), base_headers.as_deref()) {
                (Some(h), _) => parse_headers(&hvar, &h)?,
                (None, Some(h)) => parse_headers("OTEL_EXPORTER_OTLP_HEADERS", h)?,
                (None, None) => Headers::default(),
            };
            targets.insert(signal, Target { url, headers });
        }
        if targets.is_empty() {
            return Ok(None);
        }
        let mut resource = match get("OTEL_RESOURCE_ATTRIBUTES") {
            Some(v) => parse_pairs("OTEL_RESOURCE_ATTRIBUTES", &v)?,
            None => Vec::new(),
        };
        let from_attrs = resource
            .iter()
            .position(|(k, _)| k == "service.name")
            .map(|i| resource.remove(i).1);
        let service_name = get("OTEL_SERVICE_NAME")
            .or(from_attrs)
            .unwrap_or_else(|| role.default_service().to_owned());
        let batch_size = number(&get, "OTEL_BSP_MAX_EXPORT_BATCH_SIZE", 512, 1, 65_536)? as usize;
        let span_queue = number(&get, "OTEL_BSP_MAX_QUEUE_SIZE", 2048, 1, 1_000_000)? as usize;
        let log_queue = number(&get, "OTEL_BLRP_MAX_QUEUE_SIZE", 2048, 1, 1_000_000)? as usize;
        if batch_size > span_queue.min(log_queue) {
            return Err(
                "OTEL_BSP_MAX_EXPORT_BATCH_SIZE must not exceed the queue sizes \
                 (OTEL_BSP_MAX_QUEUE_SIZE, OTEL_BLRP_MAX_QUEUE_SIZE)"
                    .into(),
            );
        }
        let ms = |var, default, min, max| -> Result<Duration, String> {
            Ok(Duration::from_millis(number(&get, var, default, min, max)?))
        };
        Ok(Some(TelemetryConfig {
            role,
            service_name,
            resource,
            targets,
            sampler: parse_sampler(&get)?,
            timeout: ms("OTEL_EXPORTER_OTLP_TIMEOUT", 10_000, 1, 600_000)?,
            ca_file: get("OTEL_EXPORTER_OTLP_CERTIFICATE").map(PathBuf::from),
            metric_interval: ms("OTEL_METRIC_EXPORT_INTERVAL", 60_000, 100, 3_600_000)?,
            batch_delay: ms("OTEL_BSP_SCHEDULE_DELAY", 5_000, 10, 3_600_000)?,
            batch_size,
            span_queue,
            log_queue,
        }))
    }
}

fn number(
    get: &dyn Fn(&str) -> Option<String>,
    var: &str,
    default: u64,
    min: u64,
    max: u64,
) -> Result<u64, String> {
    match get(var) {
        None => Ok(default),
        Some(v) => v
            .parse::<u64>()
            .ok()
            .filter(|n| (min..=max).contains(n))
            .ok_or_else(|| format!("{var} must be a whole number from {min} to {max}")),
    }
}

fn parse_bool(var: &str, v: &str) -> Result<bool, String> {
    match v.to_ascii_lowercase().as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(format!("{var} must be true or false")),
    }
}

fn parse_signals(v: &str) -> Result<Vec<Signal>, String> {
    let mut out = Vec::new();
    for part in v.split(',') {
        let part = part.trim();
        let s = Signal::parse(part).ok_or_else(|| {
            format!("PROBEWARD_OTEL_SIGNALS: {part:?} is not a signal; use traces, metrics, logs")
        })?;
        if !out.contains(&s) {
            out.push(s);
        }
    }
    Ok(out)
}

fn parse_endpoint(var: &str, raw: &str) -> Result<url::Url, String> {
    let u = url::Url::parse(raw).map_err(|_| format!("{var} is not a URL"))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err(format!("{var} must be an http or https URL"));
    }
    if u.host_str().is_none() {
        return Err(format!("{var} has no host"));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err(format!(
            "{var} must not carry a user name or password; send them in OTEL_EXPORTER_OTLP_HEADERS"
        ));
    }
    Ok(u)
}

fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// `k1=v1,k2=v2` with percent-encoded values, as the specification has it. Errors say which
/// entry, by position, and never quote it.
fn parse_pairs(var: &str, v: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for (n, part) in v.split(',').enumerate() {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (k, val) = part
            .split_once('=')
            .ok_or_else(|| format!("{var}: entry {} is not key=value", n + 1))?;
        let k = k.trim();
        if k.is_empty() {
            return Err(format!("{var}: entry {} has no key", n + 1));
        }
        let val = percent_decode(val.trim())
            .ok_or_else(|| format!("{var}: entry {} has a bad percent escape", n + 1))?;
        out.push((k.to_owned(), val));
    }
    Ok(out)
}

fn parse_headers(var: &str, v: &str) -> Result<Headers, String> {
    let pairs = parse_pairs(var, v)?;
    for (n, (k, val)) in pairs.iter().enumerate() {
        let name = reqwest::header::HeaderName::from_bytes(k.as_bytes());
        let value = reqwest::header::HeaderValue::from_str(val);
        if name.is_err() || value.is_err() {
            return Err(format!("{var}: entry {} is not a valid header", n + 1));
        }
    }
    Ok(Headers(pairs))
}

fn parse_sampler(get: &dyn Fn(&str) -> Option<String>) -> Result<Sampler, String> {
    let Some(name) = get("OTEL_TRACES_SAMPLER") else {
        if get("OTEL_TRACES_SAMPLER_ARG").is_some() {
            return Err("OTEL_TRACES_SAMPLER_ARG is set without OTEL_TRACES_SAMPLER".into());
        }
        return Ok(Sampler::default());
    };
    let (parent_based, base) = match name.strip_prefix("parentbased_") {
        Some(rest) => (true, rest),
        None => (false, name.as_str()),
    };
    // The specification's default ratio when no argument is given is 1.
    let ratio = || -> Result<f64, String> {
        match get("OTEL_TRACES_SAMPLER_ARG") {
            None => Ok(1.0),
            Some(a) => a
                .parse::<f64>()
                .ok()
                .filter(|r| (0.0..=1.0).contains(r))
                .ok_or_else(|| "OTEL_TRACES_SAMPLER_ARG must be a number from 0 to 1".to_owned()),
        }
    };
    let root = match base {
        "always_on" => RootSampler::On,
        "always_off" => RootSampler::Off,
        "traceidratio" => RootSampler::Ratio(ratio()?),
        _ => {
            return Err(
                "OTEL_TRACES_SAMPLER must be one of always_on, always_off, traceidratio, \
                 parentbased_always_on, parentbased_always_off, parentbased_traceidratio"
                    .into(),
            );
        }
    };
    Ok(Sampler { parent_based, root })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(pairs: &[(&str, &str)]) -> Result<Option<TelemetryConfig>, String> {
        let m: std::collections::HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        TelemetryConfig::parse(Role::Core, &|k| m.get(k).cloned())
    }

    fn on(pairs: &[(&str, &str)]) -> TelemetryConfig {
        cfg(pairs).expect("valid").expect("enabled")
    }

    #[test]
    fn nothing_set_means_off() {
        assert!(cfg(&[]).expect("valid").is_none());
        // Settings without an endpoint do not turn anything on.
        assert!(
            cfg(&[
                ("OTEL_SERVICE_NAME", "x"),
                ("OTEL_TRACES_SAMPLER", "always_on")
            ])
            .expect("valid")
            .is_none()
        );
    }

    #[test]
    fn an_endpoint_turns_on_all_three_signals() {
        let c = on(&[("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector:4318")]);
        assert_eq!(c.signals(), Signal::ALL.to_vec());
        assert_eq!(
            c.targets[&Signal::Traces].url.as_str(),
            "http://collector:4318/v1/traces"
        );
        assert_eq!(
            c.targets[&Signal::Logs].url.as_str(),
            "http://collector:4318/v1/logs"
        );
        assert_eq!(c.service_name, "probeward");
        assert_eq!(c.sampler, Sampler::default());
        assert_eq!(c.host_label(), "collector:4318");
    }

    #[test]
    fn a_trailing_slash_and_a_path_prefix_are_kept_sensibly() {
        let c = on(&[("OTEL_EXPORTER_OTLP_ENDPOINT", "https://gw.example/otel/")]);
        assert_eq!(
            c.targets[&Signal::Metrics].url.as_str(),
            "https://gw.example/otel/v1/metrics"
        );
    }

    #[test]
    fn per_signal_endpoints_are_used_as_they_are_and_alone_enable_that_signal() {
        let c = on(&[("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", "http://m:9/custom")]);
        assert_eq!(c.signals(), vec![Signal::Metrics]);
        assert_eq!(
            c.targets[&Signal::Metrics].url.as_str(),
            "http://m:9/custom"
        );
    }

    #[test]
    fn the_signal_switch_narrows_and_is_checked() {
        let c = on(&[
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://c:4318"),
            ("PROBEWARD_OTEL_SIGNALS", "metrics"),
        ]);
        assert_eq!(c.signals(), vec![Signal::Metrics]);
        let e = cfg(&[("PROBEWARD_OTEL_SIGNALS", "metrics")]).expect_err("no endpoint");
        assert!(e.contains("no endpoint"), "{e}");
        let e = cfg(&[
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://c:4318"),
            ("PROBEWARD_OTEL_SIGNALS", "metrics,spans"),
        ])
        .expect_err("unknown");
        assert!(e.contains("not a signal"), "{e}");
        let c = on(&[
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://c:4318"),
            ("OTEL_LOGS_EXPORTER", "none"),
        ]);
        assert_eq!(c.signals(), vec![Signal::Traces, Signal::Metrics]);
    }

    #[test]
    fn the_sdk_can_be_switched_off_over_an_endpoint() {
        let pairs = [
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://c:4318"),
            ("OTEL_SDK_DISABLED", "true"),
        ];
        assert!(cfg(&pairs).expect("valid").is_none());
        assert!(cfg(&[("OTEL_SDK_DISABLED", "maybe")]).is_err());
    }

    #[test]
    fn unsupported_and_malformed_values_fail_without_echoing_secrets() {
        let base = ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://c:4318");
        let e = cfg(&[base, ("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc")]).expect_err("grpc");
        assert!(e.contains("grpc") && e.contains("http/protobuf"), "{e}");
        assert!(cfg(&[base, ("OTEL_EXPORTER_OTLP_PROTOCOL", "carrier-pigeon")]).is_err());
        let e = cfg(&[("OTEL_EXPORTER_OTLP_ENDPOINT", "http://user:s3cret@c:4318")])
            .expect_err("userinfo");
        assert!(!e.contains("s3cret"), "{e}");
        let e = cfg(&[("OTEL_EXPORTER_OTLP_ENDPOINT", "ftp://c")]).expect_err("scheme");
        assert!(e.contains("http or https"), "{e}");
        assert!(cfg(&[("OTEL_EXPORTER_OTLP_ENDPOINT", "not a url")]).is_err());
        let e = cfg(&[base, ("OTEL_EXPORTER_OTLP_HEADERS", "authorization")]).expect_err("pair");
        assert!(e.contains("OTEL_EXPORTER_OTLP_HEADERS"), "{e}");
        let e = cfg(&[
            base,
            ("OTEL_EXPORTER_OTLP_HEADERS", "bad name=sekrit-value"),
        ])
        .expect_err("name");
        assert!(!e.contains("sekrit"), "{e}");
        assert!(cfg(&[base, ("OTEL_EXPORTER_OTLP_COMPRESSION", "gzip")]).is_err());
        assert!(cfg(&[base, ("OTEL_METRIC_EXPORT_INTERVAL", "soon")]).is_err());
        assert!(cfg(&[base, ("OTEL_BSP_MAX_EXPORT_BATCH_SIZE", "4096")]).is_err());
        assert!(cfg(&[base, ("OTEL_TRACES_EXPORTER", "jaeger")]).is_err());
    }

    #[test]
    fn headers_are_decoded_and_never_printed() {
        let c = on(&[
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://c:4318"),
            (
                "OTEL_EXPORTER_OTLP_HEADERS",
                "authorization=Bearer%20tok-123, x-team=a",
            ),
            (
                "OTEL_EXPORTER_OTLP_LOGS_HEADERS",
                "authorization=logs-only-9",
            ),
        ]);
        let t = &c.targets[&Signal::Traces].headers;
        assert_eq!(
            t.iter().collect::<Vec<_>>(),
            vec![("authorization", "Bearer tok-123"), ("x-team", "a")]
        );
        let l = &c.targets[&Signal::Logs].headers;
        assert_eq!(
            l.iter().collect::<Vec<_>>(),
            vec![("authorization", "logs-only-9")]
        );
        let dump = format!("{c:?}");
        for secret in ["tok-123", "logs-only-9"] {
            assert!(!dump.contains(secret), "{dump}");
        }
        assert!(dump.contains("authorization=<redacted>"), "{dump}");
    }

    #[test]
    fn a_dump_shows_the_host_and_not_the_path_or_the_query() {
        let c = on(&[(
            "OTEL_EXPORTER_OTLP_ENDPOINT",
            "https://collector.example:4318/tenant-9f3a?key=url-secret",
        )]);
        let dump = format!("{c:?}");
        assert!(dump.contains("collector.example:4318"), "{dump}");
        for secret in ["tenant-9f3a", "url-secret"] {
            assert!(!dump.contains(secret), "{dump}");
        }
    }

    #[test]
    fn names_and_resource_attributes() {
        let c = on(&[
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://c:4318"),
            (
                "OTEL_RESOURCE_ATTRIBUTES",
                "deployment.environment=prod,service.name=from-attrs,site=a%2Cb",
            ),
        ]);
        assert_eq!(c.service_name, "from-attrs");
        assert_eq!(
            c.resource,
            vec![
                ("deployment.environment".to_owned(), "prod".to_owned()),
                ("site".to_owned(), "a,b".to_owned())
            ]
        );
        let c = on(&[
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://c:4318"),
            ("OTEL_SERVICE_NAME", "mine"),
            ("OTEL_RESOURCE_ATTRIBUTES", "service.name=from-attrs"),
        ]);
        assert_eq!(c.service_name, "mine");
        let m: std::collections::HashMap<&str, &str> =
            [("OTEL_EXPORTER_OTLP_ENDPOINT", "http://c:4318")].into();
        let p = TelemetryConfig::parse(Role::Probe, &|k| m.get(k).map(|v| (*v).to_owned()))
            .expect("valid")
            .expect("on");
        assert_eq!(p.service_name, "probeward-probe");
    }

    #[test]
    fn samplers() {
        let e = ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://c:4318");
        let with = |s: &str, a: Option<&str>| {
            let mut v = vec![e, ("OTEL_TRACES_SAMPLER", s)];
            if let Some(a) = a {
                v.push(("OTEL_TRACES_SAMPLER_ARG", a));
            }
            cfg(&v)
        };
        let s = with("parentbased_traceidratio", Some("0.25"))
            .expect("ok")
            .expect("on")
            .sampler;
        assert_eq!(
            s,
            Sampler {
                parent_based: true,
                root: RootSampler::Ratio(0.25)
            }
        );
        let s = with("always_off", None).expect("ok").expect("on").sampler;
        assert_eq!(
            s,
            Sampler {
                parent_based: false,
                root: RootSampler::Off
            }
        );
        assert!(with("parentbased_traceidratio", Some("2")).is_err());
        assert!(with("jaeger_remote", None).is_err());
        assert!(
            cfg(&[e, ("OTEL_TRACES_SAMPLER_ARG", "0.5")]).is_err(),
            "an argument without a sampler is a mistake"
        );
    }
}
