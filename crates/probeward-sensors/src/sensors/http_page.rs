//! The `http_page_load` sensor: fetch a page and the assets it references, a bounded number at
//! a time, and report how long it all took, how big it was and which assets failed.
//!
//! It does what a browser does before it runs any code and no more: it reads the HTML, takes the
//! addresses of the stylesheets, scripts, images and frames in it, and fetches each once. It
//! does not run JavaScript, so an asset that a script would add later is not seen, and it does
//! not read stylesheets, so fonts and images they name are not seen either. The assets of a
//! frame's own page are not fetched.

use super::web_common::{
    Header, Scheme, SecretUse, apply_tls, auth_header, header_pairs, request_for,
    validate_fingerprint, validate_path, validate_plain_headers, validate_secret_use,
};
use super::web_html::{self, AssetKind};
use crate::proto::web::{WebClient, WebRequest};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use futures::StreamExt;
use probeward_model::{ChannelValue, FailureKind, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use url::Url;

fn default_scheme() -> Scheme {
    Scheme::Https
}
fn default_path() -> String {
    "/".into()
}
fn default_expected() -> Vec<String> {
    vec!["200-299".into()]
}
fn default_redirects() -> u8 {
    5
}
fn default_true() -> bool {
    true
}
fn default_max_assets() -> u16 {
    50
}
fn default_concurrency() -> u8 {
    6
}
fn default_total() -> u32 {
    64 * 1024 * 1024
}
fn default_max_page() -> u32 {
    1024 * 1024
}

const MAX_ASSETS: u16 = 200;
const MAX_CONCURRENCY: u8 = 16;
const MAX_TOTAL: u32 = 512 * 1024 * 1024;
const MAX_PAGE: u32 = 10 * 1024 * 1024;

/// Parameters of the `http_page_load` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpPageParams {
    /// `http` or `https`.
    #[serde(default = "default_scheme")]
    pub scheme: Scheme,
    /// TCP port. Defaults to 80 for http and 443 for https.
    #[serde(default)]
    pub port: Option<u16>,
    /// The page's path and query, starting with `/`.
    #[serde(default = "default_path")]
    pub path: String,
    /// Extra request headers, sent with every request to the device. Not for credentials: use
    /// `auth` and a secret credential.
    #[serde(default)]
    pub headers: Vec<Header>,
    /// How the `secret` credential is sent, to the device's own addresses only.
    #[serde(default)]
    pub auth: Option<SecretUse>,
    /// Status codes of the page that count as healthy: `204`, `2xx` or `200-299`.
    #[serde(default = "default_expected")]
    pub expected_status: Vec<String>,
    /// Redirects of the page to follow, to the same host only (0 to 10).
    #[serde(default = "default_redirects")]
    pub max_redirects: u8,
    /// Verify the server certificate.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// Trust exactly the one certificate with this SHA-256 fingerprint (64 hexadecimal digits,
    /// with or without colons) for the device's own addresses, whatever its chain, dates or
    /// name say. Assets on other hosts are verified normally.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
    /// Also fetch assets that live on other hosts. Off, only the page's own host is requested
    /// and the others are counted and left alone.
    #[serde(default)]
    pub include_external: bool,
    /// The most assets to fetch (1 to 200). The rest are counted as skipped.
    #[serde(default = "default_max_assets")]
    pub max_assets: u16,
    /// How many assets are fetched at the same time (1 to 16).
    #[serde(default = "default_concurrency")]
    pub max_concurrency: u8,
    /// Stop starting assets once the page and the assets so far add up to this many bytes
    /// (1048576 to 536870912). The rest are counted as skipped.
    #[serde(default = "default_total")]
    pub max_total_bytes: u32,
    /// How much of the page is read to find its assets, in bytes (1024 to 10485760).
    #[serde(default = "default_max_page")]
    pub max_page_bytes: u32,
}

pub struct HttpPageLoad;

impl KindSpec for HttpPageLoad {
    const KIND: &'static str = "http_page_load";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::OptionalSecret;
    type Params = HttpPageParams;

    fn validate(p: &HttpPageParams) -> Result<(), ParamError> {
        if p.port == Some(0) {
            return Err(ParamError::field("port", "must be between 1 and 65535"));
        }
        validate_fingerprint("tls_fingerprint", &p.tls_fingerprint)?;
        validate_path("path", &p.path)?;
        validate_plain_headers("headers", &p.headers)?;
        if let Some(a) = &p.auth {
            validate_secret_use("auth", a)?;
        }
        if p.expected_status.is_empty() {
            return Err(ParamError::field(
                "expected_status",
                "needs at least one entry",
            ));
        }
        for s in &p.expected_status {
            if super::http_status::parse_status_spec(s).is_none() {
                return Err(ParamError::field(
                    "expected_status",
                    format!(
                        "`{s}` is not a status code, a class like `2xx` or a range like `200-299`"
                    ),
                ));
            }
        }
        if p.max_redirects > 10 {
            return Err(ParamError::field("max_redirects", "must be at most 10"));
        }
        if !(1..=MAX_ASSETS).contains(&p.max_assets) {
            return Err(ParamError::field(
                "max_assets",
                format!("must be between 1 and {MAX_ASSETS}"),
            ));
        }
        if !(1..=MAX_CONCURRENCY).contains(&p.max_concurrency) {
            return Err(ParamError::field(
                "max_concurrency",
                format!("must be between 1 and {MAX_CONCURRENCY}"),
            ));
        }
        if !(1024 * 1024..=MAX_TOTAL).contains(&p.max_total_bytes) {
            return Err(ParamError::field(
                "max_total_bytes",
                format!("must be between 1048576 and {MAX_TOTAL}"),
            ));
        }
        if !(1024..=MAX_PAGE).contains(&p.max_page_bytes) {
            return Err(ParamError::field(
                "max_page_bytes",
                format!("must be between 1024 and {MAX_PAGE}"),
            ));
        }
        Ok(())
    }

    fn identity(p: &HttpPageParams) -> String {
        let port = p.port.unwrap_or_else(|| p.scheme.default_port());
        format!("http_page_load:{}:{port}:{}", p.scheme.as_str(), p.path)
    }

    fn build(p: HttpPageParams) -> Box<dyn Sensor> {
        Box::new(HttpPageSensor(p))
    }
}

struct HttpPageSensor(HttpPageParams);

/// One asset to fetch: where it is, what the page called it and whether it is on the device's
/// own host.
struct Job {
    index: usize,
    kind: AssetKind,
    url: Url,
    own: bool,
}

enum Fetched {
    Done {
        index: usize,
        kind: AssetKind,
        url: Url,
        bytes: u64,
        elapsed: Duration,
        error: Option<String>,
    },
    /// Not started: the byte limit was reached first.
    Skipped,
}

/// The path of a URL for a message. The query is left out: it may carry a token.
fn shown(url: &Url) -> String {
    let path = url.path();
    if path.chars().count() > 60 {
        format!("{}...", path.chars().take(57).collect::<String>())
    } else {
        path.to_owned()
    }
}

fn host_eq(a: &Url, b: &Url) -> bool {
    a.host_str()
        .zip(b.host_str())
        .is_some_and(|(x, y)| x.eq_ignore_ascii_case(y))
}

#[async_trait]
impl Sensor for HttpPageSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let auth = match auth_header(ctx, p.auth.as_ref()) {
            Ok(a) => a,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let first = match request_for(
            ctx,
            p.scheme,
            p.port,
            &p.path,
            ctx.timeout,
            p.max_page_bytes as usize,
        ) {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let Ok(start_url) = Url::parse(&first.url) else {
            return PollOutput::failed(
                FailureKind::Config,
                "cannot build a URL from the target and parameters",
                previous,
            );
        };
        let deadline = tokio::time::Instant::now() + step_timeout(ctx);
        let remaining = || deadline.saturating_duration_since(tokio::time::Instant::now());
        let device_headers = || {
            let mut h = header_pairs(&p.headers);
            h.extend(auth.clone());
            h
        };
        let tls_for = |req: &mut WebRequest, own: bool| {
            if own {
                apply_tls(req, p.verify_tls, &p.tls_fingerprint);
            } else {
                apply_tls(req, true, &None);
            }
        };

        // The page, with the redirects that stay on the device.
        let mut url = start_url.clone();
        let mut hops = 0u8;
        let mut page_elapsed = Duration::ZERO;
        let page = loop {
            if remaining().is_zero() {
                return PollOutput::failed(
                    FailureKind::Timeout,
                    format!(
                        "no answer for the page within {} ms",
                        ctx.timeout.as_millis()
                    ),
                    previous,
                );
            }
            let mut req = first.clone();
            req.url = url.to_string();
            req.timeout = remaining();
            req.headers = device_headers();
            tls_for(&mut req, true);
            req.connect_addr = Some(
                ctx.socket(
                    url.port_or_known_default()
                        .unwrap_or_else(|| p.scheme.default_port()),
                ),
            );
            let resp = match ctx.clients.web.request(&req).await {
                Ok(r) => r,
                Err(e) => return PollOutput::from_error(e, previous),
            };
            page_elapsed += resp.elapsed;
            let next = matches!(resp.status, 301 | 302 | 303 | 307 | 308)
                .then(|| resp.header("location").and_then(|l| url.join(l).ok()))
                .flatten()
                .filter(|u| matches!(u.scheme(), "http" | "https") && host_eq(u, &start_url));
            match next {
                Some(n) if hops < p.max_redirects => {
                    hops += 1;
                    url = n;
                }
                _ => break resp,
            }
        };
        let ranges: Vec<RangeInclusive<u16>> = p
            .expected_status
            .iter()
            .filter_map(|s| super::http_status::parse_status_spec(s))
            .collect();
        let page_ms = ms(page_elapsed);
        if !ranges.iter().any(|r| r.contains(&page.status)) {
            return PollOutput::ok(
                vec![
                    ChannelValue::new("load_ms", page_ms),
                    ChannelValue::new("page_ms", page_ms),
                    ChannelValue::unknown("asset_count"),
                    ChannelValue::new("total_bytes", page.body_len as f64),
                    ChannelValue::unknown("slowest_asset_ms"),
                    ChannelValue::unknown("failed_assets"),
                    ChannelValue::unknown("skipped_assets"),
                ],
                Some(Health::Down),
                Some(format!(
                    "the page answered HTTP {}, which is not in the expected set [{}]",
                    page.status,
                    p.expected_status.join(", ")
                )),
                previous,
            );
        }

        // What the page asks for.
        let text = page.text();
        let refs = web_html::references(&web_html::tokens(&text));
        let base = refs
            .base
            .as_deref()
            .and_then(|b| url.join(b).ok())
            .unwrap_or_else(|| url.clone());
        let mut seen = BTreeSet::new();
        let mut jobs = Vec::new();
        let mut external = 0usize;
        let mut over_limit = 0usize;
        for (kind, src) in &refs.items {
            let Ok(mut u) = base.join(src) else { continue };
            if !matches!(u.scheme(), "http" | "https") {
                continue;
            }
            u.set_fragment(None);
            if !seen.insert(u.to_string()) {
                continue;
            }
            let own = host_eq(&u, &start_url);
            if !own && !p.include_external {
                external += 1;
                continue;
            }
            if jobs.len() >= usize::from(p.max_assets) {
                over_limit += 1;
                continue;
            }
            jobs.push(Job {
                index: jobs.len(),
                kind: *kind,
                url: u,
                own,
            });
        }

        // The assets, a few at a time.
        let total = AtomicU64::new(page.body_len);
        let limit = u64::from(p.max_total_bytes);
        let phase = tokio::time::Instant::now();
        let web: &dyn WebClient = ctx.clients.web.as_ref();
        let first = &first;
        let mut fetched: Vec<Fetched> = futures::stream::iter(jobs)
            .map(|job| {
                let total = &total;
                let device_headers = &device_headers;
                let tls_for = &tls_for;
                async move {
                    if total.load(Ordering::Relaxed) >= limit {
                        return Fetched::Skipped;
                    }
                    let left = remaining();
                    let mut req = first.clone();
                    req.url = job.url.to_string();
                    // The body is counted, not kept.
                    req.max_body = 0;
                    req.timeout = left;
                    req.headers = if job.own {
                        device_headers()
                    } else {
                        Vec::new()
                    };
                    tls_for(&mut req, job.own);
                    req.connect_addr = job.own.then(|| {
                        ctx.socket(
                            job.url
                                .port_or_known_default()
                                .unwrap_or_else(|| p.scheme.default_port()),
                        )
                    });
                    let result = if left.is_zero() {
                        Err("the poll ran out of time before it was fetched".to_owned())
                    } else {
                        web.request(&req).await.map_err(|e| e.message)
                    };
                    match result {
                        Ok(r) => {
                            total.fetch_add(r.body_len, Ordering::Relaxed);
                            let failed = r.status >= 400;
                            Fetched::Done {
                                index: job.index,
                                kind: job.kind,
                                url: job.url,
                                bytes: r.body_len,
                                elapsed: r.elapsed,
                                error: failed.then(|| format!("HTTP {}", r.status)),
                            }
                        }
                        Err(e) => Fetched::Done {
                            index: job.index,
                            kind: job.kind,
                            url: job.url,
                            bytes: 0,
                            elapsed: Duration::ZERO,
                            error: Some(e),
                        },
                    }
                }
            })
            .buffer_unordered(usize::from(p.max_concurrency))
            .collect()
            .await;
        let assets_wall = phase.elapsed();
        fetched.sort_by_key(|f| match f {
            Fetched::Done { index, .. } => *index,
            Fetched::Skipped => usize::MAX,
        });

        let mut count = 0usize;
        let mut bytes = page.body_len;
        let mut skipped = over_limit;
        let mut failures: Vec<String> = Vec::new();
        let mut failed = 0usize;
        let mut slowest: Option<(Duration, String, AssetKind)> = None;
        for f in &fetched {
            match f {
                Fetched::Skipped => skipped += 1,
                Fetched::Done {
                    kind,
                    url,
                    bytes: b,
                    elapsed,
                    error,
                    ..
                } => {
                    count += 1;
                    bytes += b;
                    if let Some(e) = error {
                        failed += 1;
                        if failures.len() < 3 {
                            failures.push(format!("{} {}: {e}", kind.label(), shown(url)));
                        }
                    } else if slowest.as_ref().is_none_or(|(d, _, _)| elapsed > d) {
                        slowest = Some((*elapsed, shown(url), *kind));
                    }
                }
            }
        }
        let load = page_elapsed + assets_wall;
        let channels = vec![
            ChannelValue::new("load_ms", ms(load)),
            ChannelValue::new("page_ms", page_ms),
            ChannelValue::new("asset_count", count as f64),
            ChannelValue::new("total_bytes", bytes as f64),
            match &slowest {
                Some((d, _, _)) => ChannelValue::new("slowest_asset_ms", ms(*d)),
                None => ChannelValue::unknown("slowest_asset_ms"),
            },
            ChannelValue::new("failed_assets", failed as f64),
            ChannelValue::new("skipped_assets", skipped as f64),
        ];
        let mut message = format!(
            "page and {count} asset{} ({}) in {:.0} ms",
            if count == 1 { "" } else { "s" },
            human_bytes(bytes),
            ms(load)
        );
        if let Some((d, name, kind)) = &slowest {
            message.push_str(&format!(
                "; slowest {} {name} at {:.0} ms",
                kind.label(),
                ms(*d)
            ));
        }
        if failed > 0 {
            message.push_str(&format!("; {failed} failed ({})", failures.join(", ")));
        }
        if skipped > 0 {
            message.push_str(&format!(
                "; {skipped} not fetched because of the asset or byte limit"
            ));
        }
        if external > 0 {
            message.push_str(&format!(
                "; {external} on other hosts not fetched (`include_external` is off)"
            ));
        }
        PollOutput::ok(channels, None, Some(message), previous)
    }
}

fn human_bytes(b: u64) -> String {
    if b >= 1024 * 1024 {
        format!("{:.1} MiB", b as f64 / (1024.0 * 1024.0))
    } else if b >= 1024 {
        format!("{:.1} KiB", b as f64 / 1024.0)
    } else {
        format!("{b} B")
    }
}
