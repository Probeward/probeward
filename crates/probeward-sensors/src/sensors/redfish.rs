//! `redfish`: server hardware health from a baseboard management controller that speaks
//! DMTF Redfish. Reads only.

use super::script_result::key_from_label;
use super::web_common::{
    Scheme, apply_tls, base64, request_for, required_secret, validate_fingerprint,
};
use crate::error::ProtoError;
use crate::proto::web::{WebMethod, WebRequest, WebResponse};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RedfishAuth {
    /// HTTP basic authentication on every request.
    Basic,
    /// Log in once per poll, use the session token and log out again. Some controllers
    /// refuse basic authentication or rate-limit it.
    Session,
}

fn default_auth() -> RedfishAuth {
    RedfishAuth::Basic
}
fn default_true() -> bool {
    true
}
fn default_scheme() -> Scheme {
    Scheme::Https
}

/// Parameters of the `redfish` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RedfishParams {
    /// `http` or `https`.
    #[serde(default = "default_scheme")]
    pub scheme: Scheme,
    /// TCP port. Defaults to 80 for http and 443 for https.
    #[serde(default)]
    pub port: Option<u16>,
    /// Basic authentication, or a session. The `secret` credential holds `user:password`.
    #[serde(default = "default_auth")]
    pub auth: RedfishAuth,
    /// Check the controller's certificate. Controllers ship self-signed ones, so a site that
    /// has not replaced it must turn this off.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// Trust exactly the one certificate with this SHA-256 fingerprint (64 hexadecimal digits,
    /// with or without colons, in either case), whatever its chain, dates or name say; then
    /// `verify_tls` is not needed. A different certificate is refused with its fingerprint in
    /// the message. See `openssl x509 -noout -fingerprint -sha256`.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
    /// Also report one channel per temperature sensor, fan and power supply. Off by default:
    /// the roll-up channels and the message already say what is unhealthy.
    #[serde(default)]
    pub components: bool,
}

pub struct Redfish;

impl KindSpec for Redfish {
    const KIND: &'static str = "redfish";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Secret;
    type Params = RedfishParams;

    fn validate(p: &RedfishParams) -> Result<(), ParamError> {
        if p.port == Some(0) {
            return Err(ParamError::field("port", "must be between 1 and 65535"));
        }
        validate_fingerprint("tls_fingerprint", &p.tls_fingerprint)?;
        Ok(())
    }
    fn identity(p: &RedfishParams) -> String {
        format!(
            "redfish:{}",
            p.port.unwrap_or_else(|| p.scheme.default_port())
        )
    }
    fn build(p: RedfishParams) -> Box<dyn Sensor> {
        Box::new(RedfishSensor(p))
    }
}

struct RedfishSensor(RedfishParams);

const MAX_BODY: usize = 2 * 1024 * 1024;
const MAX_MEMBERS: usize = 8;
const MAX_COMPONENTS: usize = 48;

struct Session<'a> {
    ctx: &'a PollContext,
    p: &'a RedfishParams,
    header: (String, String),
    /// The session resource to delete at the end.
    logout: Option<String>,
    deadline: tokio::time::Instant,
}

fn split_login(secret: &str) -> Result<(&str, &str), ProtoError> {
    secret
        .split_once(':')
        .filter(|(u, _)| !u.is_empty())
        .ok_or_else(|| ProtoError::config("the secret must be in the form user:password"))
}

impl<'a> Session<'a> {
    fn req(&self, method: WebMethod, path: &str) -> Result<WebRequest, ProtoError> {
        let left = self
            .deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .max(Duration::from_millis(100));
        let mut r = request_for(self.ctx, self.p.scheme, self.p.port, path, left, MAX_BODY)?;
        r.method = method;
        apply_tls(&mut r, self.p.verify_tls, &self.p.tls_fingerprint);
        r.headers = vec![
            self.header.clone(),
            ("Accept".into(), "application/json".into()),
            ("OData-Version".into(), "4.0".into()),
        ];
        Ok(r)
    }

    async fn get(&self, path: &str) -> Result<(Value, WebResponse), ProtoError> {
        let resp = self
            .ctx
            .clients
            .web
            .request(&self.req(WebMethod::Get, path)?)
            .await?;
        check(&resp, path)?;
        let v = serde_json::from_slice(&resp.body)
            .map_err(|e| ProtoError::protocol(format!("{path} is not JSON: {e}")))?;
        Ok((v, resp))
    }

    /// A linked resource that may be absent on this controller.
    async fn get_optional(&self, path: &str) -> Result<Option<Value>, ProtoError> {
        let resp = self
            .ctx
            .clients
            .web
            .request(&self.req(WebMethod::Get, path)?)
            .await?;
        if resp.status == 404 {
            return Ok(None);
        }
        check(&resp, path)?;
        Ok(serde_json::from_slice(&resp.body).ok())
    }
}

fn check(resp: &WebResponse, path: &str) -> Result<(), ProtoError> {
    match resp.status {
        200..=299 => {
            if resp.truncated {
                Err(ProtoError::protocol(format!(
                    "{path} is unexpectedly large"
                )))
            } else {
                Ok(())
            }
        }
        401 | 403 => Err(ProtoError::auth(format!(
            "the controller refused the credential (HTTP {})",
            resp.status
        ))),
        404 => Err(ProtoError::protocol(format!(
            "{path} does not exist on the controller (HTTP 404); is this a Redfish service?"
        ))),
        s => Err(ProtoError::protocol(format!("{path} answered HTTP {s}"))),
    }
}

/// Redfish health strings as numbers: 0 OK, 1 Warning, 2 Critical, `None` for absent.
fn health_code(v: &Value) -> Option<u8> {
    match v.as_str()? {
        "OK" => Some(0),
        "Warning" => Some(1),
        "Critical" => Some(2),
        _ => None,
    }
}

fn status_of(v: &Value) -> Option<u8> {
    let s = v.get("Status")?;
    // The roll-up includes the resources below; the plain health is the item itself.
    s.get("HealthRollup")
        .and_then(health_code)
        .or_else(|| s.get("Health").and_then(health_code))
}

fn members(v: &Value) -> Vec<String> {
    v.get("Members")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|m| m.get("@odata.id").and_then(Value::as_str))
                .filter(|p| p.starts_with('/') && !p.contains(".."))
                .take(MAX_MEMBERS)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn link(v: &Value, name: &str) -> Option<String> {
    v.get(name)?
        .get("@odata.id")?
        .as_str()
        .filter(|p| p.starts_with('/') && !p.contains(".."))
        .map(str::to_owned)
}

fn label(v: &Value) -> String {
    ["Name", "FanName", "MemberId", "Id"]
        .iter()
        .find_map(|k| v.get(*k).and_then(Value::as_str))
        .unwrap_or("unnamed")
        .to_owned()
}

fn word(code: u8) -> &'static str {
    match code {
        0 => "OK",
        1 => "Warning",
        _ => "Critical",
    }
}

#[derive(Default)]
struct Findings {
    health: Option<u8>,
    problems: Vec<String>,
    temps: Vec<(String, f64)>,
    temp_bad: usize,
    fans: Vec<(String, Option<f64>, Option<u8>)>,
    fan_bad: usize,
    psus: Vec<(String, Option<u8>)>,
    psu_bad: usize,
    watts: Option<f64>,
    power_state: Option<bool>,
}

impl Findings {
    fn worst(&mut self, code: Option<u8>, what: &str) {
        if let Some(c) = code {
            self.health = Some(self.health.map_or(c, |h| h.max(c)));
            if c > 0 {
                self.problems.push(format!("{what} is {}", word(c)));
            }
        }
    }
}

#[async_trait]
impl Sensor for RedfishSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let started = tokio::time::Instant::now();
        let deadline = started + step_timeout(ctx);
        let secret = match required_secret(ctx) {
            Ok(s) => s,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let (user, password) = match split_login(secret) {
            Ok(x) => x,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let mut session = Session {
            ctx,
            p,
            header: (
                "Authorization".into(),
                format!("Basic {}", base64(secret.as_bytes())),
            ),
            logout: None,
            deadline,
        };
        if p.auth == RedfishAuth::Session {
            let mut req = match session.req(WebMethod::Post, "/redfish/v1/SessionService/Sessions")
            {
                Ok(r) => r,
                Err(e) => return PollOutput::from_error(e, previous),
            };
            req.headers.retain(|(k, _)| k != "Authorization");
            req.json_body = Some(json!({"UserName": user, "Password": password}).to_string());
            let resp = match ctx.clients.web.request(&req).await {
                Ok(r) => r,
                Err(e) => return PollOutput::from_error(e, previous),
            };
            if let Err(e) = check(&resp, "the session service") {
                return PollOutput::from_error(e, previous);
            }
            let Some(token) = resp.header("x-auth-token").map(str::to_owned) else {
                return PollOutput::failed(
                    FailureKind::Protocol,
                    "the controller created a session but sent no X-Auth-Token",
                    previous,
                );
            };
            session.header = ("X-Auth-Token".into(), token);
            session.logout = resp
                .header("location")
                .and_then(|l| {
                    url::Url::parse(l)
                        .ok()
                        .map(|u| u.path().to_owned())
                        .or_else(|| l.starts_with('/').then(|| l.to_owned()))
                })
                .filter(|l| l.starts_with("/redfish/") && !l.contains(".."));
        }
        let result = collect(&session, p.components).await;
        if let Some(path) = session.logout.clone() {
            // Leave no session behind on the controller; a failure here changes nothing.
            if let Ok(req) = session.req(WebMethod::Delete, &path) {
                let _ = ctx.clients.web.request(&req).await;
            }
        }
        let f = match result {
            Ok(f) => f,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        render(f, p.components, started.elapsed(), previous)
    }
}

async fn collect(s: &Session<'_>, components: bool) -> Result<Findings, ProtoError> {
    let mut f = Findings::default();
    let (systems, _) = s.get("/redfish/v1/Systems").await?;
    for path in members(&systems) {
        let (sys, _) = s.get(&path).await?;
        let name = label(&sys);
        f.worst(status_of(&sys), &format!("system {name}"));
        if let Some(ps) = sys.get("PowerState").and_then(Value::as_str) {
            f.power_state = Some(f.power_state.unwrap_or(true) && ps == "On");
        }
    }
    let (chassis, _) = s.get("/redfish/v1/Chassis").await?;
    for path in members(&chassis) {
        let (ch, _) = s.get(&path).await?;
        let name = label(&ch);
        f.worst(status_of(&ch), &format!("chassis {name}"));
        if let Some(l) = link(&ch, "Thermal")
            && let Some(t) = s.get_optional(&l).await?
        {
            for item in t
                .get("Temperatures")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let n = label(item);
                if let Some(c) = item.get("ReadingCelsius").and_then(Value::as_f64) {
                    f.temps.push((n.clone(), c));
                }
                let code = status_of(item);
                if code.is_some_and(|c| c > 0) {
                    f.temp_bad += 1;
                }
                f.worst(code, &format!("temperature {n}"));
            }
            for item in t
                .get("Fans")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let n = label(item);
                let code = status_of(item);
                if code.is_some_and(|c| c > 0) {
                    f.fan_bad += 1;
                }
                f.fans
                    .push((n.clone(), item.get("Reading").and_then(Value::as_f64), code));
                f.worst(code, &format!("fan {n}"));
            }
        }
        if let Some(l) = link(&ch, "Power")
            && let Some(pw) = s.get_optional(&l).await?
        {
            for item in pw
                .get("PowerSupplies")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let n = label(item);
                let code = status_of(item);
                // An absent supply (empty bay) is not a failure.
                let absent = item["Status"]["State"].as_str() == Some("Absent");
                if !absent {
                    if code.is_some_and(|c| c > 0) {
                        f.psu_bad += 1;
                    }
                    f.psus.push((n.clone(), code));
                    f.worst(code, &format!("power supply {n}"));
                }
            }
            if let Some(w) = pw
                .get("PowerControl")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(|c| c.get("PowerConsumedWatts"))
                .and_then(Value::as_f64)
            {
                f.watts = Some(w);
            }
        }
    }
    let _ = components;
    Ok(f)
}

fn render(f: Findings, components: bool, took: Duration, previous: Option<Value>) -> PollOutput {
    let opt = |k: &str, v: Option<f64>| match v {
        Some(v) => ChannelValue::new(k, v),
        None => ChannelValue::unknown(k),
    };
    let hottest = f.temps.iter().map(|t| t.1).reduce(f64::max);
    let slowest = f.fans.iter().filter_map(|x| x.1).reduce(f64::min);
    let mut channels = vec![
        opt("health", f.health.map(f64::from)),
        opt("power_on", f.power_state.map(|b| f64::from(u8::from(b)))),
        opt("temp_max_c", hottest),
        ChannelValue::new("temps_unhealthy", f.temp_bad as f64),
        ChannelValue::new("fans_unhealthy", f.fan_bad as f64),
        ChannelValue::new("psus_unhealthy", f.psu_bad as f64),
        opt("fan_min_reading", slowest),
        opt("power_watts", f.watts),
        ChannelValue::new("api_ms", ms(took)),
    ];
    if components {
        let mut used: BTreeSet<String> = channels.iter().map(|c| c.key.to_string()).collect();
        let mut add = |prefix: &str, name: &str, v: Option<f64>| {
            if used.len() >= MAX_COMPONENTS + 9 {
                return;
            }
            let base = format!("{prefix}_{}", key_from_label(name));
            let base: String = base.chars().take(40).collect();
            let mut key = base.clone();
            let mut n = 2;
            while !used.insert(key.clone()) {
                key = format!("{base}_{n}");
                n += 1;
            }
            channels.push(opt(&key, v));
        };
        for (n, c) in &f.temps {
            add("temp", n, Some(*c));
        }
        for (n, reading, _) in &f.fans {
            add("fan", n, *reading);
        }
        for (n, code) in &f.psus {
            add("psu", n, code.map(f64::from));
        }
    }
    let (verdict, message) = match f.health {
        None => (None, "the controller reports no health status".to_owned()),
        Some(0) => (
            None,
            format!(
                "health OK{}",
                hottest.map_or(String::new(), |t| format!(", hottest sensor {t:.0} C"))
            ),
        ),
        Some(1) => (Some(Health::Warning), f.problems.join("; ")),
        Some(_) => (Some(Health::Down), f.problems.join("; ")),
    };
    let power_off = f.power_state == Some(false);
    let (verdict, message) = if power_off {
        (
            Some(Health::Down),
            format!(
                "the system is powered off{}",
                if message.is_empty() {
                    String::new()
                } else {
                    format!("; {message}")
                }
            ),
        )
    } else {
        (verdict, message)
    };
    PollOutput::ok(channels, verdict, Some(message), previous)
}
