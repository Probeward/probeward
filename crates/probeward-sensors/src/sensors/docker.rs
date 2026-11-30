//! The `docker_container` sensor: state, health, restart count, CPU and memory of one container,
//! read from the Docker Engine API.
//!
//! The API is reached over TLS with a client certificate (the `tls_client` credential), which is
//! how the daemon is meant to be exposed on a network. Plain HTTP is available only when the
//! sensor sets `allow_insecure`, and says so in every message.

use super::web_common::{Scheme, validate_fingerprint};
use crate::error::ProtoError;
use crate::proto::pin::normalise_fingerprint;
use crate::proto::web::{ClientIdentity, WebClient, WebRequest, certificates_from_pem};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use probeward_model::{ChannelValue, Credential, FailureKind, Health, PollTarget};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

/// The Docker daemon's conventional ports: TLS with client certificates, and plain TCP.
pub const TLS_PORT: u16 = 2376;
pub const PLAIN_PORT: u16 = 2375;

const MAX_BODY: usize = 2 * 1024 * 1024;

/// Appended to every message of a sensor that talks plain HTTP.
const INSECURE_WARNING: &str = "[warning: plain HTTP, the Docker API is neither encrypted nor \
                                authenticated; use TLS with a client certificate]";

fn default_true() -> bool {
    true
}

/// Parameters of the `docker_container` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DockerParams {
    /// The container's name or its id (the whole id or the first twelve digits).
    pub container: String,
    /// TCP port of the Docker API. Defaults to 2376, or 2375 with `allow_insecure`.
    #[serde(default)]
    pub port: Option<u16>,
    /// Talk plain HTTP, with no encryption and no authentication of either side. Anyone who can
    /// reach the port can control Docker, and anyone on the path can read the answers. Leave this
    /// off; the sensor uses TLS with the client certificate of its `tls_client` credential.
    #[serde(default)]
    pub allow_insecure: bool,
    /// Check the server's certificate against the authority in the credential, or the system
    /// store when the credential names none. Ignored when `tls_fingerprint` is set.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// SHA-256 fingerprint of the one server certificate to accept, instead of checking the chain.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
    /// Read CPU and memory figures. They cost the daemon about a second of sampling per poll.
    #[serde(default = "default_true")]
    pub stats: bool,
}

/// Container names are `[a-zA-Z0-9][a-zA-Z0-9_.-]*`; ids are hexadecimal. Nothing else can get
/// into the URL path.
pub fn validate_container(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
    if ok {
        Ok(())
    } else {
        Err(
            "must be a container name or id: letters, digits, `_`, `.` and `-`, starting with a \
             letter or digit, at most 128 characters"
                .into(),
        )
    }
}

pub struct DockerContainer;

impl KindSpec for DockerContainer {
    const KIND: &'static str = "docker_container";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::OptionalTlsClient;
    type Params = DockerParams;

    fn validate(p: &DockerParams) -> Result<(), ParamError> {
        validate_container(&p.container).map_err(|m| ParamError::field("container", m))?;
        if p.port == Some(0) {
            return Err(ParamError::field("port", "must be between 1 and 65535"));
        }
        validate_fingerprint("tls_fingerprint", &p.tls_fingerprint)?;
        if p.allow_insecure && p.tls_fingerprint.is_some() {
            return Err(ParamError::field(
                "tls_fingerprint",
                "has no meaning with allow_insecure: there is no TLS to pin",
            ));
        }
        Ok(())
    }

    fn identity(p: &DockerParams) -> String {
        format!("docker_container:{}", p.container)
    }

    fn build(p: DockerParams) -> Box<dyn Sensor> {
        Box::new(DockerSensor(p))
    }
}

struct DockerSensor(DockerParams);

// ------------------------------------------------------------------------------ the API

/// How to reach one daemon: what the sensor and discovery both need.
pub struct Endpoint {
    pub target: PollTarget,
    pub port: u16,
    pub insecure: bool,
    pub identity: Option<ClientIdentity>,
    pub roots: Vec<Vec<u8>>,
    pub verify_tls: bool,
    pub pin: Option<String>,
}

impl Endpoint {
    /// The endpoint a sensor's parameters and credential describe. A failure here is a
    /// configuration failure: nothing has been sent.
    pub fn of(
        ctx: &PollContext,
        port: Option<u16>,
        allow_insecure: bool,
        verify_tls: bool,
        pin: &Option<String>,
    ) -> Result<Self, ProtoError> {
        Self::build(
            &ctx.target,
            ctx.credential.as_ref(),
            port,
            allow_insecure,
            verify_tls,
            pin,
        )
    }

    /// The same without a poll context, which discovery has none of.
    pub fn build(
        target: &PollTarget,
        credential: Option<&Credential>,
        port: Option<u16>,
        allow_insecure: bool,
        verify_tls: bool,
        pin: &Option<String>,
    ) -> Result<Self, ProtoError> {
        let mut e = Endpoint {
            target: target.clone(),
            port: port.unwrap_or(if allow_insecure { PLAIN_PORT } else { TLS_PORT }),
            insecure: allow_insecure,
            identity: None,
            roots: Vec::new(),
            verify_tls,
            pin: pin.as_deref().and_then(|p| normalise_fingerprint(p).ok()),
        };
        if allow_insecure {
            return Ok(e);
        }
        match credential {
            Some(Credential::TlsClient {
                certificate,
                private_key,
                ca_certificate,
            }) => {
                e.identity = Some(
                    ClientIdentity::from_pem(certificate, private_key).map_err(|m| {
                        ProtoError::config(format!("the tls_client credential: {m}"))
                    })?,
                );
                if let Some(ca) = ca_certificate {
                    e.roots = certificates_from_pem(ca);
                    if e.roots.is_empty() {
                        return Err(ProtoError::config(
                            "the tls_client credential: the authority holds no PEM certificate",
                        ));
                    }
                }
                Ok(e)
            }
            Some(other) => Err(ProtoError::config(format!(
                "this sensor needs a tls_client credential but the one assigned is {}",
                other.kind()
            ))),
            None => Err(ProtoError::config(
                "this sensor needs a tls_client credential (the client certificate the Docker \
                 daemon trusts) and none is assigned to it or inherited; to use plain HTTP \
                 anyway, set allow_insecure",
            )),
        }
    }

    fn request(&self, path: &str, timeout: Duration) -> Result<WebRequest, ProtoError> {
        let scheme = if self.insecure {
            Scheme::Http
        } else {
            Scheme::Https
        };
        let mut req = WebRequest::get(
            request_url(&self.target, scheme, self.port, path)?,
            timeout,
            MAX_BODY,
        );
        req.connect_addr = Some(std::net::SocketAddr::new(self.target.address, self.port));
        req.verify_tls = self.verify_tls;
        req.tls_fingerprint = self.pin.clone();
        req.client_identity = self.identity.clone();
        req.extra_roots = self.roots.clone();
        req.headers = vec![("Accept".into(), "application/json".into())];
        Ok(req)
    }

    /// GET one API path. A status that is not 200 becomes the failure it means; 404 is
    /// returned as `None` so that the caller can say what was missing.
    pub async fn get(
        &self,
        web: &dyn WebClient,
        path: &str,
        timeout: Duration,
    ) -> Result<Option<(Value, Duration)>, ProtoError> {
        let resp = web.request(&self.request(path, timeout)?).await?;
        match resp.status {
            200 => {}
            404 => return Ok(None),
            401 | 403 => {
                return Err(ProtoError::auth(format!(
                    "the Docker daemon answered HTTP {}{}",
                    resp.status,
                    daemon_message(&resp.body)
                )));
            }
            other => {
                return Err(ProtoError::protocol(format!(
                    "the Docker daemon answered HTTP {other}{}",
                    daemon_message(&resp.body)
                )));
            }
        }
        if resp.truncated {
            return Err(ProtoError::protocol(
                "the Docker daemon's answer is larger than the sensor reads",
            ));
        }
        let value = serde_json::from_slice(&resp.body).map_err(|_| {
            ProtoError::protocol(
                "the answer is not JSON: is this port the Docker Engine API?".to_owned(),
            )
        })?;
        Ok(Some((value, resp.elapsed)))
    }
}

/// `{"message":"..."}` is how the daemon explains a refusal.
fn daemon_message(body: &[u8]) -> String {
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v["message"].as_str().map(str::to_owned))
        .map(|m| format!(": {}", m.chars().take(160).collect::<String>()))
        .unwrap_or_default()
}

fn request_url(
    target: &PollTarget,
    scheme: Scheme,
    port: u16,
    path: &str,
) -> Result<String, ProtoError> {
    let host = super::web_common::host_for_url(target.address, target.hostname.as_deref())?;
    Ok(format!("{}://{host}:{port}{path}", scheme.as_str()))
}

// ----------------------------------------------------------------------------- the readings

/// The `state` channel's values.
pub fn state_code(status: &str) -> f64 {
    match status {
        "created" => 1.0,
        "running" => 2.0,
        "paused" => 3.0,
        "restarting" => 4.0,
        "removing" => 5.0,
        "exited" => 6.0,
        "dead" => 7.0,
        _ => 8.0,
    }
}

/// The value of `state` for a container that does not exist.
pub const STATE_MISSING: f64 = 0.0;

/// The `health` channel's values. A container without a health check reports 0.
pub fn health_code(status: Option<&str>) -> f64 {
    match status {
        Some("starting") => 1.0,
        Some("healthy") => 2.0,
        Some("unhealthy") => 3.0,
        _ => 0.0,
    }
}

/// What `GET /containers/{id}/json` says that the sensor uses.
#[derive(Clone, Debug, PartialEq)]
pub struct Inspect {
    pub name: String,
    pub image: String,
    pub status: String,
    pub running: bool,
    pub oom_killed: bool,
    pub exit_code: Option<i64>,
    pub health: Option<String>,
    pub restart_count: u64,
    /// Seconds since the container's current run began, when it is running.
    pub uptime_secs: Option<f64>,
}

pub fn parse_inspect(v: &Value, now: i64) -> Option<Inspect> {
    let state = v.get("State")?;
    let status = state["Status"].as_str()?.to_owned();
    let running = state["Running"].as_bool().unwrap_or(false);
    let uptime_secs = if running {
        state["StartedAt"]
            .as_str()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|t| (now - t.timestamp()).max(0) as f64)
    } else {
        None
    };
    Some(Inspect {
        name: v["Name"]
            .as_str()
            .unwrap_or_default()
            .trim_start_matches('/')
            .to_owned(),
        image: v["Config"]["Image"].as_str().unwrap_or_default().to_owned(),
        status,
        running,
        oom_killed: state["OOMKilled"].as_bool().unwrap_or(false),
        exit_code: state["ExitCode"].as_i64(),
        health: state["Health"]["Status"].as_str().map(str::to_owned),
        restart_count: v["RestartCount"].as_u64().unwrap_or(0),
        uptime_secs,
    })
}

/// What `GET /containers/{id}/stats?stream=false` says that the sensor uses.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Stats {
    /// Percent of one core, as `docker stats` prints it: 100 is one core fully used.
    pub cpu_pct: Option<f64>,
    /// Memory in use without the page cache the kernel can take back, as `docker stats` counts it.
    pub memory_bytes: Option<f64>,
    pub memory_limit_bytes: Option<f64>,
    pub memory_pct: Option<f64>,
}

pub fn parse_stats(v: &Value) -> Stats {
    let cpu = &v["cpu_stats"];
    let pre = &v["precpu_stats"];
    let total = cpu["cpu_usage"]["total_usage"].as_f64();
    let pre_total = pre["cpu_usage"]["total_usage"].as_f64();
    let system = cpu["system_cpu_usage"].as_f64();
    let pre_system = pre["system_cpu_usage"].as_f64();
    let cpus = cpu["online_cpus"]
        .as_f64()
        .filter(|c| *c > 0.0)
        .or_else(|| {
            cpu["cpu_usage"]["percpu_usage"]
                .as_array()
                .map(|a| a.len() as f64)
                .filter(|c| *c > 0.0)
        });
    // The first sample of a container has nothing before it; a zero system delta cannot be
    // divided by.
    let cpu_pct = match (total, pre_total, system, pre_system, cpus) {
        (Some(t), Some(pt), Some(s), Some(ps), Some(n)) if s > ps && t >= pt && pt > 0.0 => {
            Some((t - pt) / (s - ps) * n * 100.0)
        }
        _ => None,
    };
    let mem = &v["memory_stats"];
    let usage = mem["usage"].as_f64();
    // cgroup v2 calls the reclaimable page cache `inactive_file`, v1 `total_inactive_file`.
    let cache = mem["stats"]["inactive_file"]
        .as_f64()
        .or_else(|| mem["stats"]["total_inactive_file"].as_f64())
        .unwrap_or(0.0);
    let memory_bytes = usage.map(|u| (u - cache).max(0.0));
    let memory_limit_bytes = mem["limit"].as_f64().filter(|l| *l > 0.0);
    let memory_pct = match (memory_bytes, memory_limit_bytes) {
        (Some(m), Some(l)) => Some(m / l * 100.0),
        _ => None,
    };
    Stats {
        cpu_pct,
        memory_bytes,
        memory_limit_bytes,
        memory_pct,
    }
}

fn opt(key: &str, value: Option<f64>) -> ChannelValue {
    match value {
        Some(v) => ChannelValue::new(key, v),
        None => ChannelValue::unknown(key),
    }
}

fn read_restarts(state: Option<&Value>) -> Option<u64> {
    state?["restart_count"].as_u64()
}

#[async_trait]
impl Sensor for DockerSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let endpoint = match Endpoint::of(
            ctx,
            p.port,
            p.allow_insecure,
            p.verify_tls,
            &p.tls_fingerprint,
        ) {
            Ok(e) => e,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let started = Instant::now();
        let budget = step_timeout(ctx);
        let web = ctx.clients.web.as_ref();
        let warning = if p.allow_insecure {
            format!(" {INSECURE_WARNING}")
        } else {
            String::new()
        };

        let inspected = match endpoint
            .get(web, &format!("/containers/{}/json", p.container), budget)
            .await
        {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let Some((json, _)) = inspected else {
            // A container that is gone is what the sensor exists to notice, so it is a reading
            // and not a failed poll.
            let channels = vec![
                ChannelValue::new("state", STATE_MISSING),
                ChannelValue::unknown("health"),
                ChannelValue::unknown("restart_count"),
                ChannelValue::unknown("restarts_new"),
                ChannelValue::unknown("uptime_s"),
                ChannelValue::unknown("exit_code"),
                ChannelValue::unknown("cpu_pct"),
                ChannelValue::unknown("memory_bytes"),
                ChannelValue::unknown("memory_pct"),
                ChannelValue::new("response_ms", ms(started.elapsed())),
            ];
            return PollOutput::ok(
                channels,
                Some(Health::Down),
                Some(format!("there is no container {}{warning}", p.container)),
                previous,
            );
        };
        let Some(c) = parse_inspect(&json, ctx.now.timestamp()) else {
            return PollOutput::failed(
                FailureKind::Protocol,
                "the answer does not describe a container: is this port the Docker Engine API?",
                previous,
            );
        };

        let stats = if p.stats && c.running {
            let left = budget.saturating_sub(started.elapsed());
            match endpoint
                .get(
                    web,
                    &format!("/containers/{}/stats?stream=false", p.container),
                    left.max(Duration::from_millis(100)),
                )
                .await
            {
                Ok(Some((v, _))) => Some(parse_stats(&v)),
                Ok(None) => None,
                Err(e) => return PollOutput::from_error(e, previous),
            }
        } else {
            None
        };

        let previous_restarts = read_restarts(previous.as_ref());
        // A count that went down means the container was recreated: no figure for that poll.
        let new_restarts = match previous_restarts {
            Some(before) if c.restart_count >= before => Some((c.restart_count - before) as f64),
            _ => None,
        };
        let mut verdict = match c.status.as_str() {
            "running" => None,
            "paused" | "removing" => Some(Health::Warning),
            "created" | "restarting" | "exited" | "dead" => Some(Health::Down),
            _ => Some(Health::Warning),
        };
        if c.health.as_deref() == Some("unhealthy") {
            verdict = Some(Health::Down);
        }
        let mut message = format!("{} ({}) is {}", c.name, c.image, c.status);
        if !c.running
            && let Some(code) = c.exit_code
        {
            message.push_str(&format!(", exit code {code}"));
            if c.oom_killed {
                message.push_str(" (killed for lack of memory)");
            }
        }
        if let Some(h) = &c.health {
            message.push_str(&format!(", health {h}"));
        }
        if c.restart_count > 0 {
            message.push_str(&format!(", restarted {} time(s)", c.restart_count));
        }
        message.push_str(&warning);

        let s = stats.unwrap_or(Stats {
            cpu_pct: None,
            memory_bytes: None,
            memory_limit_bytes: None,
            memory_pct: None,
        });
        let channels = vec![
            ChannelValue::new("state", state_code(&c.status)),
            ChannelValue::new("health", health_code(c.health.as_deref())),
            ChannelValue::new("restart_count", c.restart_count as f64),
            opt("restarts_new", new_restarts),
            opt("uptime_s", c.uptime_secs),
            opt(
                "exit_code",
                if c.running {
                    None
                } else {
                    c.exit_code.map(|c| c as f64)
                },
            ),
            opt("cpu_pct", s.cpu_pct),
            opt("memory_bytes", s.memory_bytes),
            opt("memory_pct", s.memory_pct),
            ChannelValue::new("response_ms", ms(started.elapsed())),
        ];
        PollOutput::ok(
            channels,
            verdict,
            Some(message),
            Some(json!({ "restart_count": c.restart_count })),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_names_and_ids_only() {
        for ok in ["web", "shop-web-nginx-1", "a_b.c-d", "3c4dce5f7802", "A1"] {
            assert!(validate_container(ok).is_ok(), "{ok}");
        }
        for bad in [
            "", "-x", ".x", "_x", "a/b", "a b", "../x", "a?all=1", "a%2f", "a\n", "\u{fc}x",
        ] {
            assert!(validate_container(bad).is_err(), "{bad:?}");
        }
        assert!(validate_container(&"a".repeat(129)).is_err());
    }

    #[test]
    fn cpu_is_the_share_of_the_host_in_cores() {
        let v = json!({
            "cpu_stats": {"cpu_usage": {"total_usage": 2_000}, "system_cpu_usage": 20_000,
                          "online_cpus": 4},
            "precpu_stats": {"cpu_usage": {"total_usage": 1_000}, "system_cpu_usage": 10_000},
            "memory_stats": {"usage": 1000, "limit": 4000,
                             "stats": {"inactive_file": 200}},
        });
        let s = parse_stats(&v);
        // 1000 of 10000 on four cores is 0.4 of a core.
        assert!((s.cpu_pct.unwrap() - 40.0).abs() < 1e-9);
        assert_eq!(s.memory_bytes, Some(800.0));
        assert_eq!(s.memory_pct, Some(20.0));
    }

    #[test]
    fn memory_reads_the_cgroup_v1_cache_field_and_survives_missing_figures() {
        let v = json!({"memory_stats": {"usage": 500, "limit": 1000,
                                         "stats": {"total_inactive_file": 100}}});
        let s = parse_stats(&v);
        assert_eq!((s.memory_bytes, s.memory_pct), (Some(400.0), Some(40.0)));
        assert_eq!(s.cpu_pct, None);
        // A stopped container answers with empty sections.
        let s = parse_stats(&json!({"cpu_stats": {}, "precpu_stats": {}, "memory_stats": {}}));
        assert_eq!(
            (s.cpu_pct, s.memory_bytes, s.memory_pct),
            (None, None, None)
        );
        // A page cache larger than the usage figure does not make it negative.
        let v = json!({"memory_stats": {"usage": 50, "stats": {"inactive_file": 100}}});
        assert_eq!(parse_stats(&v).memory_bytes, Some(0.0));
    }

    #[test]
    fn the_first_sample_has_no_cpu_figure() {
        let v = json!({
            "cpu_stats": {"cpu_usage": {"total_usage": 2_000}, "system_cpu_usage": 20_000,
                          "online_cpus": 4},
            "precpu_stats": {"cpu_usage": {"total_usage": 0}, "system_cpu_usage": 0},
        });
        assert_eq!(parse_stats(&v).cpu_pct, None);
    }

    #[test]
    fn inspect_reads_state_health_and_restarts() {
        let v = json!({"Name": "/web", "RestartCount": 3, "Config": {"Image": "nginx:1"},
            "State": {"Status": "running", "Running": true, "OOMKilled": false, "ExitCode": 0,
                      "StartedAt": "2026-11-30T10:00:00.5Z",
                      "Health": {"Status": "unhealthy"}}});
        let i = parse_inspect(&v, 1_795_990_800 + 100).unwrap();
        assert_eq!((i.name.as_str(), i.image.as_str()), ("web", "nginx:1"));
        assert_eq!(i.restart_count, 3);
        assert_eq!(i.health.as_deref(), Some("unhealthy"));
        assert!(i.running);
        assert!(i.uptime_secs.is_some());
        assert_eq!(state_code("running"), 2.0);
        assert_eq!(health_code(i.health.as_deref()), 3.0);
        assert_eq!(health_code(None), 0.0);
        assert!(parse_inspect(&json!({"message": "x"}), 0).is_none());
    }
}
