//! Proxmox VE over its REST API with a read-only API token: `proxmox_node`, `proxmox_guest`
//! and `proxmox_storage`.
//!
//! Checked against a real Proxmox VE 9.1 host; the tests replay scrubbed recordings of its
//! answers (`fixtures/proxmox`).

use super::web_common::{Scheme, apply_tls, pinned_get, required_secret, validate_fingerprint};
use crate::error::ProtoError;
use crate::proto::web::WebClient;
use crate::rate::{CounterSample, per_second};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind, Health, PollTarget};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub(crate) fn default_port() -> u16 {
    8006
}
pub(crate) fn default_true() -> bool {
    true
}

pub(crate) fn validate_port(port: u16) -> Result<(), ParamError> {
    if port == 0 {
        return Err(ParamError::field("port", "must be between 1 and 65535"));
    }
    Ok(())
}

/// Node and storage names are DNS-label-like; this is stricter than Proxmox, and keeps
/// them safe in a URL path.
pub(crate) fn validate_name(field: &str, name: &str) -> Result<(), ParamError> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && !name.starts_with('.');
    if ok {
        Ok(())
    } else {
        Err(ParamError::field(
            field,
            "must be 1 to 64 characters of letters, digits, `-`, `_` and `.`",
        ))
    }
}

/// The connection settings every Proxmox sensor takes.
pub(crate) struct Tls {
    pub(crate) port: u16,
    pub(crate) verify: bool,
    pub(crate) pin: Option<String>,
}

impl Tls {
    pub(crate) fn of(port: u16, verify: bool, pin: &Option<String>) -> Self {
        Self {
            port,
            verify,
            pin: pin.clone(),
        }
    }
}

/// What a token with no role is told when it can list a node but not read it.
pub(crate) fn no_audit_message(node: &str) -> String {
    format!(
        "the token sees node {node:?} but not its figures: it lacks Sys.Audit on /nodes/{node} \
         (give it the PVEAuditor role)"
    )
}

/// A token is `user@realm!tokenid=secret`.
pub(crate) fn check_token(token: &str) -> Result<(), ProtoError> {
    if !token.contains('!') || !token.contains('=') || token.chars().any(char::is_control) {
        return Err(ProtoError::config(
            "the secret is not an API token in the form user@realm!tokenid=secret",
        ));
    }
    Ok(())
}

/// GET one API path and return its `data`. The credential is the API token in the form
/// `user@realm!tokenid=secret`.
pub(crate) async fn api(
    ctx: &PollContext,
    tls: &Tls,
    path_and_query: &str,
) -> Result<(Value, std::time::Duration), ProtoError> {
    let token = required_secret(ctx)?;
    check_token(token)?;
    get(
        ctx.clients.web.as_ref(),
        &ctx.target,
        token,
        tls,
        step_timeout(ctx),
        path_and_query,
    )
    .await
}

/// [`api`] without a poll context: what discovery uses, with the address it is looking at.
pub(crate) async fn get(
    web: &dyn WebClient,
    target: &PollTarget,
    token: &str,
    tls: &Tls,
    timeout: std::time::Duration,
    path_and_query: &str,
) -> Result<(Value, std::time::Duration), ProtoError> {
    let mut req = pinned_get(
        target,
        Scheme::Https,
        tls.port,
        &format!("/api2/json{path_and_query}"),
        timeout,
        4 * 1024 * 1024,
    )?;
    apply_tls(&mut req, tls.verify, &tls.pin);
    req.headers = vec![
        ("Authorization".into(), format!("PVEAPIToken={token}")),
        ("Accept".into(), "application/json".into()),
    ];
    let resp = web.request(&req).await?;
    // Proxmox explains its refusals in the body, so the status is judged here and not by the
    // shared helper, which would drop the explanation.
    match resp.status {
        595 | 596 => {
            return Err(ProtoError::unreachable(
                "the Proxmox node could not reach the node you asked about",
            ));
        }
        401 => {
            return Err(ProtoError::auth(
                "Proxmox refused the token (HTTP 401): the token id or secret is wrong, the realm \
                 is wrong, or the token has expired or been revoked",
            ));
        }
        403 => {
            return Err(ProtoError::auth(format!(
                "Proxmox denied the request (HTTP 403): {}",
                pve_message(&resp.body)
                    .unwrap_or_else(|| "the token lacks a privilege it needs".to_owned())
            )));
        }
        s if !(200..300).contains(&s) => {
            let detail = pve_message(&resp.body).map_or(String::new(), |m| format!(": {m}"));
            return Err(ProtoError::protocol(format!(
                "the Proxmox API answered HTTP {s}{detail}"
            )));
        }
        _ => {}
    }
    if resp.truncated {
        return Err(ProtoError::protocol(
            "the Proxmox answer is unexpectedly large",
        ));
    }
    let doc: Value = serde_json::from_slice(&resp.body)
        .map_err(|e| ProtoError::protocol(format!("the Proxmox answer is not JSON: {e}")))?;
    let data = doc
        .get("data")
        .cloned()
        .ok_or_else(|| ProtoError::protocol("the Proxmox answer has no `data`"))?;
    Ok((data, resp.elapsed))
}

/// What Proxmox says about a refusal or an error: its `message`, and the parameter errors it
/// lists, on one line. It never contains the token, which only travels in a request header.
pub(crate) fn pve_message(body: &[u8]) -> Option<String> {
    let doc: Value = serde_json::from_slice(body).ok()?;
    let mut text = doc
        .get("message")
        .and_then(Value::as_str)?
        .trim()
        .to_owned();
    if let Some(errors) = doc.get("errors").and_then(Value::as_object) {
        for (field, why) in errors {
            if let Some(why) = why.as_str() {
                text.push_str(&format!(" ({field}: {})", why.trim()));
            }
        }
    }
    let text: String = text.chars().filter(|c| !c.is_control()).take(240).collect();
    (!text.is_empty()).then_some(text)
}

pub(crate) fn num(v: &Value, key: &str) -> Option<f64> {
    v.get(key)
        .and_then(|x| {
            x.as_f64()
                .or_else(|| x.as_str().and_then(|s| s.parse().ok()))
        })
        .filter(|f| f.is_finite())
}

pub(crate) fn opt(key: &str, v: Option<f64>) -> ChannelValue {
    match v {
        Some(v) => ChannelValue::new(key, v),
        None => ChannelValue::unknown(key),
    }
}

// ------------------------------------------------------------------------------- node

/// Parameters of the `proxmox_node` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProxmoxNodeParams {
    /// API port.
    #[serde(default = "default_port")]
    pub port: u16,
    /// The node's name, as the cluster calls it (`pve1`).
    pub node: String,
    /// Check the API certificate. Proxmox installs a self-signed one, so a site that has not
    /// replaced it must turn this off.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// Trust exactly the one certificate with this SHA-256 fingerprint (64 hexadecimal digits,
    /// with or without colons, in either case), whatever its chain, dates or name say; then
    /// `verify_tls` is not needed. A different certificate is refused with its fingerprint in
    /// the message. `openssl s_client -connect HOST:8006 </dev/null | openssl x509 -noout
    /// -fingerprint -sha256` prints it.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
}

pub struct ProxmoxNode;

impl KindSpec for ProxmoxNode {
    const KIND: &'static str = "proxmox_node";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Secret;
    type Params = ProxmoxNodeParams;

    fn validate(p: &ProxmoxNodeParams) -> Result<(), ParamError> {
        validate_port(p.port)?;
        validate_fingerprint("tls_fingerprint", &p.tls_fingerprint)?;
        validate_name("node", &p.node)
    }
    fn identity(p: &ProxmoxNodeParams) -> String {
        format!("proxmox_node:{}", p.node)
    }
    fn build(p: ProxmoxNodeParams) -> Box<dyn Sensor> {
        Box::new(NodeSensor(p))
    }
}

struct NodeSensor(ProxmoxNodeParams);

#[async_trait]
impl Sensor for NodeSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let (data, took) = match api(
            ctx,
            &Tls::of(p.port, p.verify_tls, &p.tls_fingerprint),
            "/nodes",
        )
        .await
        {
            Ok(d) => d,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let Some(node) = data.as_array().and_then(|a| {
            a.iter()
                .find(|n| n["node"].as_str() == Some(p.node.as_str()))
        }) else {
            return PollOutput::failed(
                FailureKind::Protocol,
                format!("the cluster does not list a node named {:?}", p.node),
                previous,
            );
        };
        let online = node["status"].as_str() == Some("online");
        // Without `Sys.Audit` Proxmox still lists the node, with its name and status only. A
        // sensor that said "online" with no figures would hide the missing privilege.
        if online && num(node, "maxmem").is_none() {
            return PollOutput::failed(
                FailureKind::AuthFailed,
                no_audit_message(&p.node),
                previous,
            );
        }
        let disk_pct = match (num(node, "disk"), num(node, "maxdisk")) {
            (Some(u), Some(t)) if t > 0.0 => Some(u / t * 100.0),
            _ => None,
        };
        let mem_pct = match (num(node, "mem"), num(node, "maxmem")) {
            (Some(u), Some(t)) if t > 0.0 => Some(u / t * 100.0),
            _ => None,
        };
        let channels = vec![
            ChannelValue::new("online", f64::from(u8::from(online))),
            opt("cpu_pct", num(node, "cpu").map(|c| c * 100.0)),
            opt("mem_used_pct", mem_pct),
            opt("mem_used_bytes", num(node, "mem")),
            opt("mem_total_bytes", num(node, "maxmem")),
            opt("uptime_s", num(node, "uptime")),
            opt("disk_used_pct", disk_pct),
            opt("disk_used_bytes", num(node, "disk")),
            opt("disk_total_bytes", num(node, "maxdisk")),
            ChannelValue::new("api_ms", ms(took)),
        ];
        let message = format!(
            "{} is {}{}{}",
            p.node,
            node["status"].as_str().unwrap_or("unknown"),
            mem_pct.map_or(String::new(), |m| format!(", memory {m:.0}%")),
            disk_pct.map_or(String::new(), |d| format!(", root disk {d:.0}%"))
        );
        PollOutput::ok(
            channels,
            (!online).then_some(Health::Down),
            Some(message),
            previous,
        )
    }
}

// ------------------------------------------------------------------------------ guest

/// Parameters of the `proxmox_guest` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProxmoxGuestParams {
    /// API port.
    #[serde(default = "default_port")]
    pub port: u16,
    /// The guest's numeric id (VMID). The guest is found wherever it runs in the cluster, so
    /// a migration does not break the sensor.
    pub vmid: u32,
    /// The sensor is Down when the guest is not running. Turn this off for a guest that is
    /// meant to be stopped most of the time.
    #[serde(default = "default_true")]
    pub expect_running: bool,
    /// Check the API certificate. Proxmox installs a self-signed one.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// Trust exactly the one certificate with this SHA-256 fingerprint (64 hexadecimal digits,
    /// with or without colons, in either case), whatever its chain, dates or name say; then
    /// `verify_tls` is not needed. A different certificate is refused with its fingerprint in
    /// the message. `openssl s_client -connect HOST:8006 </dev/null | openssl x509 -noout
    /// -fingerprint -sha256` prints it.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
}

pub struct ProxmoxGuest;

impl KindSpec for ProxmoxGuest {
    const KIND: &'static str = "proxmox_guest";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Secret;
    type Params = ProxmoxGuestParams;

    fn validate(p: &ProxmoxGuestParams) -> Result<(), ParamError> {
        validate_port(p.port)?;
        validate_fingerprint("tls_fingerprint", &p.tls_fingerprint)?;
        if !(100..=999_999_999).contains(&p.vmid) {
            return Err(ParamError::field(
                "vmid",
                "must be between 100 and 999999999",
            ));
        }
        Ok(())
    }
    fn identity(p: &ProxmoxGuestParams) -> String {
        format!("proxmox_guest:{}", p.vmid)
    }
    fn build(p: ProxmoxGuestParams) -> Box<dyn Sensor> {
        Box::new(GuestSensor(p))
    }
}

struct GuestSensor(ProxmoxGuestParams);

/// Whether the cluster lists `node` as offline. A failed lookup counts as "not offline": the
/// guest answer was good, and a second request failing must not hide it.
async fn node_is_offline(ctx: &PollContext, tls: &Tls, node: &str) -> bool {
    let Ok((nodes, _)) = api(ctx, tls, "/cluster/resources?type=node").await else {
        return false;
    };
    nodes.as_array().is_some_and(|a| {
        a.iter()
            .any(|n| n["node"].as_str() == Some(node) && n["status"].as_str() == Some("offline"))
    })
}

fn status_code(s: &str) -> f64 {
    match s {
        "running" => 1.0,
        "stopped" => 0.0,
        "paused" | "suspended" => 2.0,
        _ => 3.0,
    }
}

#[async_trait]
impl Sensor for GuestSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let (data, took) = match api(
            ctx,
            &Tls::of(p.port, p.verify_tls, &p.tls_fingerprint),
            "/cluster/resources?type=vm",
        )
        .await
        {
            Ok(d) => d,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let Some(g) = data
            .as_array()
            .and_then(|a| a.iter().find(|g| num(g, "vmid") == Some(f64::from(p.vmid))))
        else {
            return PollOutput::failed(
                FailureKind::Protocol,
                format!(
                    "no guest with id {} is visible to this token (deleted, or the token lacks \
                     VM.Audit on it)",
                    p.vmid
                ),
                previous,
            );
        };
        let name = g["name"].as_str().unwrap_or("");
        let node = g["node"].as_str().unwrap_or("?");
        // A node that has crashed leaves its guests in the list as they were: "running", with the
        // last figures. Only the node's own status says that nothing is known about them.
        let tls = Tls::of(p.port, p.verify_tls, &p.tls_fingerprint);
        let node_offline = node_is_offline(ctx, &tls, node).await;
        let status = if node_offline {
            "unknown"
        } else {
            g["status"].as_str().unwrap_or("unknown")
        };
        let running = status == "running";

        // Cumulative counters since the guest started: a restart makes the next rate unknown.
        let prev_state = |k: &str| -> Option<CounterSample> {
            serde_json::from_value(previous.as_ref()?.get(k)?.clone()).ok()
        };
        let mut state = serde_json::Map::new();
        let mut rate = |key: &str, field: &str, scale: f64| -> ChannelValue {
            let Some(v) = num(g, field).filter(|_| !node_offline) else {
                return ChannelValue::unknown(key);
            };
            let cur = CounterSample::new(v as u64, ctx.now, 64);
            let r = per_second(prev_state(field).as_ref(), &cur);
            state.insert(field.to_owned(), json!(cur));
            match r {
                Some(r) => ChannelValue::new(key, r * scale),
                None => ChannelValue::unknown(key),
            }
        };
        let net_in = rate("net_in_bps", "netin", 8.0);
        let net_out = rate("net_out_bps", "netout", 8.0);
        let disk_read = rate("disk_read_bps", "diskread", 1.0);
        let disk_write = rate("disk_write_bps", "diskwrite", 1.0);

        let mem_pct = match (num(g, "mem"), num(g, "maxmem")) {
            (Some(u), Some(t)) if t > 0.0 && running => Some(u / t * 100.0),
            _ => None,
        };
        let disk_total = num(g, "maxdisk").filter(|d| *d > 0.0);
        // The cluster list reports 0 as the disk use of every virtual machine, running or not:
        // only a container's figure is a measurement.
        let disk_used = num(g, "disk").filter(|d| g["type"].as_str() == Some("lxc") || *d > 0.0);
        let channels = vec![
            ChannelValue::new("status", status_code(status)),
            opt(
                "cpu_pct",
                num(g, "cpu").filter(|_| running).map(|c| c * 100.0),
            ),
            opt("mem_used_pct", mem_pct),
            opt("mem_used_bytes", num(g, "mem").filter(|_| running)),
            opt("mem_total_bytes", num(g, "maxmem")),
            opt(
                "disk_used_bytes",
                disk_used.filter(|_| running && disk_total.is_some()),
            ),
            opt("disk_total_bytes", disk_total),
            opt("uptime_s", num(g, "uptime").filter(|_| running)),
            net_in,
            net_out,
            disk_read,
            disk_write,
            ChannelValue::new("api_ms", ms(took)),
        ];
        let down = p.expect_running && !running;
        let message = format!(
            "{} {} on {node} {}",
            g["type"].as_str().unwrap_or("guest"),
            if name.is_empty() {
                p.vmid.to_string()
            } else {
                format!("{name} ({})", p.vmid)
            },
            if node_offline {
                format!("cannot be read: {node} is offline")
            } else {
                format!("is {status}")
            },
        );
        PollOutput::ok(
            channels,
            down.then_some(Health::Down),
            Some(message),
            Some(Value::Object(state)),
        )
    }
}

// ----------------------------------------------------------------------------- storage

/// Parameters of the `proxmox_storage` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProxmoxStorageParams {
    /// API port.
    #[serde(default = "default_port")]
    pub port: u16,
    /// The node that reports the storage. For shared storage, any node that has it.
    pub node: String,
    /// The storage id, as listed under Datacenter, Storage.
    pub storage: String,
    /// Check the API certificate. Proxmox installs a self-signed one.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// Trust exactly the one certificate with this SHA-256 fingerprint (64 hexadecimal digits,
    /// with or without colons, in either case), whatever its chain, dates or name say; then
    /// `verify_tls` is not needed. A different certificate is refused with its fingerprint in
    /// the message. `openssl s_client -connect HOST:8006 </dev/null | openssl x509 -noout
    /// -fingerprint -sha256` prints it.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
}

pub struct ProxmoxStorage;

impl KindSpec for ProxmoxStorage {
    const KIND: &'static str = "proxmox_storage";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Secret;
    type Params = ProxmoxStorageParams;

    fn validate(p: &ProxmoxStorageParams) -> Result<(), ParamError> {
        validate_port(p.port)?;
        validate_fingerprint("tls_fingerprint", &p.tls_fingerprint)?;
        validate_name("node", &p.node)?;
        validate_name("storage", &p.storage)
    }
    fn identity(p: &ProxmoxStorageParams) -> String {
        format!("proxmox_storage:{}:{}", p.node, p.storage)
    }
    fn build(p: ProxmoxStorageParams) -> Box<dyn Sensor> {
        Box::new(StorageSensor(p))
    }
}

struct StorageSensor(ProxmoxStorageParams);

#[async_trait]
impl Sensor for StorageSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let path = format!("/nodes/{}/storage/{}/status", p.node, p.storage);
        let (s, took) = match api(
            ctx,
            &Tls::of(p.port, p.verify_tls, &p.tls_fingerprint),
            &path,
        )
        .await
        {
            Ok(d) => d,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let active = num(&s, "active") == Some(1.0);
        let enabled = num(&s, "enabled").is_none_or(|e| e == 1.0);
        let (total, used) = (num(&s, "total"), num(&s, "used"));
        let used_pct = match (used, total) {
            (Some(u), Some(t)) if t > 0.0 => Some(u / t * 100.0),
            _ => None,
        };
        let channels = vec![
            ChannelValue::new("active", f64::from(u8::from(active))),
            opt("used_pct", used_pct),
            opt("used_bytes", used),
            opt("free_bytes", num(&s, "avail")),
            opt("total_bytes", total),
            ChannelValue::new("api_ms", ms(took)),
        ];
        let (verdict, message) = if !enabled {
            (
                Some(Health::Down),
                format!("storage {} is disabled", p.storage),
            )
        } else if !active {
            (
                Some(Health::Down),
                format!("storage {} is not active on {}", p.storage, p.node),
            )
        } else {
            (
                None,
                format!(
                    "storage {}: {}",
                    p.storage,
                    used_pct.map_or("size unknown".to_owned(), |u| format!("{u:.0}% used"))
                ),
            )
        };
        PollOutput::ok(channels, verdict, Some(message), previous)
    }
}
