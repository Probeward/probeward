//! VMware vSphere over its Web Services API with a read-only account: `vmware_host`,
//! `vmware_vm` and `vmware_datastore`. The same sensors work against an ESXi host directly and
//! against vCenter.
//!
//! Checked against an ESXi 8.0 host and against the vCenter simulator; the tests replay
//! scrubbed recordings of their answers (`fixtures/vmware`).

use super::web_common::validate_fingerprint;
use crate::error::ProtoError;
use crate::proto::vsphere::{DEFAULT_PORT, Endpoint, Object, Session};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use probeward_model::{ChannelValue, Credential, FailureKind, Health, PollTarget};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;

fn default_port() -> u16 {
    DEFAULT_PORT
}
fn default_true() -> bool {
    true
}

/// A host, machine or datastore name, as the inventory shows it. They may hold nearly anything,
/// so the only rules are the ones that keep a name readable in a message.
fn validate_name(field: &str, name: &str) -> Result<(), ParamError> {
    if name.trim().is_empty() || name.len() > 256 || name.chars().any(char::is_control) {
        return Err(ParamError::field(
            field,
            "must be 1 to 256 characters with no control characters",
        ));
    }
    Ok(())
}

fn validate_common(port: u16, pin: &Option<String>) -> Result<(), ParamError> {
    if port == 0 {
        return Err(ParamError::field("port", "must be between 1 and 65535"));
    }
    validate_fingerprint("tls_fingerprint", pin)
}

fn opt(key: &str, v: Option<f64>) -> ChannelValue {
    match v {
        Some(v) => ChannelValue::new(key, v),
        None => ChannelValue::unknown(key),
    }
}

fn pct(used: Option<f64>, total: Option<f64>) -> Option<f64> {
    match (used, total) {
        (Some(u), Some(t)) if t > 0.0 => Some(u / t * 100.0),
        _ => None,
    }
}

const MIB: f64 = 1024.0 * 1024.0;

/// The account's user name and password, from the credential assigned to the sensor.
fn account(ctx: &PollContext) -> Result<(&str, &str), ProtoError> {
    match &ctx.credential {
        Some(Credential::Vsphere { username, password }) => {
            Ok((username.as_str(), password.as_str()))
        }
        Some(other) => Err(ProtoError::config(format!(
            "this sensor needs a vsphere credential but the one assigned is {}",
            other.kind()
        ))),
        None => Err(ProtoError::config(
            "this sensor needs a vsphere credential and none is assigned to it or inherited",
        )),
    }
}

/// What every sensor of the family takes.
struct Conn<'a> {
    port: u16,
    verify_tls: bool,
    pin: &'a Option<String>,
}

async fn open<'a>(ctx: &'a PollContext, c: Conn<'_>) -> Result<Session<'a>, ProtoError> {
    let (user, password) = account(ctx)?;
    Session::login(
        ctx.clients.web.as_ref(),
        Endpoint {
            target: PollTarget {
                address: ctx.target.address,
                hostname: ctx.target.hostname.clone(),
            },
            port: c.port,
            verify_tls: c.verify_tls,
            tls_fingerprint: c.pin.clone(),
            timeout: step_timeout(ctx),
        },
        user,
        password,
    )
    .await
}

/// Find one object by name. With a cached identifier from the last poll the object is read
/// directly, which spares listing the whole inventory; the name is checked, so an identifier
/// that now belongs to something else is not trusted.
async fn locate(
    session: &mut Session<'_>,
    kind: &str,
    what: &str,
    name: Option<&str>,
    paths: &[&str],
    cached: Option<&str>,
) -> Result<Object, ProtoError> {
    if let (Some(name), Some(id)) = (name, cached)
        && let Some(o) = session.get(kind, id, paths).await?
        && o.text("name") == Some(name)
    {
        return Ok(o);
    }
    let all = session.list(kind, &["name"]).await?;
    let chosen: Vec<&Object> = match name {
        Some(n) => all.iter().filter(|o| o.text("name") == Some(n)).collect(),
        None => all.iter().collect(),
    };
    let one = match (chosen.as_slice(), name) {
        ([one], _) => *one,
        ([], Some(n)) => {
            let mut names: Vec<&str> = all.iter().filter_map(|o| o.text("name")).collect();
            names.sort_unstable();
            let shown: Vec<String> = names.iter().take(5).map(|n| format!("{n:?}")).collect();
            return Err(ProtoError::new(
                FailureKind::Protocol,
                format!(
                    "vSphere lists no {what} named {n:?}{}",
                    if shown.is_empty() {
                        String::new()
                    } else {
                        format!(
                            " (it has {}{})",
                            shown.join(", "),
                            if names.len() > 5 { " and more" } else { "" }
                        )
                    }
                ),
            ));
        }
        ([], None) => {
            return Err(ProtoError::protocol(format!("vSphere lists no {what}")));
        }
        (many, Some(n)) => {
            return Err(ProtoError::config(format!(
                "{} {what}s are named {n:?}; rename one of them, the sensor cannot tell them apart",
                many.len()
            )));
        }
        (many, None) => {
            return Err(ProtoError::config(format!(
                "this vSphere server has {} {what}s; set `{what}` to the name of the one to watch",
                many.len()
            )));
        }
    };
    session
        .get(kind, &one.id, paths)
        .await?
        .ok_or_else(|| ProtoError::protocol(format!("the {what} disappeared while it was read")))
}

/// `overallStatus` as a number: 0 green, 1 yellow, 2 red, 3 gray (vSphere has no status for it).
fn status_code(s: Option<&str>) -> Option<f64> {
    Some(match s? {
        "green" => 0.0,
        "yellow" => 1.0,
        "red" => 2.0,
        "gray" => 3.0,
        _ => return None,
    })
}

/// The verdict for what vSphere says about an object's own health.
fn status_verdict(code: Option<f64>) -> Option<(Health, &'static str)> {
    match code? as i32 {
        1 => Some((Health::Warning, "yellow")),
        2 => Some((Health::Down, "red")),
        3 => Some((Health::Warning, "gray (unknown)")),
        _ => None,
    }
}

fn worse(a: Option<Health>, b: Health) -> Option<Health> {
    Some(match a {
        Some(a) if a >= b => a,
        _ => b,
    })
}

fn cached_str(previous: &Option<Value>, key: &str) -> Option<String> {
    previous.as_ref()?.get(key)?.as_str().map(str::to_owned)
}

// ------------------------------------------------------------------------------- host

/// Parameters of the `vmware_host` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VmwareHostParams {
    /// API port.
    #[serde(default = "default_port")]
    pub port: u16,
    /// The host's name as vSphere lists it (for an ESXi host its own name, in vCenter the name
    /// it was added with, often its address). Leave empty when the device is an ESXi host,
    /// which has only itself.
    #[serde(default)]
    pub host: Option<String>,
    /// Check the API certificate. ESXi installs a self-signed one, so a site that has not
    /// replaced it must turn this off or pin the certificate.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// Trust exactly the one certificate with this SHA-256 fingerprint (64 hexadecimal digits,
    /// with or without colons, in either case), whatever its chain, dates or name say; then
    /// `verify_tls` is not needed. A different certificate is refused with its fingerprint in
    /// the message. `openssl s_client -connect HOST:443 </dev/null | openssl x509 -noout
    /// -fingerprint -sha256` prints it.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
}

pub struct VmwareHost;

impl KindSpec for VmwareHost {
    const KIND: &'static str = "vmware_host";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Vsphere;
    type Params = VmwareHostParams;

    fn validate(p: &VmwareHostParams) -> Result<(), ParamError> {
        validate_common(p.port, &p.tls_fingerprint)?;
        match &p.host {
            Some(h) => validate_name("host", h),
            None => Ok(()),
        }
    }
    fn identity(p: &VmwareHostParams) -> String {
        format!("vmware_host:{}", p.host.as_deref().unwrap_or(""))
    }
    fn build(p: VmwareHostParams) -> Box<dyn Sensor> {
        Box::new(HostSensor(p))
    }
}

struct HostSensor(VmwareHostParams);

pub(crate) const HOST_PATHS: &[&str] = &[
    "name",
    "overallStatus",
    "runtime.connectionState",
    "runtime.powerState",
    "runtime.inMaintenanceMode",
    "summary.quickStats.overallCpuUsage",
    "summary.quickStats.overallMemoryUsage",
    "summary.quickStats.uptime",
    "summary.hardware.cpuMhz",
    "summary.hardware.numCpuCores",
    "summary.hardware.memorySize",
];

#[async_trait]
impl Sensor for HostSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let conn = Conn {
            port: p.port,
            verify_tls: p.verify_tls,
            pin: &p.tls_fingerprint,
        };
        let mut session = match open(ctx, conn).await {
            Ok(s) => s,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let found = locate(
            &mut session,
            "HostSystem",
            "host",
            p.host.as_deref(),
            HOST_PATHS,
            cached_str(&previous, "moref").as_deref(),
        )
        .await;
        let took = session.spent();
        session.logout().await;
        let host = match found {
            Ok(h) => h,
            Err(e) => return PollOutput::from_error(e, previous),
        };

        let name = host.text("name").unwrap_or("host");
        let connection = host.text("runtime.connectionState").unwrap_or("unknown");
        let connected = connection == "connected";
        let status = status_code(host.text("overallStatus"));
        let maintenance = host.flag("runtime.inMaintenanceMode");
        let cpu_mhz = host.number("summary.quickStats.overallCpuUsage");
        let cpu_total = match (
            host.number("summary.hardware.cpuMhz"),
            host.number("summary.hardware.numCpuCores"),
        ) {
            (Some(m), Some(c)) => Some(m * c),
            _ => None,
        };
        let mem_used = host
            .number("summary.quickStats.overallMemoryUsage")
            .map(|m| m * MIB);
        let mem_total = host.number("summary.hardware.memorySize");
        // A host that is not connected keeps no live figures in vSphere.
        let live = |v: Option<f64>| v.filter(|_| connected);
        let mem_pct = live(pct(mem_used, mem_total));
        let cpu_pct = live(pct(cpu_mhz, cpu_total));

        let channels = vec![
            ChannelValue::new("connected", f64::from(u8::from(connected))),
            opt("overall_status", status),
            opt(
                "maintenance_mode",
                maintenance.map(|m| f64::from(u8::from(m))),
            ),
            opt("cpu_pct", cpu_pct),
            opt("cpu_used_mhz", live(cpu_mhz)),
            opt("mem_used_pct", mem_pct),
            opt("mem_used_bytes", live(mem_used)),
            opt("mem_total_bytes", mem_total),
            opt("uptime_s", live(host.number("summary.quickStats.uptime"))),
            ChannelValue::new("api_ms", ms(took)),
        ];

        let mut verdict = None;
        let mut notes = vec![format!("{name} is {connection}")];
        if !connected {
            verdict = Some(Health::Down);
        }
        if let Some((h, word)) = status_verdict(status) {
            verdict = worse(verdict, h);
            notes.push(format!("vSphere rates its health {word}"));
        }
        if maintenance == Some(true) {
            notes.push("in maintenance mode".to_owned());
        }
        if let Some(c) = cpu_pct {
            notes.push(format!("CPU {c:.0}%"));
        }
        if let Some(m) = mem_pct {
            notes.push(format!("memory {m:.0}%"));
        }
        PollOutput::ok(
            channels,
            verdict,
            Some(notes.join(", ")),
            Some(json!({"moref": host.id})),
        )
    }
}

// --------------------------------------------------------------------------------- vm

/// Parameters of the `vmware_vm` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VmwareVmParams {
    /// API port.
    #[serde(default = "default_port")]
    pub port: u16,
    /// The virtual machine's name in the vSphere inventory. It is found wherever it runs, so
    /// a migration does not break the sensor. Two machines of the same name cannot be told
    /// apart: the sensor then fails and says so.
    pub vm: String,
    /// The sensor is Down when the machine is not powered on. Turn this off for a machine
    /// that is meant to be off most of the time.
    #[serde(default = "default_true")]
    pub expect_running: bool,
    /// Check the API certificate. ESXi installs a self-signed one.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// Trust exactly the one certificate with this SHA-256 fingerprint (64 hexadecimal digits,
    /// with or without colons, in either case), whatever its chain, dates or name say; then
    /// `verify_tls` is not needed. A different certificate is refused with its fingerprint in
    /// the message. `openssl s_client -connect HOST:443 </dev/null | openssl x509 -noout
    /// -fingerprint -sha256` prints it.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
}

pub struct VmwareVm;

impl KindSpec for VmwareVm {
    const KIND: &'static str = "vmware_vm";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Vsphere;
    type Params = VmwareVmParams;

    fn validate(p: &VmwareVmParams) -> Result<(), ParamError> {
        validate_common(p.port, &p.tls_fingerprint)?;
        validate_name("vm", &p.vm)
    }
    fn identity(p: &VmwareVmParams) -> String {
        format!("vmware_vm:{}", p.vm)
    }
    fn build(p: VmwareVmParams) -> Box<dyn Sensor> {
        Box::new(VmSensor(p))
    }
}

struct VmSensor(VmwareVmParams);

pub(crate) const VM_PATHS: &[&str] = &[
    "name",
    "overallStatus",
    "runtime.powerState",
    "runtime.connectionState",
    "summary.quickStats.overallCpuUsage",
    "summary.quickStats.guestMemoryUsage",
    "summary.quickStats.hostMemoryUsage",
    "summary.quickStats.uptimeSeconds",
    "summary.runtime.maxCpuUsage",
    "summary.config.memorySizeMB",
    "summary.storage.committed",
    "summary.storage.uncommitted",
];

/// The rate counters, as the performance manager names them.
const RATE_COUNTERS: [&str; 4] = [
    "virtualDisk.read.average",
    "virtualDisk.write.average",
    "net.received.average",
    "net.transmitted.average",
];

fn power_code(s: &str) -> f64 {
    match s {
        "poweredOn" => 1.0,
        "poweredOff" => 0.0,
        "suspended" => 2.0,
        _ => 3.0,
    }
}

/// The rate counters' identifiers: the ones kept from the last poll, else read from the server.
async fn counter_ids(
    session: &mut Session<'_>,
    previous: &Option<Value>,
    fresh: bool,
) -> Result<HashMap<String, i64>, ProtoError> {
    if !fresh
        && let Some(map) = previous
            .as_ref()
            .and_then(|p| p.get("counters"))
            .and_then(|c| serde_json::from_value::<HashMap<String, i64>>(c.clone()).ok())
        && RATE_COUNTERS.iter().all(|n| map.contains_key(*n))
    {
        return Ok(map);
    }
    session.counter_ids(&RATE_COUNTERS).await
}

/// The four rates of a powered-on machine, in kilobytes per second, with the identifiers they
/// were read by. A counter identifier kept from an earlier poll that the server no longer
/// accepts is read again once.
async fn rates(
    session: &mut Session<'_>,
    id: &str,
    previous: &Option<Value>,
) -> Result<(HashMap<String, f64>, HashMap<String, i64>), ProtoError> {
    let mut fresh = false;
    loop {
        let ids = counter_ids(session, previous, fresh).await?;
        if ids.is_empty() {
            return Err(ProtoError::protocol(
                "this server offers none of the disk and network counters",
            ));
        }
        let wanted: Vec<i64> = ids.values().copied().collect();
        match session.latest_samples("VirtualMachine", id, &wanted).await {
            Ok(samples) => {
                let by_name = ids
                    .iter()
                    .filter_map(|(n, c)| samples.get(c).map(|v| (n.clone(), *v)))
                    .collect();
                return Ok((by_name, ids));
            }
            Err(e) if !fresh && e.kind == FailureKind::Protocol => fresh = true,
            Err(e) => return Err(e),
        }
    }
}

#[async_trait]
impl Sensor for VmSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let conn = Conn {
            port: p.port,
            verify_tls: p.verify_tls,
            pin: &p.tls_fingerprint,
        };
        let mut session = match open(ctx, conn).await {
            Ok(s) => s,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let found = locate(
            &mut session,
            "VirtualMachine",
            "vm",
            Some(&p.vm),
            VM_PATHS,
            cached_str(&previous, "moref").as_deref(),
        )
        .await;
        let vm = match found {
            Ok(v) => v,
            Err(e) => {
                session.logout().await;
                return PollOutput::from_error(e, previous);
            }
        };
        let power = vm
            .text("runtime.powerState")
            .unwrap_or("unknown")
            .to_owned();
        let running = power == "poweredOn";
        // The disk and network rates are performance counters, not properties. Failing to read
        // them leaves those channels unknown and does not fail the poll.
        let mut rate_note = None;
        let (rate, ids) = if running {
            match rates(&mut session, &vm.id, &previous).await {
                Ok((r, ids)) => (r, Some(ids)),
                Err(e) if e.kind == FailureKind::AuthFailed => {
                    rate_note = Some(
                        "disk and network rates need the System.Read privilege and the account \
                         lacks it"
                            .to_owned(),
                    );
                    (HashMap::new(), None)
                }
                Err(e) => {
                    rate_note = Some(format!(
                        "disk and network rates are unavailable: {}",
                        e.message
                    ));
                    (HashMap::new(), None)
                }
            }
        } else {
            (HashMap::new(), None)
        };
        let took = session.spent();
        session.logout().await;

        let connection = vm.text("runtime.connectionState").unwrap_or("unknown");
        let connected = connection == "connected";
        let status = status_code(vm.text("overallStatus"));
        let live = |v: Option<f64>| v.filter(|_| running);
        let cpu_mhz = live(vm.number("summary.quickStats.overallCpuUsage"));
        let cpu_pct = pct(cpu_mhz, vm.number("summary.runtime.maxCpuUsage"));
        let mem_total = vm.number("summary.config.memorySizeMB").map(|m| m * MIB);
        let mem_used = live(vm.number("summary.quickStats.guestMemoryUsage")).map(|m| m * MIB);
        let committed = vm.number("summary.storage.committed");
        let provisioned = match (committed, vm.number("summary.storage.uncommitted")) {
            (Some(c), Some(u)) => Some(c + u),
            _ => None,
        };
        let kbps = |name: &str, bits: f64| rate.get(name).map(|v| v * 1024.0 * bits);
        let channels = vec![
            ChannelValue::new("power_state", power_code(&power)),
            ChannelValue::new("connected", f64::from(u8::from(connected))),
            opt("overall_status", status),
            opt("cpu_pct", cpu_pct),
            opt("cpu_used_mhz", cpu_mhz),
            opt("mem_used_pct", pct(mem_used, mem_total)),
            opt("mem_used_bytes", mem_used),
            opt(
                "mem_host_bytes",
                live(vm.number("summary.quickStats.hostMemoryUsage")).map(|m| m * MIB),
            ),
            opt("mem_total_bytes", mem_total),
            opt("disk_used_bytes", committed),
            opt("disk_provisioned_bytes", provisioned),
            opt(
                "uptime_s",
                live(vm.number("summary.quickStats.uptimeSeconds")),
            ),
            opt("disk_read_bps", kbps("virtualDisk.read.average", 1.0)),
            opt("disk_write_bps", kbps("virtualDisk.write.average", 1.0)),
            opt("net_in_bps", kbps("net.received.average", 8.0)),
            opt("net_out_bps", kbps("net.transmitted.average", 8.0)),
            ChannelValue::new("api_ms", ms(took)),
        ];

        let mut verdict = None;
        let mut notes = vec![format!(
            "{} is {}",
            vm.text("name").unwrap_or(&p.vm),
            match power.as_str() {
                "poweredOn" => "powered on",
                "poweredOff" => "powered off",
                "suspended" => "suspended",
                other => other,
            }
        )];
        if p.expect_running && !running {
            verdict = Some(Health::Down);
        }
        if !connected {
            // A machine whose host is gone or whose files are unreadable is not serving.
            verdict = Some(Health::Down);
            notes.push(format!("connection state {connection}"));
        }
        if let Some((h, word)) = status_verdict(status) {
            verdict = worse(verdict, h);
            notes.push(format!("vSphere rates its health {word}"));
        }
        if let Some(c) = cpu_pct {
            notes.push(format!("CPU {c:.0}%"));
        }
        if let Some(n) = rate_note {
            notes.push(n);
        }
        let mut state = json!({"moref": vm.id});
        if let Some(ids) = ids {
            state["counters"] = json!(ids);
        } else if let Some(c) = previous.as_ref().and_then(|p| p.get("counters")) {
            state["counters"] = c.clone();
        }
        PollOutput::ok(channels, verdict, Some(notes.join(", ")), Some(state))
    }
}

// ----------------------------------------------------------------------------- datastore

/// Parameters of the `vmware_datastore` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VmwareDatastoreParams {
    /// API port.
    #[serde(default = "default_port")]
    pub port: u16,
    /// The datastore's name as vSphere lists it.
    pub datastore: String,
    /// Check the API certificate. ESXi installs a self-signed one.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// Trust exactly the one certificate with this SHA-256 fingerprint (64 hexadecimal digits,
    /// with or without colons, in either case), whatever its chain, dates or name say; then
    /// `verify_tls` is not needed. A different certificate is refused with its fingerprint in
    /// the message. `openssl s_client -connect HOST:443 </dev/null | openssl x509 -noout
    /// -fingerprint -sha256` prints it.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
}

pub struct VmwareDatastore;

impl KindSpec for VmwareDatastore {
    const KIND: &'static str = "vmware_datastore";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Vsphere;
    type Params = VmwareDatastoreParams;

    fn validate(p: &VmwareDatastoreParams) -> Result<(), ParamError> {
        validate_common(p.port, &p.tls_fingerprint)?;
        validate_name("datastore", &p.datastore)
    }
    fn identity(p: &VmwareDatastoreParams) -> String {
        format!("vmware_datastore:{}", p.datastore)
    }
    fn build(p: VmwareDatastoreParams) -> Box<dyn Sensor> {
        Box::new(DatastoreSensor(p))
    }
}

struct DatastoreSensor(VmwareDatastoreParams);

pub(crate) const DATASTORE_PATHS: &[&str] = &[
    "name",
    "overallStatus",
    "summary.accessible",
    "summary.capacity",
    "summary.freeSpace",
    "summary.uncommitted",
    "summary.maintenanceMode",
    "summary.type",
];

#[async_trait]
impl Sensor for DatastoreSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let conn = Conn {
            port: p.port,
            verify_tls: p.verify_tls,
            pin: &p.tls_fingerprint,
        };
        let mut session = match open(ctx, conn).await {
            Ok(s) => s,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let found = locate(
            &mut session,
            "Datastore",
            "datastore",
            Some(&p.datastore),
            DATASTORE_PATHS,
            cached_str(&previous, "moref").as_deref(),
        )
        .await;
        let took = session.spent();
        session.logout().await;
        let ds = match found {
            Ok(d) => d,
            Err(e) => return PollOutput::from_error(e, previous),
        };

        let accessible = ds.flag("summary.accessible").unwrap_or(false);
        let status = status_code(ds.text("overallStatus"));
        let capacity = ds.number("summary.capacity").filter(|c| *c > 0.0);
        // An unreachable datastore reports its last known size, or none; neither is a reading.
        let sized = |v: Option<f64>| v.filter(|_| accessible);
        let free = sized(ds.number("summary.freeSpace"));
        let used = match (capacity, free) {
            (Some(c), Some(f)) if accessible => Some((c - f).max(0.0)),
            _ => None,
        };
        let provisioned = match (used, sized(ds.number("summary.uncommitted"))) {
            (Some(u), Some(un)) => Some(u + un),
            _ => None,
        };
        let channels = vec![
            ChannelValue::new("accessible", f64::from(u8::from(accessible))),
            opt("overall_status", status),
            opt("used_pct", pct(used, capacity)),
            opt("used_bytes", used),
            opt("free_bytes", free),
            opt("total_bytes", sized(capacity)),
            opt("provisioned_pct", pct(provisioned, capacity)),
            ChannelValue::new("api_ms", ms(took)),
        ];

        let name = ds.text("name").unwrap_or(&p.datastore);
        let mut verdict = None;
        let mut notes = Vec::new();
        if !accessible {
            verdict = Some(Health::Down);
            notes.push(format!("datastore {name} is not accessible"));
        } else {
            notes.push(format!(
                "datastore {name}: {}",
                pct(used, capacity).map_or("size unknown".to_owned(), |u| format!("{u:.0}% used"))
            ));
        }
        if let Some(mode) = ds.text("summary.maintenanceMode")
            && mode != "normal"
        {
            verdict = worse(verdict, Health::Warning);
            notes.push(format!("maintenance mode {mode}"));
        }
        if let Some((h, word)) = status_verdict(status) {
            verdict = worse(verdict, h);
            notes.push(format!("vSphere rates its health {word}"));
        }
        PollOutput::ok(
            channels,
            verdict,
            Some(notes.join(", ")),
            Some(json!({"moref": ds.id})),
        )
    }
}
