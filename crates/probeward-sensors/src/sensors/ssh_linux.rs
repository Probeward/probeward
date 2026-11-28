//! More Linux sensors over SSH: memory, inodes, systemd services and processes.
//!
//! The commands are read-only. Memory and processes run a fixed command line; the parameters
//! (a pattern, a name) are applied to the output here, never put on the command line. Inodes and
//! systemd put one value on the command line, validated and single-quoted.

use super::ssh_common as common;
use super::ssh_disk::parse_df;
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind, Health};
use regex::{Regex, RegexBuilder};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

// ------------------------------------------------------------------------------ memory

/// Parameters of the `ssh_memory` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SshMemoryParams {
    /// TCP port of the SSH server.
    #[serde(default = "common::default_port")]
    pub port: u16,
}

pub struct SshMemory;

impl KindSpec for SshMemory {
    const KIND: &'static str = "ssh_memory";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Ssh;
    type Params = SshMemoryParams;

    fn validate(p: &SshMemoryParams) -> Result<(), ParamError> {
        common::validate_port(p.port)
    }
    fn identity(_: &SshMemoryParams) -> String {
        "ssh_memory".into()
    }
    fn build(p: SshMemoryParams) -> Box<dyn Sensor> {
        Box::new(MemorySensor(p))
    }
}

struct MemorySensor(SshMemoryParams);

pub(crate) const MEMORY_COMMAND: &str = "cat /proc/meminfo";

#[derive(Debug, PartialEq)]
pub struct MemInfo {
    pub total: f64,
    pub available: f64,
    pub swap_total: f64,
    pub swap_free: f64,
}

/// `/proc/meminfo`, in bytes. Without `MemAvailable` (kernels before 3.14) the free memory plus
/// buffers and cache stands in for it.
pub fn parse_meminfo(text: &str) -> Option<MemInfo> {
    let kb = |name: &str| -> Option<f64> {
        text.lines().find_map(|l| {
            let rest = l.strip_prefix(name)?.strip_prefix(':')?;
            let v: f64 = rest.split_whitespace().next()?.parse().ok()?;
            Some(v * 1024.0)
        })
    };
    let total = kb("MemTotal").filter(|t| *t > 0.0)?;
    let available = kb("MemAvailable").or_else(|| {
        Some(kb("MemFree")? + kb("Buffers").unwrap_or(0.0) + kb("Cached").unwrap_or(0.0))
    })?;
    Some(MemInfo {
        total,
        available: available.min(total),
        swap_total: kb("SwapTotal").unwrap_or(0.0),
        swap_free: kb("SwapFree").unwrap_or(0.0),
    })
}

#[async_trait]
impl Sensor for MemorySensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let (result, state) = match common::run(ctx, self.0.port, MEMORY_COMMAND, &previous).await {
            Ok(r) => r,
            Err(out) => return out,
        };
        let Some(m) = parse_meminfo(&result.stdout) else {
            if result.exit_status.is_some_and(|s| s != 0) {
                return common::command_failed(&result, "reading /proc/meminfo", &previous);
            }
            return PollOutput::failed(
                FailureKind::Protocol,
                "/proc/meminfo has no MemTotal (is the target a Linux host?)",
                Some(state),
            );
        };
        let used = m.total - m.available;
        let swap_used = (m.swap_total - m.swap_free).max(0.0);
        let swap_pct = if m.swap_total > 0.0 {
            ChannelValue::new("swap_used_pct", swap_used / m.swap_total * 100.0)
        } else {
            ChannelValue::unknown("swap_used_pct")
        };
        // A small guest has well under 1 GiB: "0.0 GiB used of 0.5 GiB" says nothing.
        let size = |b: f64| {
            if b >= 1024.0 * 1024.0 * 1024.0 {
                format!("{:.1} GiB", b / (1024.0 * 1024.0 * 1024.0))
            } else {
                format!("{:.0} MiB", b / (1024.0 * 1024.0))
            }
        };
        PollOutput::ok(
            vec![
                ChannelValue::new("used_pct", used / m.total * 100.0),
                ChannelValue::new("used_bytes", used),
                ChannelValue::new("available_bytes", m.available),
                ChannelValue::new("total_bytes", m.total),
                swap_pct,
                ChannelValue::new("swap_used_bytes", swap_used),
            ],
            None,
            Some(format!(
                "{} used of {}, {} available{}",
                size(used),
                size(m.total),
                size(m.available),
                if m.swap_total > 0.0 {
                    format!(", swap {} of {}", size(swap_used), size(m.swap_total))
                } else {
                    ", no swap".to_owned()
                }
            )),
            Some(state),
        )
    }
}

// ------------------------------------------------------------------------------ inodes

fn default_mount() -> String {
    "/".into()
}

/// Parameters of the `ssh_inodes` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SshInodesParams {
    /// TCP port of the SSH server.
    #[serde(default = "common::default_port")]
    pub port: u16,
    /// Mount point to watch, exactly as `df` prints it.
    #[serde(default = "default_mount")]
    pub mount: String,
}

pub struct SshInodes;

impl KindSpec for SshInodes {
    const KIND: &'static str = "ssh_inodes";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Ssh;
    type Params = SshInodesParams;

    fn validate(p: &SshInodesParams) -> Result<(), ParamError> {
        common::validate_port(p.port)?;
        if !p.mount.starts_with('/') || p.mount.chars().any(char::is_control) || p.mount.len() > 512
        {
            return Err(ParamError::field(
                "mount",
                "must be an absolute path such as `/` or `/var`",
            ));
        }
        Ok(())
    }
    fn identity(p: &SshInodesParams) -> String {
        format!("ssh_inodes:{}", p.mount)
    }
    fn build(p: SshInodesParams) -> Box<dyn Sensor> {
        Box::new(InodesSensor(p))
    }
}

struct InodesSensor(SshInodesParams);

/// Like the disk sensor's command: the C locale and only the watched path.
pub(crate) fn df_inodes_command(mount: &str) -> String {
    format!("env LC_ALL=C df -Pi {}", common::quote(mount))
}

#[async_trait]
impl Sensor for InodesSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let command = df_inodes_command(&self.0.mount);
        let (result, state) = match common::run(ctx, self.0.port, &command, &previous).await {
            Ok(r) => r,
            Err(out) => return out,
        };
        // The table has the same shape as `df -Pk`; the numbers are inodes.
        let (rows, _) = parse_df(&result.stdout);
        if rows.is_empty() {
            if result.exit_status.is_some_and(|s| s != 0) {
                return common::command_failed(&result, "df -i", &previous);
            }
            return PollOutput::failed(
                FailureKind::Protocol,
                "df -i printed nothing that looks like a filesystem table",
                Some(state),
            );
        }
        let Some(row) = rows.iter().rev().find(|r| r.mount == self.0.mount) else {
            let known: Vec<&str> = rows.iter().take(12).map(|r| r.mount.as_str()).collect();
            return PollOutput::failed(
                FailureKind::Protocol,
                format!(
                    "mount point {} not found on the target (df reported: {})",
                    self.0.mount,
                    known.join(", ")
                ),
                Some(state),
            );
        };
        let total = (row.used_kb + row.avail_kb) as f64;
        // Some filesystems (btrfs, xfs with dynamic inodes) report no fixed inode count.
        let (used_pct, message) = if total > 0.0 {
            (
                ChannelValue::new("used_pct", row.used_kb as f64 / total * 100.0),
                format!(
                    "{}: {} of {} inodes free",
                    row.mount, row.avail_kb, row.total_kb
                ),
            )
        } else {
            (
                ChannelValue::unknown("used_pct"),
                format!("{} has no fixed inode limit", row.mount),
            )
        };
        PollOutput::ok(
            vec![
                used_pct,
                ChannelValue::new("free_inodes", row.avail_kb as f64),
                ChannelValue::new("total_inodes", row.total_kb as f64),
            ],
            None,
            Some(message),
            Some(state),
        )
    }
}

// ------------------------------------------------------------------------------ systemd

fn default_expected_active() -> bool {
    true
}

/// Parameters of the `ssh_systemd` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SshSystemdParams {
    /// TCP port of the SSH server.
    #[serde(default = "common::default_port")]
    pub port: u16,
    /// The unit, for example `nginx.service` or `nginx`. A name without a type is a service.
    pub unit: String,
    /// True when the unit must be active (the usual case). False for a unit that must be
    /// stopped.
    #[serde(default = "default_expected_active")]
    pub expect_active: bool,
}

pub struct SshSystemd;

const UNIT_TYPES: &[&str] = &[
    "service",
    "socket",
    "timer",
    "mount",
    "target",
    "path",
    "slice",
    "scope",
    "automount",
    "swap",
];

/// `nginx` becomes `nginx.service`. Only the characters systemd allows in a unit name pass.
pub fn normalise_unit(unit: &str) -> Result<String, String> {
    let u = unit.trim();
    if u.is_empty() || u.len() > 200 {
        return Err("must be 1 to 200 characters".into());
    }
    if !u
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '.' | '@' | '-' | '\\'))
    {
        return Err(
            "may contain only letters, digits and `: _ . @ - \\`, as systemd unit names do".into(),
        );
    }
    if u.starts_with('-') || u.starts_with('.') {
        return Err("must not start with `-` or `.`".into());
    }
    let has_type = u
        .rsplit_once('.')
        .is_some_and(|(_, t)| UNIT_TYPES.contains(&t));
    Ok(if has_type {
        u.to_owned()
    } else {
        format!("{u}.service")
    })
}

impl KindSpec for SshSystemd {
    const KIND: &'static str = "ssh_systemd";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Ssh;
    type Params = SshSystemdParams;

    fn validate(p: &SshSystemdParams) -> Result<(), ParamError> {
        common::validate_port(p.port)?;
        normalise_unit(&p.unit).map_err(|m| ParamError::field("unit", m))?;
        Ok(())
    }
    fn identity(p: &SshSystemdParams) -> String {
        format!(
            "ssh_systemd:{}",
            normalise_unit(&p.unit).unwrap_or_default()
        )
    }
    fn build(p: SshSystemdParams) -> Box<dyn Sensor> {
        Box::new(SystemdSensor(p))
    }
}

struct SystemdSensor(SshSystemdParams);

/// One call prints the state of the unit without changing anything.
pub(crate) fn systemd_command(unit: &str) -> String {
    format!(
        "env LC_ALL=C systemctl show --no-pager --property=LoadState,ActiveState,SubState -- {}",
        common::quote(unit)
    )
}

#[derive(Debug, PartialEq, Default)]
pub struct UnitState {
    pub load: String,
    pub active: String,
    pub sub: String,
}

pub fn parse_unit_state(text: &str) -> Option<UnitState> {
    let mut s = UnitState::default();
    for line in text.lines() {
        match line.split_once('=') {
            Some(("LoadState", v)) => s.load = v.trim().to_owned(),
            Some(("ActiveState", v)) => s.active = v.trim().to_owned(),
            Some(("SubState", v)) => s.sub = v.trim().to_owned(),
            _ => {}
        }
    }
    (!s.active.is_empty()).then_some(s)
}

/// The number a state is reported as; see the template's value map.
fn state_code(active: &str) -> f64 {
    match active {
        "inactive" => 0.0,
        "active" => 1.0,
        "activating" => 2.0,
        "deactivating" => 3.0,
        "failed" => 4.0,
        "reloading" => 5.0,
        _ => 6.0,
    }
}

#[async_trait]
impl Sensor for SystemdSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let Ok(unit) = normalise_unit(&self.0.unit) else {
            return PollOutput::failed(FailureKind::Config, "the unit name is not valid", previous);
        };
        let (result, state) =
            match common::run(ctx, self.0.port, &systemd_command(&unit), &previous).await {
                Ok(r) => r,
                Err(out) => return out,
            };
        let Some(s) = parse_unit_state(&result.stdout) else {
            // 127 is the shell's "command not found": the target has no systemd at all.
            if result.exit_status == Some(127) {
                return PollOutput::failed(
                    FailureKind::Protocol,
                    "systemctl is not installed on the target, so it does not run systemd \
                     (Alpine and other OpenRC systems cannot use this sensor; watch the \
                     service with the process sensor instead)",
                    previous,
                );
            }
            if result.exit_status.is_some_and(|c| c != 0) {
                return common::command_failed(&result, "systemctl", &previous);
            }
            return PollOutput::failed(
                FailureKind::Protocol,
                "systemctl printed no unit state (is the target a systemd host?)",
                Some(state),
            );
        };
        let channels = vec![ChannelValue::new("state", state_code(&s.active))];
        if s.load == "not-found" {
            return PollOutput::ok(
                channels,
                Some(Health::Down),
                Some(format!("{unit} does not exist on the target")),
                Some(state),
            );
        }
        let describe = if s.sub.is_empty() || s.sub == s.active {
            s.active.clone()
        } else {
            format!("{} ({})", s.active, s.sub)
        };
        let ok = matches!(
            (self.0.expect_active, s.active.as_str()),
            (true, "active" | "reloading") | (false, "inactive")
        );
        let verdict = (!ok).then_some(Health::Down);
        let message = if ok {
            format!("{unit} is {describe}")
        } else if self.0.expect_active {
            format!("{unit} is {describe}, not active")
        } else {
            format!("{unit} is {describe}, but it should be stopped")
        };
        PollOutput::ok(channels, verdict, Some(message), Some(state))
    }
}

/// The unit names of services that are running and enabled, from the output of
/// [`SERVICES_COMMAND`]: running units, a `---` line, then enabled unit files.
pub fn parse_services(output: &str) -> Vec<String> {
    let (running, enabled) = output.split_once("\n---\n").unwrap_or((output, ""));
    let first = |l: &str| l.split_whitespace().next().map(str::to_owned);
    let enabled: std::collections::BTreeSet<String> = enabled
        .lines()
        .filter(|l| {
            l.split_whitespace()
                .nth(1)
                .is_none_or(|state| state.starts_with("enabled"))
        })
        .filter_map(first)
        .collect();
    running
        .lines()
        .filter_map(first)
        .filter(|u| u.ends_with(".service") && !u.contains('@') && enabled.contains(u))
        .collect()
}

/// What discovery runs to find candidates for the systemd sensor.
pub const SERVICES_COMMAND: &str = "env LC_ALL=C systemctl list-units --type=service --state=running --no-legend --plain --no-pager; echo ---; env LC_ALL=C systemctl list-unit-files --type=service --state=enabled --no-legend --no-pager";

/// Services worth watching by default: the ones whose absence is usually an outage. A host
/// runs dozens of others (login managers, journal, udev) that nobody wants paged about.
const WELL_KNOWN: &[&str] = &[
    "sshd.service",
    "ssh.service",
    "nginx.service",
    "apache2.service",
    "httpd.service",
    "caddy.service",
    "postgresql.service",
    "mariadb.service",
    "mysql.service",
    "mysqld.service",
    "redis.service",
    "redis-server.service",
    "valkey.service",
    "mongod.service",
    "docker.service",
    "containerd.service",
    "libvirtd.service",
    "named.service",
    "bind9.service",
    "unbound.service",
    "dnsmasq.service",
    "chronyd.service",
    "chrony.service",
    "ntpd.service",
    "postfix.service",
    "dovecot.service",
    "smbd.service",
    "cron.service",
    "crond.service",
    "snmpd.service",
    "fail2ban.service",
    "haproxy.service",
    "rabbitmq-server.service",
    "elasticsearch.service",
    "grafana-server.service",
    "prometheus.service",
    "zabbix-agent.service",
];

/// At most this many services are proposed for one host.
pub const MAX_PROPOSED_SERVICES: usize = 8;

/// The running, enabled services that are on the well-known list, in a stable order, capped.
pub fn proposed_services(running_enabled: &[String]) -> Vec<String> {
    let mut v: Vec<String> = running_enabled
        .iter()
        .filter(|u| WELL_KNOWN.contains(&u.as_str()))
        .cloned()
        .collect();
    v.sort();
    v.dedup();
    v.truncate(MAX_PROPOSED_SERVICES);
    v
}

// ----------------------------------------------------------------------------- process

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MatchBy {
    /// The program's name: the last part of the path it was started from, compared exactly.
    Name,
    /// A regular expression searched in the whole command line.
    Command,
}

/// Parameters of the `ssh_process` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SshProcessParams {
    /// TCP port of the SSH server.
    #[serde(default = "common::default_port")]
    pub port: u16,
    /// What `pattern` is compared with.
    pub match_by: MatchBy,
    /// A program name, or a regular expression (Rust syntax) for `command`. It is applied to
    /// the process list here; it is never sent to the target.
    pub pattern: String,
}

pub struct SshProcess;

fn compile(p: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(p)
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 20)
        .nest_limit(50)
        .build()
}

impl KindSpec for SshProcess {
    const KIND: &'static str = "ssh_process";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Ssh;
    type Params = SshProcessParams;

    fn validate(p: &SshProcessParams) -> Result<(), ParamError> {
        common::validate_port(p.port)?;
        if p.pattern.is_empty() || p.pattern.len() > 300 || p.pattern.chars().any(char::is_control)
        {
            return Err(ParamError::field(
                "pattern",
                "must be 1 to 300 characters without control characters",
            ));
        }
        if p.match_by == MatchBy::Command {
            compile(&p.pattern).map_err(|e| {
                ParamError::field("pattern", format!("not a usable regular expression: {e}"))
            })?;
        }
        Ok(())
    }
    fn identity(p: &SshProcessParams) -> String {
        format!("ssh_process:{:?}:{}", p.match_by, p.pattern)
    }
    fn build(p: SshProcessParams) -> Box<dyn Sensor> {
        Box::new(ProcessSensor(p))
    }
}

struct ProcessSensor(SshProcessParams);

/// A fixed command: resident memory in KiB, CPU percent over the process's life, and the full
/// command line, for every process. BusyBox's `ps` (Alpine) has neither `-e`, `-w` nor `pcpu`
/// and refuses the first form; the fallback prints a marker line and then resident memory and
/// the command line only, so the sensor knows the CPU column is missing.
pub(crate) const PROCESS_COMMAND: &str = "env LC_ALL=C ps -eww -o rss=,pcpu=,args= 2>/dev/null || { echo probeward-busybox-ps; env LC_ALL=C ps -o rss=,args=; }";
const BUSYBOX_MARK: &str = "probeward-busybox-ps";

#[derive(Debug, PartialEq)]
pub struct Proc {
    pub rss_kb: f64,
    /// `None` when the target's `ps` cannot report it.
    pub cpu: Option<f64>,
    pub args: String,
}

pub fn parse_ps(output: &str) -> Vec<Proc> {
    let basic = output.lines().any(|l| l.trim() == BUSYBOX_MARK);
    output
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let rss = it.next()?.parse::<f64>().ok()?;
            let cpu = if basic {
                None
            } else {
                Some(it.next()?.parse::<f64>().ok()?)
            };
            // Skip the numbers to keep the command line's own spacing.
            let mut rest = l
                .trim_start()
                .split_once(char::is_whitespace)?
                .1
                .trim_start();
            if cpu.is_some() {
                rest = rest.split_once(char::is_whitespace).map_or("", |x| x.1);
            }
            Some(Proc {
                rss_kb: rss,
                cpu,
                args: rest.trim().to_owned(),
            })
        })
        .collect()
}

/// The program name of a command line: the last path component of the first word, without
/// the brackets of a kernel thread or the colon some daemons add to their title.
pub fn program_name(args: &str) -> String {
    let first = args.split_whitespace().next().unwrap_or("");
    if let Some(thread) = first.strip_prefix('[') {
        // A kernel thread: its name may contain a slash that is not a path.
        return thread.trim_end_matches(']').to_owned();
    }
    let first = first.trim_end_matches(':');
    first.rsplit('/').next().unwrap_or(first).to_owned()
}

#[async_trait]
impl Sensor for ProcessSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let (result, state) = match common::run(ctx, p.port, PROCESS_COMMAND, &previous).await {
            Ok(r) => r,
            Err(out) => return out,
        };
        let procs = parse_ps(&result.stdout);
        if procs.is_empty() {
            if result.exit_status.is_some_and(|s| s != 0) {
                return common::command_failed(&result, "ps", &previous);
            }
            return PollOutput::failed(
                FailureKind::Protocol,
                "ps printed no processes (is the procps `ps` installed on the target?)",
                Some(state),
            );
        }
        let re = (p.match_by == MatchBy::Command)
            .then(|| compile(&p.pattern).ok())
            .flatten();
        let matched: Vec<&Proc> = procs
            .iter()
            // The `ps` of this very poll, and the shell that runs it, are in the listing.
            .filter(|x| {
                !x.args.contains("probeward-begin")
                    && !x.args.starts_with("ps -eww -o")
                    && !x.args.starts_with("ps -o rss=")
            })
            .filter(|x| match (&re, p.match_by) {
                (Some(re), MatchBy::Command) => re.is_match(&x.args),
                _ => program_name(&x.args) == p.pattern,
            })
            .collect();
        // BusyBox's `ps` has no CPU column: say so rather than report an idle process.
        let cpu_known = procs.iter().any(|x| x.cpu.is_some());
        let cpu = if cpu_known {
            ChannelValue::new(
                "cpu_pct",
                matched.iter().filter_map(|x| x.cpu).sum::<f64>() + 0.0,
            )
        } else {
            ChannelValue::unknown("cpu_pct")
        };
        // The sum of nothing is negative zero, which would print as "-0 MiB" and chart as -0.
        let rss = matched.iter().map(|x| x.rss_kb * 1024.0).sum::<f64>() + 0.0;
        PollOutput::ok(
            vec![
                ChannelValue::new("count", matched.len() as f64),
                cpu,
                ChannelValue::new("rss_bytes", rss),
            ],
            None,
            Some(format!(
                "{} process(es) match {:?}, {:.0} MiB resident{}",
                matched.len(),
                p.pattern,
                rss / (1024.0 * 1024.0),
                if cpu_known {
                    ""
                } else {
                    " (this ps reports no CPU use)"
                }
            )),
            Some(state),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meminfo_with_and_without_available() {
        let m = parse_meminfo(
            "MemTotal:       16000000 kB\nMemFree:         1000000 kB\nMemAvailable:    8000000 kB\nSwapTotal: 2000000 kB\nSwapFree: 1500000 kB\n",
        )
        .unwrap();
        assert_eq!(m.total, 16_000_000.0 * 1024.0);
        assert_eq!(m.available, 8_000_000.0 * 1024.0);
        assert_eq!(m.swap_total - m.swap_free, 500_000.0 * 1024.0);
        let old =
            parse_meminfo("MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 50 kB\nCached: 150 kB\n")
                .unwrap();
        assert_eq!(old.available, 300.0 * 1024.0);
        assert!(parse_meminfo("nothing useful").is_none());
        assert!(parse_meminfo("MemTotal: 0 kB\nMemFree: 0 kB\n").is_none());
    }

    #[test]
    fn unit_names_are_normalised_and_hostile_ones_refused() {
        assert_eq!(normalise_unit("nginx").unwrap(), "nginx.service");
        assert_eq!(normalise_unit("backup.timer").unwrap(), "backup.timer");
        assert_eq!(normalise_unit("getty@tty1").unwrap(), "getty@tty1.service");
        for bad in [
            "", "a b", "x;reboot", "$(id)", "`id`", "a'b", "a\"b", "-flag", "a|b", "a&b", "a\nb",
            "../x", "a/b",
        ] {
            assert!(normalise_unit(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn systemd_command_quotes_the_unit_and_ends_options() {
        let c = systemd_command("nginx.service");
        assert!(c.ends_with("-- 'nginx.service'"), "{c}");
    }

    #[test]
    fn inodes_command_neutralises_a_hostile_mount() {
        let c = df_inodes_command("/x'; touch /tmp/pwned; echo '");
        assert_eq!(
            c,
            r#"env LC_ALL=C df -Pi '/x'\''; touch /tmp/pwned; echo '\'''"#
        );
    }

    #[test]
    fn unit_state_parse() {
        let s =
            parse_unit_state("LoadState=loaded\nActiveState=active\nSubState=running\n").unwrap();
        assert_eq!(
            (s.load.as_str(), s.active.as_str(), s.sub.as_str()),
            ("loaded", "active", "running")
        );
        assert!(parse_unit_state("Failed to connect to bus").is_none());
    }

    #[test]
    fn services_are_running_enabled_and_well_known() {
        let out = "sshd.service loaded active running OpenSSH\nnginx.service loaded active running nginx\nsystemd-logind.service loaded active running Login\nuser@1000.service loaded active running User\ncustom-app.service loaded active running app\n---\nsshd.service enabled disabled\nnginx.service enabled disabled\nsystemd-logind.service static -\ncustom-app.service enabled -\n";
        let running = parse_services(out);
        assert_eq!(
            running,
            ["sshd.service", "nginx.service", "custom-app.service"]
        );
        assert_eq!(
            proposed_services(&running),
            ["nginx.service", "sshd.service"]
        );
        let many: Vec<String> = WELL_KNOWN.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(proposed_services(&many).len(), MAX_PROPOSED_SERVICES);
    }

    #[test]
    fn ps_output_and_program_names() {
        let ps = "  1024  0.1 /usr/sbin/sshd -D\n  2048  1.5 nginx: master process /usr/sbin/nginx\n     0  0.0 [kworker/0:1-events]\n 512 0.0 sshd: alice [priv]\nbad line\n";
        let p = parse_ps(ps);
        assert_eq!(p.len(), 4);
        assert_eq!(program_name(&p[0].args), "sshd");
        assert_eq!(program_name(&p[1].args), "nginx");
        assert_eq!(program_name(&p[2].args), "kworker/0:1-events");
        assert_eq!(program_name(&p[3].args), "sshd");
        assert_eq!(p[0].args, "/usr/sbin/sshd -D");
    }
}
