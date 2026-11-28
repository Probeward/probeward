use super::win_common::{self as common, Conn};
use super::win_service::is_per_user_service;
use crate::proto::winrm::{WmiObject, WqlQuery};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Services set to start automatically that are stopped on a healthy machine, because they
/// start on a trigger or a schedule, do their work and stop. WQL cannot see trigger-start
/// (that lives in the registry), so they are named here. See `docs/sensors/win-services.md`
/// for why each one is on the list.
pub const DEFAULT_EXCLUDE: &[&str] = &[
    "AppXSvc",
    "clr_optimization_*",
    "edgeupdate*",
    "gpsvc",
    "gupdate*",
    "MapsBroker",
    "RemoteRegistry",
    "sppsvc",
];

fn default_exclude() -> Vec<String> {
    DEFAULT_EXCLUDE.iter().map(|s| (*s).to_owned()).collect()
}

/// How many stopped services the message names.
const NAMED: usize = 10;
const MAX_EXCLUDE: usize = 200;

/// Parameters of the `win_services` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WinServicesParams {
    /// TCP port of the WinRM listener. Defaults to 5985, or 5986 with `https`.
    #[serde(default)]
    pub port: Option<u16>,
    /// Use the HTTPS listener instead of HTTP with message encryption.
    #[serde(default)]
    pub https: bool,
    /// Accept a certificate that cannot be verified (self-signed) on the HTTPS listener.
    #[serde(default)]
    pub accept_self_signed: bool,
    /// Service short names to leave out, case-insensitive; `*` matches any run of
    /// characters. Setting this replaces the default list.
    #[serde(default = "default_exclude")]
    pub exclude: Vec<String>,
    /// Also count services set to "Automatic (Delayed Start)". They are left out by default
    /// because several of them stop by design once their work is done.
    #[serde(default)]
    pub include_delayed: bool,
    /// How many automatic services may be not running before the sensor is down.
    #[serde(default)]
    pub max_not_running: u32,
}

pub struct WinServices;

impl KindSpec for WinServices {
    const KIND: &'static str = "win_services";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Windows;
    type Params = WinServicesParams;

    fn validate(p: &WinServicesParams) -> Result<(), ParamError> {
        common::validate_conn(p.port)?;
        if p.exclude.len() > MAX_EXCLUDE {
            return Err(ParamError::field(
                "exclude",
                format!("at most {MAX_EXCLUDE} names"),
            ));
        }
        for name in &p.exclude {
            common::validate_name("exclude", name, "a name to exclude")?;
        }
        Ok(())
    }

    fn identity(_: &WinServicesParams) -> String {
        "win_services".into()
    }

    fn build(p: WinServicesParams) -> Box<dyn Sensor> {
        Box::new(ServicesSensor(p))
    }
}

struct ServicesSensor(WinServicesParams);

/// Every automatic service with its state, in one query: the running count comes from the
/// same answer. `DelayedAutoStart` exists from Windows 10 and Server 2016.
pub(crate) const WQL: &str =
    "SELECT Name,DisplayName,State,DelayedAutoStart FROM Win32_Service WHERE StartMode='Auto'";
/// For older Windows, which rejects the property.
const WQL_WITHOUT_DELAYED: &str =
    "SELECT Name,DisplayName,State FROM Win32_Service WHERE StartMode='Auto'";

/// `*` matches any run of characters; everything else matches itself, ignoring case.
pub fn wildcard_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.trim().to_lowercase().chars().collect();
    let n: Vec<char> = name.to_lowercase().chars().collect();
    // Iterative glob match with backtracking to the last star.
    let (mut pi, mut ni, mut star, mut mark) = (0, 0, None, 0);
    while ni < n.len() {
        if pi < p.len() && p[pi] != '*' && p[pi] == n[ni] {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ni;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

/// What one poll found.
#[derive(Debug, PartialEq)]
pub struct Tally {
    pub running: usize,
    /// `(name, display name, state)` of the counted services that are not running.
    pub not_running: Vec<(String, String, String)>,
    pub excluded: usize,
}

pub fn tally(objects: &[WmiObject], p: &WinServicesParams, delayed_known: bool) -> Tally {
    let mut t = Tally {
        running: 0,
        not_running: Vec::new(),
        excluded: 0,
    };
    for o in objects {
        let Some(name) = o.text("Name") else { continue };
        let state = o.text("State").unwrap_or("Unknown");
        if state == "Running" {
            t.running += 1;
            continue;
        }
        let delayed = delayed_known && o.bool("DelayedAutoStart") == Some(true);
        if (delayed && !p.include_delayed)
            || is_per_user_service(name)
            || p.exclude.iter().any(|x| wildcard_match(x, name))
        {
            t.excluded += 1;
            continue;
        }
        t.not_running.push((
            name.to_owned(),
            o.text("DisplayName").unwrap_or(name).to_owned(),
            state.to_owned(),
        ));
    }
    t.not_running.sort_by_key(|(n, _, _)| n.to_lowercase());
    t
}

#[async_trait]
impl Sensor for ServicesSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let conn = Conn {
            port: self.0.port,
            https: self.0.https,
            accept_self_signed: self.0.accept_self_signed,
        };
        let (objects, delayed_known) =
            match common::run(ctx, &conn, &[WqlQuery::cimv2(WQL)], &previous).await {
                Ok(mut r) => (r.swap_remove(0), true),
                // Older Windows has no DelayedAutoStart and rejects the query as a whole.
                Err(out) if is_config_failure(&out) => {
                    match common::run(
                        ctx,
                        &conn,
                        &[WqlQuery::cimv2(WQL_WITHOUT_DELAYED)],
                        &previous,
                    )
                    .await
                    {
                        Ok(mut r) => (r.swap_remove(0), false),
                        Err(out) => return out,
                    }
                }
                Err(out) => return out,
            };
        if objects.is_empty() {
            return PollOutput::failed(
                FailureKind::Protocol,
                "Win32_Service lists no automatic services; the account may not see them",
                previous,
            );
        }
        let t = tally(&objects, &self.0, delayed_known);
        let count = t.not_running.len();
        let verdict = (count > self.0.max_not_running as usize).then_some(Health::Down);
        let mut message = if count == 0 {
            format!("all {} counted automatic services are running", t.running)
        } else {
            let names: Vec<String> = t
                .not_running
                .iter()
                .take(NAMED)
                .map(|(n, d, s)| {
                    if d == n {
                        format!("{n} ({})", s.to_lowercase())
                    } else {
                        format!("{d} ({n}, {})", s.to_lowercase())
                    }
                })
                .collect();
            let more = count.saturating_sub(NAMED);
            format!(
                "{count} automatic service(s) not running: {}{}; {} running",
                names.join(", "),
                if more > 0 {
                    format!(" and {more} more")
                } else {
                    String::new()
                },
                t.running
            )
        };
        if t.excluded > 0 {
            message.push_str(&format!("; {} left out by the exclusions", t.excluded));
        }
        if !delayed_known {
            message.push_str(
                "; this Windows version does not say which services start delayed, so they \
                 are counted",
            );
        }
        PollOutput::ok(
            vec![
                ChannelValue::new("not_running", count as f64),
                ChannelValue::new("running", t.running as f64),
            ],
            verdict,
            Some(message),
            previous,
        )
    }
}

fn is_config_failure(out: &PollOutput) -> bool {
    matches!(
        &out.outcome,
        probeward_model::PollOutcome::Failed { kind: FailureKind::Config, message }
            if message.contains("WQL query was rejected")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards_match_whole_names_ignoring_case() {
        assert!(wildcard_match("edgeupdate*", "edgeupdatem"));
        assert!(wildcard_match("EdgeUpdate*", "edgeupdate"));
        assert!(wildcard_match(
            "clr_optimization_*",
            "clr_optimization_v4.0.30319_64"
        ));
        assert!(wildcard_match("*sql*", "MSSQLSERVER"));
        assert!(wildcard_match("gpsvc", "GPSVC"));
        assert!(!wildcard_match("gpsvc", "gpsvc2"));
        assert!(!wildcard_match("edge*", "msedge"));
        assert!(wildcard_match("a*b*c", "axxbyyc"));
        assert!(!wildcard_match("a*b*c", "axxbyy"));
        assert!(wildcard_match("*", "anything"));
    }
}
