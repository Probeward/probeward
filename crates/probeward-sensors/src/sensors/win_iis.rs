//! The `win_iis` sensor: the IIS services, the traffic of the web service and the state of
//! the application pools, read over WinRM.
//!
//! Three queries run in one session. The services come from `Win32_Service`. The traffic
//! comes from the raw class of the Web Service counters, so its rates are taken between two
//! polls the way every other rate here is (see [`super::win_rates`]). The application pools
//! come from the counters of the Windows Process Activation Service, which carry the pool's
//! state as a number. The `WebAdministration` provider would give the same state, but only
//! through a method call, which WQL enumeration cannot make.

use super::win_common::{self as common, Conn};
use super::win_rates::{CLOCK_PROPERTIES, Clock, Sampler};
use super::win_service::state_code;
use crate::proto::winrm::{WmiObject, WqlQuery};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The instance that adds up every site.
pub const ALL_SITES: &str = "_Total";

/// Parameters of the `win_iis` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WinIisParams {
    /// TCP port of the WinRM listener. Defaults to 5985, or 5986 with `https`.
    #[serde(default)]
    pub port: Option<u16>,
    /// Use the HTTPS listener instead of HTTP with message encryption.
    #[serde(default)]
    pub https: bool,
    /// Accept a certificate that cannot be verified (self-signed) on the HTTPS listener.
    #[serde(default)]
    pub accept_self_signed: bool,
    /// The site whose traffic is reported, as IIS Manager names it. `_Total` (the default)
    /// is every site together.
    #[serde(default)]
    pub site: Option<String>,
    /// Count only this application pool. Leave it out to count every pool, which is the
    /// right choice unless a pool is stopped on purpose.
    #[serde(default)]
    pub app_pool: Option<String>,
}

pub struct WinIis;

impl KindSpec for WinIis {
    const KIND: &'static str = "win_iis";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Windows;
    type Params = WinIisParams;

    fn validate(p: &WinIisParams) -> Result<(), ParamError> {
        common::validate_conn(p.port)?;
        if let Some(s) = &p.site {
            common::validate_name("site", s, "the site name")?;
        }
        if let Some(a) = &p.app_pool {
            common::validate_name("app_pool", a, "the application pool name")?;
        }
        Ok(())
    }

    fn identity(p: &WinIisParams) -> String {
        format!(
            "win_iis:{}:{}",
            site(p).to_lowercase(),
            p.app_pool
                .as_deref()
                .map(|a| a.trim().to_lowercase())
                .unwrap_or_default()
        )
    }

    fn build(p: WinIisParams) -> Box<dyn Sensor> {
        Box::new(IisSensor(p))
    }
}

fn site(p: &WinIisParams) -> &str {
    p.site
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(ALL_SITES)
}

struct IisSensor(WinIisParams);

const SERVICES_WQL: &str = "SELECT Name,State FROM Win32_Service WHERE Name='W3SVC' OR Name='WAS'";

/// Every instance is read and the site picked out here, so a parameter never becomes part of
/// the query and a missing site can say which ones exist.
fn web_wql() -> String {
    format!(
        "SELECT Name,CurrentConnections,BytesReceivedPersec,BytesSentPersec,\
         TotalMethodRequestsPersec,NotFoundErrorsPersec,{CLOCK_PROPERTIES} \
         FROM Win32_PerfRawData_W3SVC_WebService"
    )
}

const POOLS_WQL: &str = "SELECT Name,CurrentApplicationPoolState FROM Win32_PerfRawData_APPPOOLCountersProvider_APPPOOLWAS";

/// `CurrentApplicationPoolState` as the Windows Process Activation Service numbers it.
fn pool_state(code: u64) -> &'static str {
    match code {
        1 => "uninitialised",
        2 => "initialised",
        3 => "running",
        4 => "disabling",
        5 => "stopped",
        6 => "shutdown pending",
        7 => "delayed shutdown",
        _ => "in an unknown state",
    }
}

/// An empty answer from a counter class that exists is what WMI gives until it has
/// resynchronised its list of counters, which is the commonest reason a freshly installed role
/// reads as absent.
const RESYNC_HINT: &str = "WMI lists no instances for it; restart the Windows Management \
     Instrumentation service on the target, or run `winmgmt /resyncperf`, and check that the \
     account may read performance counters";

fn names(objects: &[WmiObject]) -> String {
    let mut n: Vec<&str> = objects.iter().filter_map(|o| o.text("Name")).collect();
    n.sort_unstable();
    if n.is_empty() {
        "it lists none".to_owned()
    } else {
        format!(
            "it lists {}",
            n.iter().take(10).copied().collect::<Vec<_>>().join(", ")
        )
    }
}

/// The state of the named service, as the `state` channel's code.
fn service_state<'a>(services: &'a [WmiObject], name: &str) -> Option<&'a str> {
    services
        .iter()
        .find(|o| o.text("Name").is_some_and(|n| n.eq_ignore_ascii_case(name)))
        .and_then(|o| o.text("State"))
}

#[async_trait]
impl Sensor for IisSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let conn = Conn {
            port: p.port,
            https: p.https,
            accept_self_signed: p.accept_self_signed,
        };
        let queries = [
            WqlQuery::cimv2(SERVICES_WQL),
            WqlQuery::cimv2(web_wql()),
            WqlQuery::cimv2(POOLS_WQL),
        ];
        let mut results = match common::run_each(ctx, &conn, &queries, &previous).await {
            Ok(r) => r.into_iter(),
            Err(out) => return out,
        };
        let (Some(services), Some(web), Some(pools)) =
            (results.next(), results.next(), results.next())
        else {
            return PollOutput::failed(
                FailureKind::Internal,
                "the WinRM client returned fewer answers than queries",
                previous,
            );
        };
        let services = match services {
            Ok(s) => s,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let Some(w3svc) = service_state(&services, "W3SVC") else {
            return PollOutput::failed(
                FailureKind::Config,
                "there is no World Wide Web Publishing Service (W3SVC) on the target, so IIS \
                 is not installed",
                previous,
            );
        };
        let was = service_state(&services, "WAS").unwrap_or("Unknown");
        let mut channels = vec![
            ChannelValue::new("w3svc_state", state_code(w3svc)),
            ChannelValue::new("was_state", state_code(was)),
        ];

        // A stopped web service has no counters: say so and stop, with the services as the
        // only reading.
        if w3svc != "Running" || was != "Running" {
            for key in [
                "connections",
                "requests_ps",
                "in_bps",
                "out_bps",
                "not_found_ps",
                "pools",
                "pools_not_running",
            ] {
                channels.push(ChannelValue::unknown(key));
            }
            let verdict = if w3svc == "Stopped" || was == "Stopped" {
                Health::Down
            } else {
                Health::Warning
            };
            let message = format!(
                "W3SVC is {}, WAS is {}",
                w3svc.to_lowercase(),
                was.to_lowercase()
            );
            return PollOutput::ok(channels, Some(verdict), Some(message), previous);
        }

        let web = match web {
            Ok(w) => w,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let pools = match pools {
            Ok(w) => w,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        if web.is_empty() {
            return PollOutput::failed(
                FailureKind::Protocol,
                format!("the IIS web service counters are empty: {RESYNC_HINT}"),
                previous,
            );
        }
        let wanted = site(p);
        let Some(o) = web.iter().find(|o| {
            o.text("Name")
                .is_some_and(|n| n.eq_ignore_ascii_case(wanted))
        }) else {
            return PollOutput::failed(
                FailureKind::Config,
                format!(
                    "the IIS site {wanted} does not exist on the target ({})",
                    names(&web)
                ),
                previous,
            );
        };
        let Some(clock) = Clock::of(o) else {
            return PollOutput::failed(
                FailureKind::Protocol,
                format!("the counters of the site {wanted} carry no timestamp"),
                previous,
            );
        };
        let mut s = Sampler::new(&previous, clock);
        let had_prior = s.has_prior();
        let requests = s.rate("requests", o.u64("TotalMethodRequestsPersec"), 32);
        let received = s.rate("in", o.u64("BytesReceivedPersec"), 64);
        let sent = s.rate("out", o.u64("BytesSentPersec"), 64);
        let not_found = s.rate("not_found", o.u64("NotFoundErrorsPersec"), 32);
        let connections = o.u64("CurrentConnections").map(|v| v as f64);

        // The `_Total` pseudo-instance of the pool class carries no state.
        let pool_rows: Vec<&WmiObject> = pools
            .iter()
            .filter(|o| o.text("Name").is_some_and(|n| n != ALL_SITES))
            .filter(|o| {
                p.app_pool.as_deref().is_none_or(|a| {
                    o.text("Name")
                        .is_some_and(|n| n.eq_ignore_ascii_case(a.trim()))
                })
            })
            .collect();
        if pools.is_empty() {
            return PollOutput::failed(
                FailureKind::Protocol,
                format!("the IIS application pool counters are empty: {RESYNC_HINT}"),
                previous,
            );
        }
        if let Some(a) = &p.app_pool
            && pool_rows.is_empty()
        {
            return PollOutput::failed(
                FailureKind::Config,
                format!(
                    "the application pool {} does not exist on the target ({})",
                    a.trim(),
                    names(&pools)
                ),
                previous,
            );
        }
        let not_running: Vec<String> = pool_rows
            .iter()
            .filter_map(|o| {
                let state = o.u64("CurrentApplicationPoolState")?;
                (state != 3)
                    .then(|| format!("{} is {}", o.text("Name").unwrap_or("?"), pool_state(state)))
            })
            .collect();

        let chan = |key: &str, v: Option<f64>| match v {
            Some(v) => ChannelValue::new(key, v),
            None => ChannelValue::unknown(key),
        };
        channels.extend([
            chan("connections", connections),
            chan("requests_ps", requests),
            chan("in_bps", received),
            chan("out_bps", sent),
            chan("not_found_ps", not_found),
            ChannelValue::new("pools", pool_rows.len() as f64),
            ChannelValue::new("pools_not_running", not_running.len() as f64),
        ]);

        let mut message = match (requests, connections) {
            (Some(r), Some(c)) => format!("site {wanted}: {c:.0} connections, {r:.1} requests/s"),
            (None, Some(c)) if had_prior => format!(
                "site {wanted}: {c:.0} connections; the counters were reset since the previous \
                 poll, so rates are known from the next one"
            ),
            (None, Some(c)) => format!(
                "site {wanted}: {c:.0} connections; first reading taken, rates are known from \
                 the next poll"
            ),
            _ => format!("site {wanted}: the connection count was not reported"),
        };
        message.push_str(&format!(
            "; {} of {} application pools running",
            pool_rows.len() - not_running.len(),
            pool_rows.len()
        ));
        if !not_running.is_empty() {
            message.push_str(&format!(" ({})", not_running.join(", ")));
        }
        PollOutput::ok(channels, None, Some(message), Some(s.into_state()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_states_have_names() {
        assert_eq!(pool_state(3), "running");
        assert_eq!(pool_state(5), "stopped");
        assert_eq!(pool_state(99), "in an unknown state");
    }

    #[test]
    fn an_empty_site_name_means_every_site() {
        let p = |site: Option<&str>| WinIisParams {
            port: None,
            https: false,
            accept_self_signed: false,
            site: site.map(str::to_owned),
            app_pool: None,
        };
        assert_eq!(site(&p(None)), "_Total");
        assert_eq!(site(&p(Some("  "))), "_Total");
        assert_eq!(site(&p(Some(" Default Web Site "))), "Default Web Site");
    }
}
