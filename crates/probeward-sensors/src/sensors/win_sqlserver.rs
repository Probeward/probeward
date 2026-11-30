//! The `win_sqlserver` sensor: the service and the engine's own performance counters of the
//! default SQL Server instance, read over WinRM.
//!
//! The counters come from the raw `Win32_PerfRawData_MSSQLSERVER_*` classes, so the rates
//! are taken between two polls (see [`super::win_rates`]) and no login to the database
//! engine is needed: the account only has to be allowed to read performance counters. What
//! the counters cannot say is the state of a database. An offline database loses its
//! counter instance, a database in any other state keeps it, so the sensor can tell that a
//! database it was told to expect is gone, and nothing finer.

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
use serde_json::{Value, json};

/// The service of the default instance. A named instance has its own service and its own
/// counter classes, and is not read by this sensor.
const SERVICE: &str = "MSSQLSERVER";
const MAX_DATABASES: usize = 100;

/// Parameters of the `win_sqlserver` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WinSqlServerParams {
    /// TCP port of the WinRM listener. Defaults to 5985, or 5986 with `https`.
    #[serde(default)]
    pub port: Option<u16>,
    /// Use the HTTPS listener instead of HTTP with message encryption.
    #[serde(default)]
    pub https: bool,
    /// Accept a certificate that cannot be verified (self-signed) on the HTTPS listener.
    #[serde(default)]
    pub accept_self_signed: bool,
    /// Databases that must be online. One that is missing from the engine's counters (it is
    /// offline, detached or dropped) fails the sensor. Names are compared without regard to
    /// case. Leave the list empty to only count the databases.
    #[serde(default)]
    pub databases: Vec<String>,
}

pub struct WinSqlServer;

impl KindSpec for WinSqlServer {
    const KIND: &'static str = "win_sqlserver";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Windows;
    type Params = WinSqlServerParams;

    fn validate(p: &WinSqlServerParams) -> Result<(), ParamError> {
        common::validate_conn(p.port)?;
        if p.databases.len() > MAX_DATABASES {
            return Err(ParamError::field(
                "databases",
                format!("at most {MAX_DATABASES} databases may be listed"),
            ));
        }
        for d in &p.databases {
            common::validate_name("databases", d, "a database name")?;
        }
        Ok(())
    }

    fn identity(p: &WinSqlServerParams) -> String {
        let mut d: Vec<String> = p
            .databases
            .iter()
            .map(|d| d.trim().to_lowercase())
            .collect();
        d.sort_unstable();
        d.dedup();
        format!("win_sqlserver:{}", d.join(","))
    }

    fn build(p: WinSqlServerParams) -> Box<dyn Sensor> {
        Box::new(SqlSensor(p))
    }
}

struct SqlSensor(WinSqlServerParams);

const SERVICE_WQL: &str = "SELECT Name,State FROM Win32_Service WHERE Name='MSSQLSERVER'";
const GENERAL_WQL: &str = "SELECT UserConnections,Processesblocked \
     FROM Win32_PerfRawData_MSSQLSERVER_SQLServerGeneralStatistics";
const BUFFER_WQL: &str = "SELECT Buffercachehitratio,Buffercachehitratio_Base,Pagelifeexpectancy \
     FROM Win32_PerfRawData_MSSQLSERVER_SQLServerBufferManager";
const DATABASES_WQL: &str = "SELECT Name FROM Win32_PerfRawData_MSSQLSERVER_SQLServerDatabases";

fn batch_wql() -> String {
    format!(
        "SELECT BatchRequestsPersec,{CLOCK_PROPERTIES} \
         FROM Win32_PerfRawData_MSSQLSERVER_SQLServerSQLStatistics"
    )
}

/// The `_Total` instance, which adds up every kind of lock. Asking for it by name keeps the
/// other fourteen instances off the wire.
fn locks_wql() -> String {
    format!(
        "SELECT Name,NumberofDeadlocksPersec,{CLOCK_PROPERTIES} \
         FROM Win32_PerfRawData_MSSQLSERVER_SQLServerLocks WHERE Name='_Total'"
    )
}

/// What WMI gives for a counter class until it has resynchronised its list of counters,
/// which is the commonest reason a running SQL Server reads as having no counters.
const RESYNC_HINT: &str = "WMI lists no instances for it; restart the Windows Management \
     Instrumentation service on the target, or run `winmgmt /resyncperf`, and check that the \
     account may read performance counters";

/// Counter instances that are not databases a person created or can name.
fn is_pseudo(name: &str) -> bool {
    name == "_Total" || name.eq_ignore_ascii_case("mssqlsystemresource")
}

/// The buffer cache hit ratio as a percentage. The counter is a fraction kept as two raw
/// numbers, so it is read as it stands and not as a difference between polls.
fn hit_ratio(value: Option<u64>, base: Option<u64>) -> Option<f64> {
    let (v, b) = (value?, base?);
    (b > 0).then(|| (v as f64 / b as f64 * 100.0).min(100.0))
}

#[async_trait]
impl Sensor for SqlSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let conn = Conn {
            port: p.port,
            https: p.https,
            accept_self_signed: p.accept_self_signed,
        };
        let queries = [
            WqlQuery::cimv2(SERVICE_WQL),
            WqlQuery::cimv2(batch_wql()),
            WqlQuery::cimv2(GENERAL_WQL),
            WqlQuery::cimv2(BUFFER_WQL),
            WqlQuery::cimv2(locks_wql()),
            WqlQuery::cimv2(DATABASES_WQL),
        ];
        let results = match common::run_each(ctx, &conn, &queries, &previous).await {
            Ok(r) => r,
            Err(out) => return out,
        };
        let mut answers = results.into_iter();
        let (Some(service), Some(batch), Some(general), Some(buffer), Some(locks), Some(dbs)) = (
            answers.next(),
            answers.next(),
            answers.next(),
            answers.next(),
            answers.next(),
            answers.next(),
        ) else {
            return PollOutput::failed(
                FailureKind::Internal,
                "the WinRM client returned fewer answers than queries",
                previous,
            );
        };
        let service = match service {
            Ok(s) => s,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let Some(state) = service.first().and_then(|o| o.text("State")) else {
            return PollOutput::failed(
                FailureKind::Config,
                "there is no service MSSQLSERVER on the target, so no default instance of \
                 SQL Server is installed (a named instance is not read by this sensor)",
                previous,
            );
        };
        let mut channels = vec![ChannelValue::new("service_state", state_code(state))];

        // A stopped engine has no counters. The service is the only reading then.
        if state != "Running" {
            for key in [
                "batch_requests_ps",
                "connections",
                "buffer_cache_hit_pct",
                "page_life_expectancy_s",
                "deadlocks_ps",
                "blocked_processes",
                "databases",
                "databases_missing",
            ] {
                channels.push(ChannelValue::unknown(key));
            }
            let verdict = if state == "Stopped" {
                Health::Down
            } else {
                Health::Warning
            };
            let message = format!("{SERVICE} is {}", state.to_lowercase());
            return PollOutput::ok(channels, Some(verdict), Some(message), previous);
        }

        let rows = |answer: Result<Vec<WmiObject>, crate::ProtoError>| {
            answer.and_then(|v| {
                if v.is_empty() {
                    Err(crate::ProtoError::protocol(format!(
                        "an SQL Server counter class has no instance: {RESYNC_HINT}"
                    )))
                } else {
                    Ok(v)
                }
            })
        };
        let (batch, general, buffer, locks, dbs) = match (
            rows(batch),
            rows(general),
            rows(buffer),
            rows(locks),
            rows(dbs),
        ) {
            (Ok(a), Ok(b), Ok(c), Ok(d), Ok(e)) => (a, b, c, d, e),
            (Err(e), ..)
            | (_, Err(e), ..)
            | (_, _, Err(e), ..)
            | (_, _, _, Err(e), _)
            | (_, _, _, _, Err(e)) => return PollOutput::from_error(e, previous),
        };

        let saved = |part: &str| {
            previous
                .as_ref()
                .and_then(|v| v.get(part))
                .filter(|v| !v.is_null())
                .cloned()
        };
        let no_clock = |what: &str, previous: Option<Value>| {
            PollOutput::failed(
                FailureKind::Protocol,
                format!("the {what} counters carry no timestamp, so a rate cannot be worked out"),
                previous,
            )
        };
        let (Some(b), Some(l)) = (batch.first(), locks.first()) else {
            return no_clock("SQL Server", previous);
        };
        let (Some(batch_clock), Some(lock_clock)) = (Clock::of(b), Clock::of(l)) else {
            return no_clock("SQL Server", previous);
        };
        let mut batch_sampler = Sampler::new(&saved("batch"), batch_clock);
        let mut lock_sampler = Sampler::new(&saved("locks"), lock_clock);
        let had_prior = batch_sampler.has_prior();
        let batches = batch_sampler.rate("batches", b.u64("BatchRequestsPersec"), 64);
        let deadlocks = lock_sampler.rate("deadlocks", l.u64("NumberofDeadlocksPersec"), 64);

        let g = &general[0];
        let connections = g.u64("UserConnections").map(|v| v as f64);
        let blocked = g.u64("Processesblocked").map(|v| v as f64);
        let m = &buffer[0];
        let hit = hit_ratio(
            m.u64("Buffercachehitratio"),
            m.u64("Buffercachehitratio_Base"),
        );
        let ple = m.u64("Pagelifeexpectancy").map(|v| v as f64);

        let online: Vec<&str> = dbs
            .iter()
            .filter_map(|o| o.text("Name"))
            .filter(|n| !is_pseudo(n))
            .collect();
        let missing: Vec<&str> = p
            .databases
            .iter()
            .map(|d| d.trim())
            .filter(|d| !online.iter().any(|o| o.eq_ignore_ascii_case(d)))
            .collect();

        let chan = |key: &str, v: Option<f64>| match v {
            Some(v) => ChannelValue::new(key, v),
            None => ChannelValue::unknown(key),
        };
        channels.extend([
            chan("batch_requests_ps", batches),
            chan("connections", connections),
            chan("buffer_cache_hit_pct", hit),
            chan("page_life_expectancy_s", ple),
            chan("deadlocks_ps", deadlocks),
            chan("blocked_processes", blocked),
            ChannelValue::new("databases", online.len() as f64),
            ChannelValue::new("databases_missing", missing.len() as f64),
        ]);

        let mut message = match (batches, connections) {
            (Some(r), Some(c)) => format!("{r:.1} batches/s, {c:.0} user connections"),
            (None, Some(c)) if had_prior => format!(
                "{c:.0} user connections; the counters were reset since the previous poll, so \
                 rates are known from the next one"
            ),
            (None, Some(c)) => format!(
                "{c:.0} user connections; first reading taken, rates are known from the next poll"
            ),
            _ => "the connection count was not reported".to_owned(),
        };
        if let Some(h) = hit {
            message.push_str(&format!(", buffer cache hit ratio {h:.1}%"));
        }
        if let Some(v) = ple {
            message.push_str(&format!(", page life expectancy {v:.0} s"));
        }
        message.push_str(&format!("; {} databases online", online.len()));
        if !missing.is_empty() {
            message.push_str(&format!(" (not online: {})", missing.join(", ")));
        }
        let state =
            json!({ "batch": batch_sampler.into_state(), "locks": lock_sampler.into_state() });
        PollOutput::ok(channels, None, Some(message), Some(state))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hit_ratio_is_a_fraction_of_its_base() {
        assert_eq!(hit_ratio(Some(42), Some(42)), Some(100.0));
        assert_eq!(hit_ratio(Some(95), Some(100)), Some(95.0));
        assert_eq!(hit_ratio(Some(1), Some(0)), None);
        assert_eq!(hit_ratio(None, Some(5)), None);
        assert_eq!(hit_ratio(Some(7), Some(5)), Some(100.0));
    }

    #[test]
    fn pseudo_instances_are_not_databases() {
        assert!(is_pseudo("_Total"));
        assert!(is_pseudo("mssqlsystemresource"));
        assert!(!is_pseudo("master"));
    }
}
