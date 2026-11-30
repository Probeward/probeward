//! The `win_ad_replication` sensor: whether a domain controller still receives changes from
//! its replication partners, and how long ago it last did.
//!
//! The source is `MSAD_ReplNeighbor` in the `root\MicrosoftActiveDirectory` namespace, one
//! object for each naming context received from each partner. It is the same table
//! `repadmin /showrepl` prints. It is read with a plain WQL enumeration, so it needs nothing
//! on the target but the directory service itself: no PowerShell, no Active Directory module
//! and no program to run. The class exists on every domain controller from Windows Server
//! 2003 to 2022; the PowerShell cmdlets that wrap the same data need the module installed
//! and a PowerShell session, and `repadmin` has to be parsed from text.

use super::win_common::{self as common, Conn};
use crate::proto::winrm::{WmiObject, WqlQuery};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use chrono::{DateTime, NaiveDateTime};
use probeward_model::{ChannelValue, FailureKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const NAMESPACE: &str = "root/MicrosoftActiveDirectory";

/// Parameters of the `win_ad_replication` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WinAdReplicationParams {
    /// TCP port of the WinRM listener. Defaults to 5985, or 5986 with `https`.
    #[serde(default)]
    pub port: Option<u16>,
    /// Use the HTTPS listener instead of HTTP with message encryption.
    #[serde(default)]
    pub https: bool,
    /// Accept a certificate that cannot be verified (self-signed) on the HTTPS listener.
    #[serde(default)]
    pub accept_self_signed: bool,
    /// Only the replication partner with this name: the domain controller's host name, as
    /// `repadmin /showrepl` shows it (`DC2`). Leave it out for every partner.
    #[serde(default)]
    pub partner: Option<String>,
    /// Only this naming context, by distinguished name (`DC=corp,DC=example`). Leave it out
    /// for every naming context.
    #[serde(default)]
    pub naming_context: Option<String>,
}

pub struct WinAdReplication;

impl KindSpec for WinAdReplication {
    const KIND: &'static str = "win_ad_replication";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Windows;
    type Params = WinAdReplicationParams;

    fn validate(p: &WinAdReplicationParams) -> Result<(), ParamError> {
        common::validate_conn(p.port)?;
        if let Some(s) = &p.partner {
            common::validate_name("partner", s, "the partner name")?;
        }
        if let Some(s) = &p.naming_context {
            common::validate_name("naming_context", s, "the naming context")?;
        }
        Ok(())
    }

    fn identity(p: &WinAdReplicationParams) -> String {
        let norm = |o: &Option<String>| o.as_deref().map(|s| s.trim().to_lowercase());
        format!(
            "win_ad_replication:{}:{}",
            norm(&p.partner).unwrap_or_default(),
            norm(&p.naming_context).unwrap_or_default()
        )
    }

    fn build(p: WinAdReplicationParams) -> Box<dyn Sensor> {
        Box::new(ReplicationSensor(p))
    }
}

struct ReplicationSensor(WinAdReplicationParams);

/// Everything a link carries that the sensor reads, so the answer stays small on a forest
/// with many naming contexts.
pub const WQL: &str = "SELECT SourceDsaCN,NamingContextDN,LastSyncResult,\
     NumConsecutiveSyncFailures,TimeOfLastSyncSuccess,TimeOfLastSyncAttempt,NeverSynced,\
     IsDeletedSourceDsa FROM MSAD_ReplNeighbor";

/// The partners alone, for discovery.
pub(crate) const PARTNERS_WQL: &str =
    "SELECT SourceDsaCN,IsDeletedSourceDsa FROM MSAD_ReplNeighbor";

/// The distinct names of the partners in the answer to [`PARTNERS_WQL`], in order.
pub(crate) fn partners(objects: &[WmiObject]) -> Vec<String> {
    let mut names: Vec<String> = objects
        .iter()
        .filter(|o| o.bool("IsDeletedSourceDsa") != Some(true))
        .filter_map(|o| o.text("SourceDsaCN").map(str::to_owned))
        .collect();
    names.sort_by_key(|n| n.to_lowercase());
    names.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    names
}

/// The target's clock, which the ages are measured against.
const CLOCK_WQL: &str = "SELECT LocalDateTime FROM Win32_OperatingSystem";

/// One inbound link: a naming context received from one partner.
#[derive(Debug, PartialEq)]
struct Link {
    partner: String,
    naming_context: String,
    /// The Win32 error of the last attempt; 0 for success.
    result: u64,
    failures: u64,
    never_synced: bool,
    /// Seconds since the last success, when the target says when that was.
    age_s: Option<f64>,
}

impl Link {
    fn failing(&self) -> bool {
        self.failures > 0 || self.result != 0 || self.never_synced
    }

    fn describe(&self) -> String {
        let mut s = format!("{} {}", self.partner, self.naming_context);
        if self.never_synced {
            s.push_str(" has never replicated");
        } else if self.failures > 0 || self.result != 0 {
            s.push_str(&format!(
                " failed {} time(s) in a row, error {}",
                self.failures, self.result
            ));
        }
        s
    }
}

/// The wall-clock time on the target, from `Win32_OperatingSystem.LocalDateTime`, with
/// whatever offset it carries left out.
fn wall_clock(s: &str) -> Option<NaiveDateTime> {
    let s = s.trim();
    if let Ok(t) = DateTime::parse_from_rfc3339(s) {
        return Some(t.naive_local());
    }
    // The DMTF form, `yyyymmddHHMMSS.ffffff+UUU`.
    NaiveDateTime::parse_from_str(s.get(..21)?, "%Y%m%d%H%M%S%.f").ok()
}

/// `now` is the wall-clock time on the target. The replication times are compared with it as
/// wall-clock times too: the directory service's WMI provider writes the controller's local
/// time and labels it UTC, so reading the label as it stands is out by the controller's
/// offset from UTC (an hour here, which made every link look like it had just succeeded).
fn link(o: &WmiObject, now: Option<NaiveDateTime>) -> Option<Link> {
    // A partner that was deleted is history, not a link that is down.
    if o.bool("IsDeletedSourceDsa") == Some(true) {
        return None;
    }
    let age_s = o
        .text("TimeOfLastSyncSuccess")
        .and_then(common::parse_datetime)
        // WMI writes a date that never happened as the year 1601.
        .filter(|t| t.timestamp() > 0)
        .zip(now)
        .map(|(t, now)| (now - t.naive_utc()).num_seconds().max(0) as f64);
    Some(Link {
        partner: o.text("SourceDsaCN")?.to_owned(),
        naming_context: o.text("NamingContextDN").unwrap_or("?").to_owned(),
        result: o.u64("LastSyncResult").unwrap_or(0),
        failures: o.u64("NumConsecutiveSyncFailures").unwrap_or(0),
        never_synced: o.bool("NeverSynced") == Some(true),
        age_s,
    })
}

/// How long ago a partner was last heard, in the words a person reads.
fn age_text(secs: f64) -> String {
    common::duration_text(secs)
}

#[async_trait]
impl Sensor for ReplicationSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let conn = Conn {
            port: p.port,
            https: p.https,
            accept_self_signed: p.accept_self_signed,
        };
        let query = WqlQuery {
            namespace: NAMESPACE.to_owned(),
            wql: WQL.to_owned(),
            limit: None,
        };
        let queries = [query, WqlQuery::cimv2(CLOCK_WQL)];
        let mut results = match common::run_each(ctx, &conn, &queries, &previous).await {
            Ok(r) => r.into_iter(),
            Err(out) => return out,
        };
        let (Some(links), Some(clock)) = (results.next(), results.next()) else {
            return PollOutput::failed(
                FailureKind::Internal,
                "the WinRM client returned fewer answers than queries",
                previous,
            );
        };
        // The age is the target's own clock against the times the target wrote, so a
        // controller whose clock differs from ours does not make a healthy link look old or
        // a stale one look new. Without the target's clock there is no honest age.
        let now = clock.ok().and_then(|o| {
            o.first()
                .and_then(|o| o.text("LocalDateTime"))
                .and_then(wall_clock)
        });
        let objects = match links {
            Ok(o) => o,
            Err(e) if e.kind == FailureKind::Config => {
                return PollOutput::failed(
                    FailureKind::Config,
                    format!(
                        "the target does not answer for Active Directory replication, so it is \
                         probably not a domain controller: {}",
                        e.message
                    ),
                    previous,
                );
            }
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let partner = p.partner.as_deref().map(str::trim);
        let context = p.naming_context.as_deref().map(str::trim);
        let all: Vec<Link> = objects.iter().filter_map(|o| link(o, now)).collect();
        let links: Vec<&Link> = all
            .iter()
            .filter(|l| partner.is_none_or(|w| l.partner.eq_ignore_ascii_case(w)))
            .filter(|l| context.is_none_or(|w| l.naming_context.eq_ignore_ascii_case(w)))
            .collect();
        if links.is_empty() {
            let mut known: Vec<&str> = all.iter().map(|l| l.partner.as_str()).collect();
            known.sort_unstable();
            known.dedup();
            let detail = if all.is_empty() {
                "the domain controller reports no replication partners (a single domain \
                 controller has none)"
                    .to_owned()
            } else {
                format!("its partners are {}", known.join(", "))
            };
            return PollOutput::failed(
                FailureKind::Config,
                format!(
                    "no replication link matches the sensor's partner and naming context; {detail}"
                ),
                previous,
            );
        }

        let failing: Vec<&&Link> = links.iter().filter(|l| l.failing()).collect();
        let most_failures = links.iter().map(|l| l.failures).max().unwrap_or(0);
        let first_error = links
            .iter()
            .map(|l| l.result)
            .find(|r| *r != 0)
            .unwrap_or(0);
        let oldest = links
            .iter()
            .filter_map(|l| l.age_s)
            .max_by(|a, b| a.total_cmp(b));
        // A link that was never successful has no age; leaving it out would hide the very
        // case the age is for, so the channel is unknown and the failing count says why.
        let age = if links.iter().any(|l| l.age_s.is_none()) {
            None
        } else {
            oldest
        };

        let channels = vec![
            ChannelValue::new("links", links.len() as f64),
            ChannelValue::new("failing_links", failing.len() as f64),
            ChannelValue::new("consecutive_failures", most_failures as f64),
            ChannelValue::new("last_error", first_error as f64),
            age.map_or_else(
                || ChannelValue::unknown("last_success_age_s"),
                |a| ChannelValue::new("last_success_age_s", a),
            ),
        ];
        let mut message = format!("{} replication link(s)", links.len());
        if let Some(a) = age {
            message.push_str(&format!(", the oldest success {} ago", age_text(a)));
        } else if now.is_none() {
            message.push_str(", the controller's clock was not read so no age is known");
        }
        if failing.is_empty() {
            message.push_str(", none failing");
        } else {
            let shown: Vec<String> = failing.iter().take(5).map(|l| l.describe()).collect();
            message.push_str(&format!(
                ", {} failing: {}{}",
                failing.len(),
                shown.join("; "),
                if failing.len() > 5 { "; ..." } else { "" }
            ));
        }
        PollOutput::ok(channels, None, Some(message), previous)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::wmi;

    fn at() -> Option<NaiveDateTime> {
        wall_clock("2026-11-30T12:00:00+01:00")
    }

    fn neighbour(extra: &[(&str, &str)]) -> WmiObject {
        let mut props = vec![
            ("SourceDsaCN", "DC2"),
            ("NamingContextDN", "DC=corp,DC=example"),
            ("LastSyncResult", "0"),
            ("NumConsecutiveSyncFailures", "0"),
            ("TimeOfLastSyncSuccess", "2026-11-30T11:00:00Z"),
            ("NeverSynced", "false"),
            ("IsDeletedSourceDsa", "false"),
        ];
        props.retain(|(k, _)| !extra.iter().any(|(e, _)| e == k));
        props.extend_from_slice(extra);
        wmi("MSAD_ReplNeighbor", &props)
    }

    #[test]
    fn the_targets_clock_is_read_as_wall_clock_time_in_either_form() {
        let a = wall_clock("2026-11-30T10:25:16.664+01:00").unwrap();
        let b = wall_clock("20261130102516.664000+060").unwrap();
        assert_eq!(a, b);
        assert_eq!(wall_clock("soon"), None);
        assert_eq!(wall_clock(""), None);
    }

    #[test]
    fn a_healthy_link_has_an_age_and_no_failure() {
        let l = link(&neighbour(&[]), at()).unwrap();
        assert!(!l.failing());
        assert_eq!(l.age_s, Some(3600.0));
    }

    #[test]
    fn a_failed_link_names_its_error() {
        let l = link(
            &neighbour(&[
                ("LastSyncResult", "8453"),
                ("NumConsecutiveSyncFailures", "3"),
            ]),
            at(),
        )
        .unwrap();
        assert!(l.failing());
        assert_eq!(
            l.describe(),
            "DC2 DC=corp,DC=example failed 3 time(s) in a row, error 8453"
        );
    }

    #[test]
    fn a_link_that_never_succeeded_has_no_age() {
        let l = link(
            &neighbour(&[
                ("NeverSynced", "true"),
                ("TimeOfLastSyncSuccess", "1601-01-01T00:00:00Z"),
            ]),
            at(),
        )
        .unwrap();
        assert!(l.failing());
        assert_eq!(l.age_s, None);
    }

    #[test]
    fn a_deleted_partner_is_not_a_link() {
        assert!(link(&neighbour(&[("IsDeletedSourceDsa", "true")]), at()).is_none());
    }
}
