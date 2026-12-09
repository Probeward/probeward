//! Inheritance resolution: from the `NodeSettings` on the path `Probe → Group… → Device → Sensor`
//! to effective settings, with the node each value came from.

use probeward_model::{
    CredentialId, DeviceId, GroupId, NodeSettings, NotifyRule, Pause, ProbeId, ScheduleId,
    SensorId, Timestamp, WardenPolicy,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// A node of the tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "id", rename_all = "snake_case")]
pub enum NodeRef {
    Probe(ProbeId),
    Group(GroupId),
    Device(DeviceId),
    Sensor(SensorId),
}

/// Where an effective value came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "from", content = "node", rename_all = "snake_case")]
pub enum Source {
    /// No node on the path sets it; the built-in default applies.
    Default,
    /// Set on this node (the node itself when it is the last one on the path, else inherited).
    Node(NodeRef),
}

/// An effective value and its source.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Sourced<T> {
    pub value: T,
    pub source: Source,
}

/// Effective settings for the last node of a path, each with its source, so the UI can say
/// "interval 60 s, inherited from group Servers".
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EffectiveSettings {
    /// At least 1 second.
    pub interval_secs: Sourced<u32>,
    /// Always shorter than the interval. Milliseconds, because clamping below a 1-second
    /// interval needs sub-second precision.
    pub timeout_ms: Sourced<u64>,
    /// True when the configured timeout was not shorter than the interval and was clamped.
    pub timeout_clamped: bool,
    /// At least 1.
    pub failure_count: Sourced<u32>,
    /// 0 disables repeats.
    pub repeat_interval_secs: Sourced<u32>,
    /// At least 1.
    pub max_concurrent_polls: Sourced<u32>,
    /// 0 turns settling off.
    pub settle_secs: Sourced<u32>,
    pub snmp_credential: Sourced<Option<CredentialId>>,
    pub ssh_credential: Sourced<Option<CredentialId>>,
    pub windows_credential: Sourced<Option<CredentialId>>,
    pub radius_credential: Sourced<Option<CredentialId>>,
    pub vsphere_credential: Sourced<Option<CredentialId>>,
    pub tls_client_credential: Sourced<Option<CredentialId>>,
    pub aws_credential: Sourced<Option<CredentialId>>,
    pub kubernetes_credential: Sourced<Option<CredentialId>>,
    pub secret_credential: Sourced<Option<CredentialId>>,
    pub login_credential: Sourced<Option<CredentialId>>,
    /// Replaced wholesale by the nearest node that sets it.
    pub notify: Sourced<Vec<NotifyRule>>,
    /// The pause in force, if any: of all pauses on the path that are active at `now`, the one
    /// that lasts longest (a pause without `until` outlasts any timed one).
    pub pause: Option<Sourced<Pause>>,
    /// The nearest node that sets a monitoring schedule (or "always") wins.
    pub monitoring_schedule: Sourced<Option<ScheduleId>>,
    /// The Warden policy in force, replaced as a whole by the nearest node that sets one.
    /// `None` means no Warden session is created.
    pub warden: Sourced<Option<WardenPolicy>>,
}

impl EffectiveSettings {
    pub fn interval(&self) -> Duration {
        Duration::from_secs(self.interval_secs.value.into())
    }
    pub fn timeout(&self) -> Duration {
        Duration::from_millis(self.timeout_ms.value)
    }
    pub fn repeat_interval(&self) -> Duration {
        Duration::from_secs(self.repeat_interval_secs.value.into())
    }
}

/// Clamp a timeout so it is strictly shorter than the interval: one second shorter when the
/// interval allows it, otherwise half the interval.
pub(crate) fn clamp_timeout_ms(timeout_ms: u64, interval_ms: u64) -> (u64, bool) {
    let timeout_ms = timeout_ms.max(1);
    if timeout_ms < interval_ms {
        (timeout_ms, false)
    } else if interval_ms >= 2000 {
        (interval_ms - 1000, true)
    } else {
        ((interval_ms / 2).max(1), true)
    }
}

fn pick<T: Clone>(
    path: &[(NodeRef, &NodeSettings)],
    field: impl Fn(&NodeSettings) -> Option<T>,
    default: T,
) -> Sourced<T> {
    path.iter()
        .rev()
        .find_map(|(node, s)| {
            field(s).map(|value| Sourced {
                value,
                source: Source::Node(*node),
            })
        })
        .unwrap_or(Sourced {
            value: default,
            source: Source::Default,
        })
}

/// Resolve effective settings for the last node of `path`.
///
/// `path` runs from the probe down to the node being resolved (usually a sensor; pass a path
/// ending at a device to get the device's concurrency limit). `now` only decides which pauses
/// are still active.
pub fn resolve_settings(path: &[(NodeRef, &NodeSettings)], now: Timestamp) -> EffectiveSettings {
    let interval = pick(
        path,
        |s| s.interval_secs,
        NodeSettings::DEFAULT_INTERVAL_SECS,
    );
    let interval_secs = Sourced {
        value: interval.value.max(1),
        source: interval.source,
    };
    let timeout = pick(path, |s| s.timeout_secs, NodeSettings::DEFAULT_TIMEOUT_SECS);
    let (timeout_ms, timeout_clamped) = clamp_timeout_ms(
        u64::from(timeout.value) * 1000,
        u64::from(interval_secs.value) * 1000,
    );
    let failure_count = pick(
        path,
        |s| s.failure_count,
        NodeSettings::DEFAULT_FAILURE_COUNT,
    );
    let max_concurrent = pick(
        path,
        |s| s.max_concurrent_polls,
        NodeSettings::DEFAULT_MAX_CONCURRENT_POLLS,
    );

    let mut pause: Option<Sourced<Pause>> = None;
    for (node, s) in path.iter().rev() {
        let Some(p) = &s.pause else { continue };
        if p.until.is_some_and(|u| u <= now) {
            continue;
        }
        let better = match &pause {
            None => true,
            Some(cur) => match (cur.value.until, p.until) {
                (None, _) => false,
                (Some(_), None) => true,
                (Some(a), Some(b)) => b > a,
            },
        };
        if better {
            pause = Some(Sourced {
                value: p.clone(),
                source: Source::Node(*node),
            });
        }
    }

    EffectiveSettings {
        interval_secs,
        timeout_ms: Sourced {
            value: timeout_ms,
            source: timeout.source,
        },
        timeout_clamped,
        failure_count: Sourced {
            value: failure_count.value.max(1),
            source: failure_count.source,
        },
        repeat_interval_secs: pick(
            path,
            |s| s.repeat_interval_secs,
            NodeSettings::DEFAULT_REPEAT_INTERVAL_SECS,
        ),
        max_concurrent_polls: Sourced {
            value: max_concurrent.value.max(1),
            source: max_concurrent.source,
        },
        settle_secs: pick(path, |s| s.settle_secs, NodeSettings::DEFAULT_SETTLE_SECS),
        snmp_credential: pick(path, |s| s.snmp_credential.map(Some), None),
        ssh_credential: pick(path, |s| s.ssh_credential.map(Some), None),
        windows_credential: pick(path, |s| s.windows_credential.map(Some), None),
        radius_credential: pick(path, |s| s.radius_credential.map(Some), None),
        vsphere_credential: pick(path, |s| s.vsphere_credential.map(Some), None),
        tls_client_credential: pick(path, |s| s.tls_client_credential.map(Some), None),
        aws_credential: pick(path, |s| s.aws_credential.map(Some), None),
        kubernetes_credential: pick(path, |s| s.kubernetes_credential.map(Some), None),
        secret_credential: pick(path, |s| s.secret_credential.map(Some), None),
        login_credential: pick(path, |s| s.login_credential.map(Some), None),
        notify: pick(path, |s| s.notify.clone(), Vec::new()),
        pause,
        monitoring_schedule: pick(path, |s| s.monitoring_schedule.map(|c| c.schedule()), None),
        warden: pick(path, |s| s.warden.clone().map(Some), None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};
    use probeward_model::{DestinationId, UserId};
    use uuid::Uuid;

    fn t0() -> Timestamp {
        Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap()
    }
    fn ids() -> (NodeRef, NodeRef, NodeRef, NodeRef, NodeRef) {
        (
            NodeRef::Probe(ProbeId(Uuid::from_u128(1))),
            NodeRef::Group(GroupId(Uuid::from_u128(2))),
            NodeRef::Group(GroupId(Uuid::from_u128(3))),
            NodeRef::Device(DeviceId(Uuid::from_u128(4))),
            NodeRef::Sensor(SensorId(Uuid::from_u128(5))),
        )
    }

    #[test]
    fn defaults_apply_when_nothing_is_set() {
        let (p, _, _, d, s) = ids();
        let n = NodeSettings::default();
        let e = resolve_settings(&[(p, &n), (d, &n), (s, &n)], t0());
        assert_eq!(e.interval_secs.value, NodeSettings::DEFAULT_INTERVAL_SECS);
        assert_eq!(e.interval_secs.source, Source::Default);
        assert_eq!(
            e.timeout_ms.value,
            u64::from(NodeSettings::DEFAULT_TIMEOUT_SECS) * 1000
        );
        assert!(!e.timeout_clamped);
        assert_eq!(e.failure_count.value, NodeSettings::DEFAULT_FAILURE_COUNT);
        assert_eq!(
            e.repeat_interval_secs.value,
            NodeSettings::DEFAULT_REPEAT_INTERVAL_SECS
        );
        assert_eq!(
            e.max_concurrent_polls.value,
            NodeSettings::DEFAULT_MAX_CONCURRENT_POLLS
        );
        assert_eq!(e.snmp_credential.value, None);
        assert_eq!(e.snmp_credential.source, Source::Default);
        assert!(e.notify.value.is_empty());
        assert!(e.pause.is_none());
    }

    #[test]
    fn nearest_node_wins_and_names_its_source() {
        let (p, g1, g2, d, s) = ids();
        let probe = NodeSettings {
            interval_secs: Some(300),
            failure_count: Some(3),
            ..Default::default()
        };
        let outer = NodeSettings {
            interval_secs: Some(120),
            ssh_credential: Some(CredentialId(Uuid::from_u128(99))),
            ..Default::default()
        };
        let inner = NodeSettings {
            interval_secs: Some(60),
            windows_credential: Some(CredentialId(Uuid::from_u128(98))),
            ..Default::default()
        };
        let none = NodeSettings::default();
        let sensor = NodeSettings {
            failure_count: Some(5),
            ..Default::default()
        };
        let path = [
            (p, &probe),
            (g1, &outer),
            (g2, &inner),
            (d, &none),
            (s, &sensor),
        ];
        let e = resolve_settings(&path, t0());
        assert_eq!(e.interval_secs.value, 60);
        assert_eq!(e.interval_secs.source, Source::Node(g2));
        assert_eq!(e.failure_count.value, 5);
        assert_eq!(e.failure_count.source, Source::Node(s));
        assert_eq!(
            e.ssh_credential.value,
            Some(CredentialId(Uuid::from_u128(99)))
        );
        assert_eq!(e.ssh_credential.source, Source::Node(g1));
        assert_eq!(
            e.windows_credential.value,
            Some(CredentialId(Uuid::from_u128(98)))
        );
        assert_eq!(e.windows_credential.source, Source::Node(g2));
        assert_eq!(e.snmp_credential.source, Source::Default);
        assert_eq!(e.repeat_interval_secs.source, Source::Default);
    }

    #[test]
    fn clearing_an_override_restores_the_inherited_value() {
        let (p, g1, _, d, s) = ids();
        let group = NodeSettings {
            interval_secs: Some(120),
            ..Default::default()
        };
        let mut sensor = NodeSettings {
            interval_secs: Some(30),
            ..Default::default()
        };
        let none = NodeSettings::default();
        let e = resolve_settings(&[(p, &none), (g1, &group), (d, &none), (s, &sensor)], t0());
        assert_eq!(
            (e.interval_secs.value, e.interval_secs.source),
            (30, Source::Node(s))
        );
        sensor.interval_secs = None;
        let e = resolve_settings(&[(p, &none), (g1, &group), (d, &none), (s, &sensor)], t0());
        assert_eq!(
            (e.interval_secs.value, e.interval_secs.source),
            (120, Source::Node(g1))
        );
    }

    #[test]
    fn notify_set_on_a_node_replaces_the_inherited_list() {
        let (p, g1, _, d, s) = ids();
        let a = NotifyRule {
            destination: DestinationId(Uuid::from_u128(10)),
            on_warning: false,
            schedule: None,
        };
        let b = NotifyRule {
            destination: DestinationId(Uuid::from_u128(11)),
            on_warning: true,
            schedule: None,
        };
        let probe = NodeSettings {
            notify: Some(vec![a.clone()]),
            ..Default::default()
        };
        let device = NodeSettings {
            notify: Some(vec![b.clone()]),
            ..Default::default()
        };
        let none = NodeSettings::default();
        let e = resolve_settings(&[(p, &probe), (g1, &none), (d, &device), (s, &none)], t0());
        assert_eq!(e.notify.value, vec![b]);
        assert_eq!(e.notify.source, Source::Node(d));

        let silence = NodeSettings {
            notify: Some(vec![]),
            ..Default::default()
        };
        let e = resolve_settings(&[(p, &probe), (g1, &none), (d, &none), (s, &silence)], t0());
        assert!(e.notify.value.is_empty());
        assert_eq!(e.notify.source, Source::Node(s));
        let e = resolve_settings(&[(p, &probe), (g1, &none), (d, &none), (s, &none)], t0());
        assert_eq!(e.notify.value, vec![a]);
        assert_eq!(e.notify.source, Source::Node(p));
    }

    #[test]
    fn the_nearest_warden_policy_wins_as_a_whole_and_none_means_off() {
        use probeward_model::{HarnessKind, PlaybookId, WardenMode};
        let (p, g1, _, d, s) = ids();
        let none = NodeSettings::default();
        let e = resolve_settings(&[(p, &none), (g1, &none), (d, &none), (s, &none)], t0());
        assert_eq!(e.warden.value, None);
        assert_eq!(e.warden.source, Source::Default);

        let book = PlaybookId(Uuid::from_u128(40));
        let group = NodeSettings {
            warden: Some(WardenPolicy {
                mode: WardenMode::Fix,
                playbook: Some(book),
                harness: Some(HarnessKind::Codex),
                start_delay_secs: 0,
            }),
            ..Default::default()
        };
        let device = NodeSettings {
            warden: Some(WardenPolicy {
                mode: WardenMode::Report,
                playbook: None,
                harness: None,
                start_delay_secs: 0,
            }),
            ..Default::default()
        };
        let e = resolve_settings(&[(p, &none), (g1, &group), (d, &none), (s, &none)], t0());
        assert_eq!(e.warden.value, group.warden);
        assert_eq!(e.warden.source, Source::Node(g1));
        // The device's policy replaces the group's whole: no playbook, no harness inherited.
        let e = resolve_settings(&[(p, &none), (g1, &group), (d, &device), (s, &none)], t0());
        assert_eq!(e.warden.value, device.warden);
        assert_eq!(e.warden.source, Source::Node(d));
    }

    #[test]
    fn timeout_is_clamped_below_the_interval() {
        let (p, _, _, _, s) = ids();
        let none = NodeSettings::default();
        let sensor = NodeSettings {
            interval_secs: Some(10),
            timeout_secs: Some(30),
            ..Default::default()
        };
        let e = resolve_settings(&[(p, &none), (s, &sensor)], t0());
        assert_eq!(e.timeout_ms.value, 9000);
        assert!(e.timeout_clamped);
        let equal = NodeSettings {
            interval_secs: Some(10),
            timeout_secs: Some(10),
            ..Default::default()
        };
        let e = resolve_settings(&[(p, &none), (s, &equal)], t0());
        assert_eq!(e.timeout_ms.value, 9000);
        let tiny = NodeSettings {
            interval_secs: Some(1),
            ..Default::default()
        };
        let e = resolve_settings(&[(p, &none), (s, &tiny)], t0());
        assert_eq!(e.timeout_ms.value, 500);
        assert!(e.timeout_ms.value < 1000);
        // The default 10 s timeout under the default 60 s interval is left alone.
        let e = resolve_settings(&[(p, &none), (s, &none)], t0());
        assert!(!e.timeout_clamped);
    }

    #[test]
    fn zero_values_are_raised_to_their_minimum() {
        let (p, _, _, _, s) = ids();
        let none = NodeSettings::default();
        let zero = NodeSettings {
            interval_secs: Some(0),
            failure_count: Some(0),
            max_concurrent_polls: Some(0),
            ..Default::default()
        };
        let e = resolve_settings(&[(p, &none), (s, &zero)], t0());
        assert_eq!(e.interval_secs.value, 1);
        assert_eq!(e.failure_count.value, 1);
        assert_eq!(e.max_concurrent_polls.value, 1);
    }

    #[test]
    fn pause_on_any_ancestor_pauses_and_the_longest_active_one_wins() {
        let (p, g1, g2, d, s) = ids();
        let none = NodeSettings::default();
        let user = UserId(Uuid::from_u128(77));
        let short = NodeSettings {
            pause: Some(Pause {
                until: Some(t0() + chrono::TimeDelta::hours(1)),
                by: Some(user),
                reason: Some("patching".into()),
            }),
            ..Default::default()
        };
        let long = NodeSettings {
            pause: Some(Pause {
                until: Some(t0() + chrono::TimeDelta::hours(3)),
                by: None,
                reason: None,
            }),
            ..Default::default()
        };
        let expired = NodeSettings {
            pause: Some(Pause {
                until: Some(t0() - chrono::TimeDelta::hours(1)),
                by: None,
                reason: None,
            }),
            ..Default::default()
        };
        let forever = NodeSettings {
            pause: Some(Pause {
                until: None,
                by: None,
                reason: None,
            }),
            ..Default::default()
        };

        let e = resolve_settings(&[(p, &none), (g1, &short), (d, &none), (s, &none)], t0());
        let pz = e.pause.expect("group pause applies to the sensor");
        assert_eq!(pz.source, Source::Node(g1));
        assert_eq!(pz.value.by, Some(user));

        let e = resolve_settings(&[(p, &long), (g1, &short), (d, &none), (s, &none)], t0());
        assert_eq!(e.pause.map(|x| x.source), Some(Source::Node(p)));

        let e = resolve_settings(
            &[(p, &short), (g1, &forever), (g2, &long), (s, &none)],
            t0(),
        );
        assert_eq!(e.pause.map(|x| x.source), Some(Source::Node(g1)));

        let e = resolve_settings(&[(p, &none), (d, &expired), (s, &none)], t0());
        assert!(e.pause.is_none(), "an expired pause is not in force");
        // Once the short pause has expired, only the long one remains.
        let later = t0() + chrono::TimeDelta::minutes(90);
        let e = resolve_settings(&[(p, &long), (g1, &short), (s, &none)], later);
        assert_eq!(e.pause.map(|x| x.source), Some(Source::Node(p)));
    }
}
