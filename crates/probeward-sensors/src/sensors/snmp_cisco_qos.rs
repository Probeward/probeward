//! `snmp_cisco_qos`: the traffic and the drops of one class of a Cisco service policy, read from
//! CISCO-CLASS-BASED-QOS-MIB.
//!
//! The MIB numbers policies and the objects in them on the device, and the numbers change when
//! the policy is edited, so the sensor is given names (the interface, the direction and the
//! class map) and finds the numbers on every poll.

use super::snmp_common::{self as common};
use super::snmp_interface::find_by_name;
use crate::proto::snmp::{Oid, SnmpSession, oid};
use crate::rate::{CounterSample, per_second};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// The policy applied to traffic arriving on the interface.
    Input,
    /// The policy applied to traffic leaving the interface.
    Output,
}

fn default_direction() -> Direction {
    Direction::Output
}

/// Parameters of the `snmp_cisco_qos` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SnmpCiscoQosParams {
    /// UDP port of the SNMP agent.
    #[serde(default = "common::default_port")]
    pub port: u16,
    /// The interface the policy is attached to, as `ifName` or `ifDescr` spell it, for example
    /// `GigabitEthernet0/1`.
    pub interface: String,
    /// Which direction of the interface the policy is attached to. Defaults to output.
    #[serde(default = "default_direction")]
    pub direction: Direction,
    /// The name of the class map to read, for example `VOICE` or `class-default`. When the
    /// same name appears in more than one place of a hierarchical policy, the outermost is read.
    pub class: String,
}

pub struct SnmpCiscoQos;

fn check_name(field: &str, v: &str) -> Result<(), ParamError> {
    if v.trim().is_empty() || v.chars().count() > 120 {
        return Err(ParamError::field(field, "must be 1 to 120 characters"));
    }
    Ok(())
}

impl KindSpec for SnmpCiscoQos {
    const KIND: &'static str = "snmp_cisco_qos";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Snmp;
    type Params = SnmpCiscoQosParams;

    fn validate(p: &SnmpCiscoQosParams) -> Result<(), ParamError> {
        common::validate_port(p.port)?;
        check_name("interface", &p.interface)?;
        check_name("class", &p.class)
    }
    fn identity(p: &SnmpCiscoQosParams) -> String {
        format!(
            "snmp_cisco_qos:{}:{:?}:{}",
            p.interface.trim(),
            p.direction,
            p.class.trim()
        )
        .to_lowercase()
    }
    fn build(p: SnmpCiscoQosParams) -> Box<dyn Sensor> {
        Box::new(QosSensor(p))
    }
}

struct QosSensor(SnmpCiscoQosParams);

fn qos() -> Oid {
    oid("1.3.6.1.4.1.9.9.166.1")
}

/// What the class map objects of one policy are called, in object order: object index to the
/// name of its class map.
async fn class_names(
    session: &dyn SnmpSession,
    policy: u32,
) -> Result<BTreeMap<u32, String>, crate::ProtoError> {
    // cbQosObjectsTable: configuration index (2) and type (3) of each object of the policy.
    let base = qos().child(&[5, 1, 1]);
    let rows = common::read_columns(
        session,
        &[base.child(&[2, policy]), base.child(&[3, policy])],
    )
    .await?;
    // classmap(2)
    let classes: Vec<(u32, u32)> = rows
        .iter()
        .filter(|r| r.int(1) == Some(2))
        .filter_map(|r| {
            let object = *r.index.first()?;
            let config = u32::try_from(r.int(0)?).ok()?;
            Some((object, config))
        })
        .take(256)
        .collect();
    if classes.is_empty() {
        return Ok(BTreeMap::new());
    }
    // cbQosCMName
    let name_of = |config: u32| qos().child(&[7, 1, 1, 1, config]);
    let wanted: Vec<Oid> = classes.iter().map(|(_, c)| name_of(*c)).collect();
    let names = common::get_present(session, &wanted).await?;
    Ok(classes
        .into_iter()
        .filter_map(|(object, config)| {
            let name = names.get(&name_of(config))?.as_text()?;
            Some((object, name))
        })
        .collect())
}

fn chan(key: &str, v: Option<f64>) -> ChannelValue {
    match v {
        Some(v) => ChannelValue::new(key, v),
        None => ChannelValue::unknown(key),
    }
}

#[async_trait]
impl Sensor for QosSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let session = match common::open(ctx, p.port).await {
            Ok(s) => s,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let s = session.as_ref();
        let name = p.interface.trim();
        let if_index = match find_by_name(s, name).await {
            Ok(hits) => match hits.as_slice() {
                [one] => *one,
                [] => {
                    return PollOutput::failed(
                        FailureKind::Protocol,
                        format!("the device has no interface named {name:?}"),
                        previous,
                    );
                }
                many => {
                    return PollOutput::failed(
                        FailureKind::Protocol,
                        format!("{} interfaces are named {name:?}", many.len()),
                        previous,
                    );
                }
            },
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let dir = match p.direction {
            Direction::Input => 1,
            Direction::Output => 2,
        };
        let dir_word = if dir == 1 { "input" } else { "output" };
        // cbQosIFPolicyIndex: the policy attached to an interface in a direction.
        let policy_oid = qos().child(&[2, 1, 1, 1, if_index, dir]);
        let policy = match common::get_present(s, std::slice::from_ref(&policy_oid)).await {
            Ok(m) => m
                .get(&policy_oid)
                .and_then(|v| v.as_i64())
                .and_then(|v| u32::try_from(v).ok()),
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let Some(policy) = policy else {
            return PollOutput::failed(
                FailureKind::Protocol,
                format!(
                    "{name} has no service policy in the {dir_word} direction, or the device does \
                     not offer CISCO-CLASS-BASED-QOS-MIB"
                ),
                previous,
            );
        };
        let classes = match class_names(s, policy).await {
            Ok(c) => c,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let wanted = p.class.trim();
        let hit = classes
            .iter()
            .find(|(_, n)| n.as_str() == wanted)
            .or_else(|| classes.iter().find(|(_, n)| n.eq_ignore_ascii_case(wanted)));
        let Some((&object, _)) = hit else {
            let mut known: Vec<&str> = classes.values().map(String::as_str).collect();
            known.dedup();
            return PollOutput::failed(
                FailureKind::Protocol,
                format!(
                    "the {dir_word} policy on {name} has no class {wanted:?}; its classes are: {}",
                    if known.is_empty() {
                        "none".to_owned()
                    } else {
                        known.join(", ")
                    }
                ),
                previous,
            );
        };
        let copies = classes
            .iter()
            .filter(|(_, n)| n.eq_ignore_ascii_case(wanted))
            .count();

        // cbQosCMStatsTable, indexed by policy and object.
        let cell = |col: u32| qos().child(&[15, 1, 1, col, policy, object]);
        let cols = [7, 11, 18, 14, 13, 21, 20];
        let oids: Vec<Oid> = cols.iter().map(|c| cell(*c)).collect();
        let got = match common::get_present(s, &oids).await {
            Ok(g) => g,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let num = |col: u32| got.get(&cell(col)).and_then(|v| v.as_u64());
        if got.is_empty() {
            return PollOutput::failed(
                FailureKind::Protocol,
                format!("the device lists class {wanted:?} but has no statistics for it yet"),
                previous,
            );
        }
        let pre = num(7).map(|v| v as f64);
        let post = num(11).map(|v| v as f64);
        let dropped = num(18).map(|v| v as f64);
        let drop_pct = match (pre, dropped) {
            (Some(pre), Some(d)) if pre > 0.0 => Some((d / pre * 100.0).clamp(0.0, 100.0)),
            (Some(_), Some(_)) => Some(0.0),
            _ => None,
        };

        let old: BTreeMap<String, CounterSample> = previous
            .as_ref()
            .and_then(|s| s["samples"].as_object())
            .map(|o| {
                o.iter()
                    .filter_map(|(k, v)| Some((k.clone(), serde_json::from_value(v.clone()).ok()?)))
                    .collect()
            })
            .unwrap_or_default();
        let mut samples: BTreeMap<String, CounterSample> = BTreeMap::new();
        let mut rate = |key: &str, wide: Option<u64>, narrow: Option<u64>| -> Option<f64> {
            let (value, bits) = match (wide, narrow) {
                (Some(v), _) => (v, 64u8),
                (None, Some(v)) => (v, 32u8),
                _ => return None,
            };
            let sample = CounterSample::new(value, ctx.now, bits);
            let r = per_second(old.get(key), &sample);
            samples.insert(key.to_owned(), sample);
            r
        };
        let drop_pkts = rate("drop_pkts", num(14), num(13));
        let nobuf_pkts = rate("nobuf_pkts", num(21), num(20));

        let channels = vec![
            chan("pre_policy_bps", pre),
            chan("post_policy_bps", post),
            chan("drop_bps", dropped),
            chan("drop_pct", drop_pct),
            chan("dropped_packets_ps", drop_pkts),
            chan("no_buffer_drops_ps", nobuf_pkts),
        ];
        let kbps = |v: Option<f64>| {
            v.map_or("unknown".to_owned(), |v| {
                format!("{:.0} kbit/s", v / 1000.0)
            })
        };
        let mut message = format!(
            "{wanted} on {name} {dir_word}: {} offered, {} sent, {} dropped",
            kbps(pre),
            kbps(post),
            kbps(dropped)
        );
        if copies > 1 {
            message.push_str(&format!(
                "; {copies} classes of that name in the policy, the outermost is read"
            ));
        }
        PollOutput::ok(
            channels,
            None,
            Some(message),
            Some(json!({"samples": samples})),
        )
    }
}
