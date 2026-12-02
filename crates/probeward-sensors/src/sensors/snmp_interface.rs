use super::snmp_common::{self as common, oids};
use crate::proto::snmp::{Oid, SnmpSession};
use crate::rate::{CounterSample, per_second};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind, Health, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Parameters of the `snmp_interface` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SnmpInterfaceParams {
    /// UDP port of the SNMP agent.
    #[serde(default = "common::default_port")]
    pub port: u16,
    /// ifIndex when the interface was added. Devices may renumber interfaces; the sensor
    /// then finds the interface again by name.
    pub if_index: u32,
    /// The interface's name (ifName, or ifDescr on devices without ifXTable). This is the
    /// identity that survives renumbering.
    pub if_name: String,
    /// ifDescr when the interface was added. Used to recognise a rename.
    #[serde(default)]
    pub if_descr: Option<String>,
}

pub struct SnmpInterface;

impl KindSpec for SnmpInterface {
    const KIND: &'static str = "snmp_interface";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Snmp;
    type Params = SnmpInterfaceParams;

    fn validate(p: &SnmpInterfaceParams) -> Result<(), ParamError> {
        common::validate_port(p.port)?;
        if p.if_index == 0 {
            return Err(ParamError::field("if_index", "must be at least 1"));
        }
        if p.if_name.trim().is_empty() {
            return Err(ParamError::field("if_name", "must not be empty"));
        }
        Ok(())
    }

    fn identity(p: &SnmpInterfaceParams) -> String {
        format!("snmp_interface:{}", p.if_name)
    }

    fn build(p: SnmpInterfaceParams) -> Box<dyn Sensor> {
        Box::new(InterfaceSensor(p))
    }
}

struct InterfaceSensor(SnmpInterfaceParams);

#[derive(Default, Clone, Debug)]
struct IfRow {
    name: Option<String>,
    descr: Option<String>,
    admin: Option<i64>,
    oper: Option<i64>,
    /// ifLastChange, in TimeTicks of sysUpTime.
    last_change: Option<u64>,
    /// sysUpTime in TimeTicks, read in the same request as the interface.
    uptime: Option<u64>,
    in_octets: Option<(u64, u8)>,
    out_octets: Option<(u64, u8)>,
    in_errors: Option<u64>,
    out_errors: Option<u64>,
    in_discards: Option<u64>,
    out_discards: Option<u64>,
}

impl IfRow {
    /// Does this row look like the interface we are monitoring?
    fn is(&self, name: &str) -> bool {
        let nonempty =
            |s: &Option<String>| s.as_deref().filter(|s| !s.is_empty()).map(str::to_owned);
        nonempty(&self.name).as_deref() == Some(name)
            || nonempty(&self.descr).as_deref() == Some(name)
    }
    fn exists(&self) -> bool {
        self.name.is_some() || self.descr.is_some() || self.oper.is_some()
    }
}

async fn read_row(session: &dyn SnmpSession, idx: u32) -> Result<IfRow, crate::ProtoError> {
    let i = [idx];
    let list = [
        oids::if_name().child(&i),
        oids::if_descr().child(&i),
        oids::if_admin_status().child(&i),
        oids::if_oper_status().child(&i),
        oids::if_hc_in_octets().child(&i),
        oids::if_hc_out_octets().child(&i),
        oids::if_in_octets().child(&i),
        oids::if_out_octets().child(&i),
        oids::if_in_errors().child(&i),
        oids::if_out_errors().child(&i),
        oids::if_in_discards().child(&i),
        oids::if_out_discards().child(&i),
        oids::if_last_change().child(&i),
        oids::sys_uptime(),
    ];
    let got = common::get_present(session, &list).await?;
    let text = |o: &Oid| got.get(o).and_then(|v| v.as_text());
    let int = |o: &Oid| got.get(o).and_then(|v| v.as_i64());
    let uint = |o: &Oid| got.get(o).and_then(|v| v.as_u64());
    let octets = |hc: &Oid, narrow: &Oid| {
        uint(hc)
            .map(|v| (v, 64u8))
            .or_else(|| uint(narrow).map(|v| (v, 32u8)))
    };
    Ok(IfRow {
        name: text(&list[0]),
        descr: text(&list[1]),
        admin: int(&list[2]),
        oper: int(&list[3]),
        in_octets: octets(&list[4], &list[6]),
        out_octets: octets(&list[5], &list[7]),
        in_errors: uint(&list[8]),
        out_errors: uint(&list[9]),
        in_discards: uint(&list[10]),
        out_discards: uint(&list[11]),
        last_change: uint(&list[12]),
        uptime: uint(&list[13]),
    })
}

/// Every interface that carries `name`, by ifName first and ifDescr when ifName finds none.
pub(crate) async fn find_by_name(
    session: &dyn SnmpSession,
    name: &str,
) -> Result<Vec<u32>, crate::ProtoError> {
    for col in [oids::if_name(), oids::if_descr()] {
        let rows = session.walk(&col).await?;
        let hits: Vec<u32> = common::column(&rows, &col)
            .into_iter()
            .filter(|(_, v)| v.as_text().as_deref() == Some(name))
            .filter_map(|(idx, _)| idx.first().copied())
            .collect();
        if !hits.is_empty() {
            return Ok(hits);
        }
    }
    Ok(Vec::new())
}

#[derive(Default)]
struct Prior {
    if_index: Option<u32>,
    /// The name this interface carried at the last poll; a rename that was accepted once
    /// stays accepted.
    name: Option<String>,
    samples: BTreeMap<String, CounterSample>,
    flaps: FlapState,
}

/// What the flap count needs to remember between polls.
#[derive(Default, Clone, Debug)]
struct FlapState {
    oper: Option<i64>,
    last_change: Option<u64>,
    uptime: Option<u64>,
    /// Poll times (Unix seconds) of counted changes, oldest first.
    changes: Vec<i64>,
}

/// The window the `status_changes` channel counts over.
const FLAP_WINDOW_SECS: i64 = 15 * 60;
/// Bounds the state blob for an interface that flaps continuously.
const FLAP_HISTORY_CAP: usize = 64;

impl FlapState {
    fn from_state(s: &Value) -> FlapState {
        FlapState {
            oper: s["oper"].as_i64(),
            last_change: s["last_change"].as_u64(),
            uptime: s["uptime"].as_u64(),
            changes: s["changes"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_i64).collect())
                .unwrap_or_default(),
        }
    }

    /// Fold this poll into the history and return the changes in the window. `None` while
    /// there is no baseline (the first poll, or state from before the channel existed).
    ///
    /// `reset` is set when the interface was followed to another ifIndex: its history says
    /// nothing about the new one.
    fn observe(&mut self, row: &IfRow, now: Timestamp, reset: bool) -> Option<f64> {
        let now_secs = now.timestamp();
        let baseline = self.oper.is_some() && !reset;
        // A device restart sets ifLastChange back too, so it is only a restart signal
        // when sysUpTime is not there to say so.
        let restarted = match (self.uptime, row.uptime) {
            (Some(before), Some(after)) => after < before,
            _ => matches!((self.last_change, row.last_change), (Some(a), Some(b)) if b < a),
        };
        if !baseline || restarted {
            self.changes.clear();
        } else if row.oper.is_some() {
            let status_changed = self.oper != row.oper;
            let moved = matches!(
                (self.last_change, row.last_change),
                (Some(a), Some(b)) if a != b
            );
            // ifLastChange moving with the same status means the interface went away and
            // came back between two polls: two changes.
            let counted = match (status_changed, moved) {
                (true, _) => 1,
                (false, true) => 2,
                (false, false) => 0,
            };
            self.changes.extend(std::iter::repeat_n(now_secs, counted));
        }
        self.oper = row.oper;
        self.last_change = row.last_change;
        self.uptime = row.uptime;
        self.changes.retain(|t| now_secs - t <= FLAP_WINDOW_SECS);
        if self.changes.len() > FLAP_HISTORY_CAP {
            let excess = self.changes.len() - FLAP_HISTORY_CAP;
            self.changes.drain(..excess);
        }
        (baseline || reset).then_some(self.changes.len() as f64)
    }

    fn to_json(&self) -> Value {
        json!({
            "oper": self.oper,
            "last_change": self.last_change,
            "uptime": self.uptime,
            "changes": self.changes,
        })
    }
}

impl Prior {
    fn from_state(state: Option<&Value>) -> Prior {
        let Some(s) = state else {
            return Prior::default();
        };
        let mut p = Prior {
            if_index: s["if_index"].as_u64().and_then(|v| u32::try_from(v).ok()),
            name: s["if_name"].as_str().map(str::to_owned),
            samples: BTreeMap::new(),
            flaps: FlapState::from_state(&s["flaps"]),
        };
        if let Some(obj) = s["samples"].as_object() {
            for (k, v) in obj {
                if let Ok(c) = serde_json::from_value::<CounterSample>(v.clone()) {
                    p.samples.insert(k.clone(), c);
                }
            }
        }
        p
    }
}

fn oper_text(v: i64) -> &'static str {
    match v {
        1 => "up",
        2 => "down",
        3 => "testing",
        4 => "unknown",
        5 => "dormant",
        6 => "not present",
        7 => "lower layer down",
        _ => "unrecognised",
    }
}

/// An interface that an operator switched off is not an error. One that should be up and is
/// not, is.
fn verdict(admin: Option<i64>, oper: Option<i64>) -> (Option<Health>, Option<&'static str>) {
    if admin == Some(2) {
        return (None, Some("administratively down"));
    }
    match oper {
        Some(1) => (None, None),
        Some(3..=5) => (Some(Health::Warning), None),
        Some(_) => (Some(Health::Down), None),
        None => (None, None),
    }
}

#[async_trait]
impl Sensor for InterfaceSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let session = match common::open(ctx, p.port).await {
            Ok(s) => s,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let mut prior = Prior::from_state(previous.as_ref());
        let mut idx = prior.if_index.unwrap_or(p.if_index);
        let mut notes: Vec<String> = Vec::new();
        let mut renumbered = false;

        let mut row = match read_row(session.as_ref(), idx).await {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };

        if !row.is(&p.if_name) && !prior.name.as_deref().is_some_and(|n| row.is(n)) {
            // The ifIndex no longer carries our interface: renumbered, renamed or gone.
            let hits = match find_by_name(session.as_ref(), &p.if_name).await {
                Ok(h) => h,
                Err(e) => return PollOutput::from_error(e, previous),
            };
            match hits.as_slice() {
                [new_idx] => {
                    notes.push(format!(
                        "interface {} moved from ifIndex {idx} to {new_idx}",
                        p.if_name
                    ));
                    idx = *new_idx;
                    renumbered = true;
                    // Counters belong to the old index; start the rates afresh.
                    prior.samples.clear();
                    row = match read_row(session.as_ref(), idx).await {
                        Ok(r) => r,
                        Err(e) => return PollOutput::from_error(e, previous),
                    };
                }
                [] => {
                    let renamed = row.exists()
                        && p.if_descr.is_some()
                        && row.descr.is_some()
                        && row.descr == p.if_descr;
                    if renamed {
                        notes.push(format!(
                            "interface {} was renamed to {} (same ifDescr)",
                            p.if_name,
                            row.name.as_deref().unwrap_or("?")
                        ));
                    } else {
                        let now_named = row
                            .name
                            .as_deref()
                            .or(row.descr.as_deref())
                            .map(|n| format!(" ifIndex {idx} is now {n:?}."))
                            .unwrap_or_else(|| format!(" ifIndex {idx} no longer exists."));
                        return PollOutput::failed(
                            FailureKind::Protocol,
                            format!(
                                "interface {:?} cannot be found any more.{now_named} \
                                 Review the sensor and pick the interface again.",
                                p.if_name
                            ),
                            previous,
                        );
                    }
                }
                many => {
                    return PollOutput::failed(
                        FailureKind::Protocol,
                        format!(
                            "interface {:?} is ambiguous: {} interfaces ({}) now carry that name. \
                             Review the sensor and pick the interface again.",
                            p.if_name,
                            many.len(),
                            many.iter()
                                .map(u32::to_string)
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                        previous,
                    );
                }
            }
        }

        let at: Timestamp = ctx.now;
        let mut samples: BTreeMap<String, CounterSample> = BTreeMap::new();
        let mut rate = |key: &str, cur: Option<(u64, u8)>, factor: f64| -> Option<f64> {
            let (value, bits) = cur?;
            let sample = CounterSample::new(value, at, bits);
            let r = per_second(prior.samples.get(key), &sample).map(|r| r * factor);
            samples.insert(key.to_owned(), sample);
            r
        };
        let narrow = |v: Option<u64>| v.map(|v| (v, 32u8));
        let in_bps = rate("in_octets", row.in_octets, 8.0);
        let out_bps = rate("out_octets", row.out_octets, 8.0);
        let in_err = rate("in_errors", narrow(row.in_errors), 1.0);
        let out_err = rate("out_errors", narrow(row.out_errors), 1.0);
        let in_disc = rate("in_discards", narrow(row.in_discards), 1.0);
        let out_disc = rate("out_discards", narrow(row.out_discards), 1.0);

        let chan = |key: &str, v: Option<f64>| match v {
            Some(v) => ChannelValue::new(key, v),
            None => ChannelValue::unknown(key),
        };
        let mut channels = vec![
            chan("in_bps", in_bps),
            chan("out_bps", out_bps),
            chan("in_errors_ps", in_err),
            chan("out_errors_ps", out_err),
            chan("in_discards_ps", in_disc),
            chan("out_discards_ps", out_disc),
        ];
        channels.push(chan("oper_status", row.oper.map(|v| v as f64)));
        let status_changes = prior.flaps.observe(&row, at, renumbered);
        channels.push(chan("status_changes", status_changes));

        let (health, extra) = verdict(row.admin, row.oper);
        let mut message = match row.oper {
            Some(o) => format!("{} is {}", p.if_name, oper_text(o)),
            None => format!("{}: operational status not reported", p.if_name),
        };
        if let Some(e) = extra {
            message.push_str(&format!(" ({e})"));
        }
        for n in notes {
            message.push_str("; ");
            message.push_str(&n);
        }
        let state = json!({
            "if_index": idx,
            "if_name": row.name.clone().or(row.descr.clone()),
            "samples": samples,
            "flaps": prior.flaps.to_json(),
        });
        PollOutput::ok(channels, health, Some(message), Some(state))
    }
}
