//! `snmp_ups`: an uninterruptible power supply with an RFC 1628 UPS-MIB agent, or with the PowerNet
//! MIB that APC management cards serve, many of which do not offer the UPS-MIB at all.

use super::snmp_common::{self as common};
use crate::proto::snmp::{Oid, SnmpValue, oid};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Parameters of the `snmp_ups` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SnmpUpsParams {
    /// UDP port of the SNMP agent.
    #[serde(default = "common::default_port")]
    pub port: u16,
}

pub struct SnmpUps;

impl KindSpec for SnmpUps {
    const KIND: &'static str = "snmp_ups";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Snmp;
    type Params = SnmpUpsParams;

    fn validate(p: &SnmpUpsParams) -> Result<(), ParamError> {
        common::validate_port(p.port)
    }
    fn identity(_: &SnmpUpsParams) -> String {
        "snmp_ups".into()
    }
    fn build(p: SnmpUpsParams) -> Box<dyn Sensor> {
        Box::new(UpsSensor(p))
    }
}

struct UpsSensor(SnmpUpsParams);

/// `upsObjects`, 1.3.6.1.2.1.33.1.
pub(crate) fn ups_base() -> Oid {
    oid("1.3.6.1.2.1.33.1")
}

/// A scalar below `upsObjects`: `group.object.0`.
fn scalar(group: u32, object: u32) -> Oid {
    ups_base().child(&[group, object, 0])
}

/// A table cell below `upsObjects`: `group.table.1.column.line`.
fn cell(group: u32, table: u32, column: u32, line: u32) -> Oid {
    ups_base().child(&[group, table, 1, column, line])
}

fn battery_label(v: i64) -> &'static str {
    match v {
        2 => "normal",
        3 => "low",
        4 => "depleted",
        _ => "unknown",
    }
}

#[async_trait]
impl Sensor for UpsSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let session = match common::open(ctx, self.0.port).await {
            Ok(s) => s,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let battery_status = scalar(2, 1);
        let seconds_on_battery = scalar(2, 2);
        let minutes_remaining = scalar(2, 3);
        let charge = scalar(2, 4);
        let battery_voltage = scalar(2, 5);
        let battery_temp = scalar(2, 7);
        let input_freq = cell(3, 3, 2, 1);
        let input_voltage = cell(3, 3, 3, 1);
        let output_source = scalar(4, 1);
        let output_freq = scalar(4, 2);
        let output_voltage = cell(4, 4, 2, 1);
        let wanted = [
            battery_status.clone(),
            seconds_on_battery.clone(),
            minutes_remaining.clone(),
            charge.clone(),
            battery_voltage.clone(),
            battery_temp.clone(),
            input_freq.clone(),
            input_voltage.clone(),
            output_source.clone(),
            output_freq.clone(),
            output_voltage.clone(),
        ];
        let got = match common::get_present(session.as_ref(), &wanted).await {
            Ok(g) => g,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let int = |o: &Oid| got.get(o).and_then(SnmpValue::as_i64);
        let Some(status) = int(&battery_status) else {
            return match powernet_reading(session.as_ref()).await {
                Ok(Some(reading)) => reading.into_output(previous),
                Ok(None) => PollOutput::failed(
                    FailureKind::Protocol,
                    "the device does not offer the UPS-MIB battery group (RFC 1628, \
                     1.3.6.1.2.1.33.1.2) or the APC PowerNet UPS objects; is it a UPS with an SNMP card?",
                    previous,
                ),
                Err(e) => PollOutput::from_error(e, previous),
            };
        };
        // Load per output line: the highest one is the figure that matters. The lines are walked
        // and not counted first, because `upsOutputNumLines` is missing from some agents that
        // report three phases.
        let load_column = ups_base().child(&[4, 4, 1, 5]);
        let loads = match session.walk(&load_column).await {
            Ok(rows) => rows,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let load = common::column(&loads, &load_column)
            .values()
            .filter_map(|v| v.as_i64())
            .max();
        let source = int(&output_source);
        let on_battery = source
            .map(|s| s == 5)
            .or_else(|| int(&seconds_on_battery).map(|s| s > 0));
        let reading = Reading {
            status,
            on_battery,
            charge: int(&charge).map(|v| v as f64),
            // Minutes. A value of the full range means "not known" on some agents.
            runtime_min: int(&minutes_remaining)
                .filter(|m| (0..=65_000).contains(m))
                .map(|m| m as f64),
            battery_voltage: int(&battery_voltage).map(|v| v as f64 / 10.0),
            // Several agents (Eaton and Dell among them) answer 0 when the UPS has no battery
            // probe, and a battery at exactly 0 degrees is not a reading to show.
            battery_temp: int(&battery_temp).filter(|t| *t != 0).map(|v| v as f64),
            input_voltage: int(&input_voltage).map(|v| v as f64),
            input_hz: int(&input_freq).map(|v| v as f64 / 10.0),
            output_voltage: int(&output_voltage).map(|v| v as f64),
            output_hz: int(&output_freq).map(|v| v as f64 / 10.0),
            load: load.map(|v| v as f64),
            extra: None,
        };
        reading.into_output(previous)
    }
}

/// What one UPS reported, whichever MIB it came from.
struct Reading {
    /// 1 unknown, 2 normal, 3 low, 4 depleted (the UPS-MIB codes).
    status: i64,
    on_battery: Option<bool>,
    charge: Option<f64>,
    runtime_min: Option<f64>,
    battery_voltage: Option<f64>,
    battery_temp: Option<f64>,
    input_voltage: Option<f64>,
    input_hz: Option<f64>,
    output_voltage: Option<f64>,
    output_hz: Option<f64>,
    load: Option<f64>,
    /// A verdict and words of the agent's own beyond battery and mains: bypass, output off, a
    /// battery that asks to be replaced. It counts only when worse than the battery's verdict.
    extra: Option<(Health, String)>,
}

impl Reading {
    fn into_output(self, previous: Option<Value>) -> PollOutput {
        let opt = |v: Option<f64>, key: &str| match v {
            Some(v) => ChannelValue::new(key, v),
            None => ChannelValue::unknown(key),
        };
        let channels = vec![
            ChannelValue::new("battery_status", self.status as f64),
            opt(
                self.on_battery.map(|b| f64::from(u8::from(b))),
                "on_battery",
            ),
            opt(self.charge, "charge_pct"),
            opt(self.runtime_min, "runtime_min"),
            opt(self.battery_voltage, "battery_voltage"),
            opt(self.battery_temp, "battery_temp_c"),
            opt(self.input_voltage, "input_voltage"),
            opt(self.input_hz, "input_hz"),
            opt(self.output_voltage, "output_voltage"),
            opt(self.output_hz, "output_hz"),
            opt(self.load, "load_pct"),
        ];
        // The UPS's own verdict: depleted is down, low or running on the battery is a warning.
        let (mut verdict, mut message) = match (self.status, self.on_battery) {
            (4, _) => (Some(Health::Down), "battery depleted".to_owned()),
            (3, _) => (Some(Health::Warning), "battery low".to_owned()),
            (_, Some(true)) => (Some(Health::Warning), "running on battery".to_owned()),
            _ => (None, format!("battery {}", battery_label(self.status))),
        };
        if let Some((health, text)) = self.extra {
            message = format!("{text}, {message}");
            if verdict.is_none_or(|v| health > v) {
                verdict = Some(health);
            }
        }
        if let Some(c) = self.charge {
            message.push_str(&format!(", charge {c:.0}%"));
        }
        if let Some(m) = self.runtime_min {
            message.push_str(&format!(", {m:.0} min left"));
        }
        if let Some(l) = self.load {
            message.push_str(&format!(", load {l:.0}%"));
        }
        PollOutput::ok(channels, verdict, Some(message), previous)
    }
}

/// An object of the APC PowerNet MIB, `1.3.6.1.4.1.318.1.1.1.group.table.object.0`.
fn powernet(group: u32, table: u32, object: u32) -> Oid {
    oid("1.3.6.1.4.1.318.1.1.1").child(&[group, table, object, 0])
}

/// `upsBasicOutputStatus`. Discovery uses it to tell a PowerNet UPS: the battery status object
/// beside it is missing on the management cards that were recorded, this one is not.
pub(crate) fn powernet_output_status() -> Oid {
    powernet(4, 1, 1)
}

/// Read an APC PowerNet UPS. The "high precision" objects (tenths) are preferred where the card
/// has them and the older whole-unit ones are the fallback. `None` when the agent has no
/// PowerNet UPS objects at all.
async fn powernet_reading(
    session: &dyn crate::proto::snmp::SnmpSession,
) -> Result<Option<Reading>, crate::error::ProtoError> {
    let battery_status = powernet(2, 1, 1);
    let adv_capacity = powernet(2, 2, 1);
    let adv_temp = powernet(2, 2, 2);
    let adv_runtime = powernet(2, 2, 3);
    let replace = powernet(2, 2, 4);
    let adv_voltage = powernet(2, 2, 8);
    let hp_capacity = powernet(2, 3, 1);
    let hp_temp = powernet(2, 3, 2);
    let hp_voltage = powernet(2, 3, 4);
    let adv_in_voltage = powernet(3, 2, 1);
    let adv_in_freq = powernet(3, 2, 4);
    let hp_in_voltage = powernet(3, 3, 1);
    let hp_in_freq = powernet(3, 3, 4);
    let output_status = powernet_output_status();
    let adv_out_voltage = powernet(4, 2, 1);
    let adv_out_freq = powernet(4, 2, 2);
    let adv_load = powernet(4, 2, 3);
    let hp_out_voltage = powernet(4, 3, 1);
    let hp_out_freq = powernet(4, 3, 2);
    let hp_load = powernet(4, 3, 3);
    let wanted = [
        battery_status.clone(),
        adv_capacity.clone(),
        adv_temp.clone(),
        adv_runtime.clone(),
        replace.clone(),
        adv_voltage.clone(),
        hp_capacity.clone(),
        hp_temp.clone(),
        hp_voltage.clone(),
        adv_in_voltage.clone(),
        adv_in_freq.clone(),
        hp_in_voltage.clone(),
        hp_in_freq.clone(),
        output_status.clone(),
        adv_out_voltage.clone(),
        adv_out_freq.clone(),
        adv_load.clone(),
        hp_out_voltage.clone(),
        hp_out_freq.clone(),
        hp_load.clone(),
    ];
    let got = common::get_present(session, &wanted).await?;
    let int = |o: &Oid| got.get(o).and_then(SnmpValue::as_i64);
    // Tenths from the high precision object, else the whole unit from the older one.
    let pick = |hp: &Oid, adv: &Oid| {
        int(hp)
            .map(|v| v as f64 / 10.0)
            .or_else(|| int(adv).map(|v| v as f64))
    };
    let out_status = int(&output_status);
    let charge = pick(&hp_capacity, &adv_capacity);
    if out_status.is_none() && charge.is_none() && int(&battery_status).is_none() {
        return Ok(None);
    }
    // upsBasicBatteryStatus: 1 unknown, 2 normal, 3 low, 4 in fault. Cards that leave it out
    // are taken as normal, the charge and runtime limits being the early warning there.
    let status = int(&battery_status)
        .filter(|s| (1..=4).contains(s))
        .unwrap_or(2);
    // upsBasicOutputStatus: 3 is on battery; online, the boost and trim states run from the mains.
    let on_battery = out_status.map(|s| s == 3);
    // Timeticks, hundredths of a second.
    let runtime_min = int(&adv_runtime)
        .filter(|t| *t >= 0)
        .map(|t| t as f64 / 6000.0);
    // The output states that leave the load unprotected or without power: 5 timed sleeping,
    // 6 software bypass, 7 off, 9 switched bypass, 10 hardware failure bypass, 11 sleeping
    // until power returns.
    let mut extra = match out_status {
        Some(6 | 9) => Some((Health::Warning, "output in bypass".to_owned())),
        Some(10) => Some((
            Health::Warning,
            "output in bypass after a hardware failure".to_owned(),
        )),
        Some(5 | 11) => Some((Health::Warning, "output sleeping".to_owned())),
        Some(7) => Some((Health::Down, "output off".to_owned())),
        _ => None,
    };
    // upsAdvBatteryReplaceIndicator: 2 means the UPS asks for new batteries.
    if extra.is_none() && int(&replace) == Some(2) {
        extra = Some((Health::Warning, "battery needs replacing".to_owned()));
    }
    Ok(Some(Reading {
        status,
        on_battery,
        charge,
        runtime_min,
        battery_voltage: pick(&hp_voltage, &adv_voltage),
        battery_temp: pick(&hp_temp, &adv_temp),
        input_voltage: pick(&hp_in_voltage, &adv_in_voltage),
        input_hz: pick(&hp_in_freq, &adv_in_freq),
        output_voltage: pick(&hp_out_voltage, &adv_out_voltage),
        output_hz: pick(&hp_out_freq, &adv_out_freq),
        load: pick(&hp_load, &adv_load),
        extra,
    }))
}
