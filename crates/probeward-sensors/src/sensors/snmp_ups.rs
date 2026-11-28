//! `snmp_ups`: an uninterruptible power supply with an RFC 1628 UPS-MIB agent.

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
        let output_num_lines = scalar(4, 3);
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
            output_num_lines.clone(),
            output_voltage.clone(),
        ];
        let got = match common::get_present(session.as_ref(), &wanted).await {
            Ok(g) => g,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let int = |o: &Oid| got.get(o).and_then(SnmpValue::as_i64);
        let Some(status) = int(&battery_status) else {
            return PollOutput::failed(
                FailureKind::Protocol,
                "the device does not offer the UPS-MIB battery group (RFC 1628, \
                 1.3.6.1.2.1.33.1.2); is it a UPS with an SNMP card?",
                previous,
            );
        };
        // Load per output line: the highest one is the figure that matters.
        let lines = int(&output_num_lines).unwrap_or(1).clamp(1, 8) as u32;
        let load_cells: Vec<Oid> = (1..=lines).map(|l| cell(4, 4, 5, l)).collect();
        let loads = match common::get_present(session.as_ref(), &load_cells).await {
            Ok(g) => g,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let load = load_cells
            .iter()
            .filter_map(|o| loads.get(o).and_then(SnmpValue::as_i64))
            .max();
        let source = int(&output_source);
        let on_battery = source
            .map(|s| s == 5)
            .or_else(|| int(&seconds_on_battery).map(|s| s > 0));
        let opt = |v: Option<f64>, key: &str| match v {
            Some(v) => ChannelValue::new(key, v),
            None => ChannelValue::unknown(key),
        };
        let channels = vec![
            ChannelValue::new("battery_status", status as f64),
            opt(on_battery.map(|b| f64::from(u8::from(b))), "on_battery"),
            opt(int(&charge).map(|v| v as f64), "charge_pct"),
            // Minutes. A value of the full range means "not known" on some agents.
            opt(
                int(&minutes_remaining)
                    .filter(|m| (0..=65_000).contains(m))
                    .map(|m| m as f64),
                "runtime_min",
            ),
            opt(
                int(&battery_voltage).map(|v| v as f64 / 10.0),
                "battery_voltage",
            ),
            opt(int(&battery_temp).map(|v| v as f64), "battery_temp_c"),
            opt(int(&input_voltage).map(|v| v as f64), "input_voltage"),
            opt(int(&input_freq).map(|v| v as f64 / 10.0), "input_hz"),
            opt(int(&output_voltage).map(|v| v as f64), "output_voltage"),
            opt(int(&output_freq).map(|v| v as f64 / 10.0), "output_hz"),
            opt(load.map(|v| v as f64), "load_pct"),
        ];
        // The UPS's own verdict: depleted is down, low or running on the battery is a warning.
        let (verdict, mut message) = match (status, on_battery) {
            (4, _) => (Some(Health::Down), "battery depleted".to_owned()),
            (3, _) => (Some(Health::Warning), "battery low".to_owned()),
            (_, Some(true)) => (Some(Health::Warning), "running on battery".to_owned()),
            _ => (None, format!("battery {}", battery_label(status))),
        };
        if let Some(c) = int(&charge) {
            message.push_str(&format!(", charge {c}%"));
        }
        if let Some(m) = int(&minutes_remaining).filter(|m| (0..=65_000).contains(m)) {
            message.push_str(&format!(", {m} min left"));
        }
        if let Some(l) = load {
            message.push_str(&format!(", load {l}%"));
        }
        PollOutput::ok(channels, verdict, Some(message), previous)
    }
}
