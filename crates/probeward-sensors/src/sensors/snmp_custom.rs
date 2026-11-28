//! `snmp_custom_oid` and `snmp_custom_table`: read any numeric or text object, or one row of
//! any table, without a template for the device.

use super::prometheus::valid_channel_key;
use super::snmp_common as common;
use crate::proto::snmp::{Oid, SnmpValue};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelDescriptor, ChannelValue, FailureKind, Health, ValueLabel};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StateHealth {
    Up,
    Warning,
    Down,
}

impl From<StateHealth> for Health {
    fn from(h: StateHealth) -> Health {
        match h {
            StateHealth::Up => Health::Up,
            StateHealth::Warning => Health::Warning,
            StateHealth::Down => Health::Down,
        }
    }
}

/// A named state for a numeric value.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StateLabel {
    pub value: i64,
    pub label: String,
    /// The health this value stands for. A value without one does not change health.
    #[serde(default)]
    pub health: Option<StateHealth>,
}

fn default_scale() -> f64 {
    1.0
}

fn parse_oid_param(field: &str, text: &str) -> Result<Oid, ParamError> {
    let oid = Oid::parse(text).ok_or_else(|| {
        ParamError::field(
            field,
            format!("{text:?} is not a dotted OID such as `1.3.6.1.2.1.1.3.0`"),
        )
    })?;
    if oid.0.len() < 3 || oid.0.len() > 128 {
        return Err(ParamError::field(field, "must have 3 to 128 arcs"));
    }
    Ok(oid)
}

fn number_of(v: &SnmpValue) -> Option<f64> {
    match v {
        SnmpValue::Counter64(c) => Some(*c as f64),
        SnmpValue::OctetString(b) => {
            let t = String::from_utf8_lossy(b);
            t.trim()
                .replace(',', ".")
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite())
        }
        other => other.as_i64().map(|i| i as f64),
    }
}

fn text_of(v: &SnmpValue) -> String {
    match v {
        SnmpValue::OctetString(b) | SnmpValue::Opaque(b) => {
            let t = String::from_utf8_lossy(b);
            t.chars()
                .filter(|c| !c.is_control() || *c == ' ')
                .take(200)
                .collect()
        }
        SnmpValue::ObjectId(o) => o.to_string(),
        SnmpValue::IpAddress(a) => std::net::Ipv4Addr::from(*a).to_string(),
        other => other.as_i64().map_or_else(String::new, |i| i.to_string()),
    }
}

// --------------------------------------------------------------------------- custom OID

/// Parameters of the `snmp_custom_oid` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SnmpCustomOidParams {
    /// UDP port of the SNMP agent.
    #[serde(default = "common::default_port")]
    pub port: u16,
    /// The object instance to read, in dotted form, for example `1.3.6.1.4.1.2021.10.1.3.1`.
    pub oid: String,
    /// Multiply a numeric value by this (for example `0.1` for tenths).
    #[serde(default = "default_scale")]
    pub scale: f64,
    /// The unit of the reported value (after `scale`), for example `°C`, `V`, `%`. Shown with
    /// the channel and in the message.
    #[serde(default)]
    pub unit: Option<String>,
    /// The name shown for the channel. Defaults to `Value`.
    #[serde(default)]
    pub name: Option<String>,
    /// Names and health for integer values (state objects). A value that is not listed is
    /// reported as it is.
    #[serde(default)]
    pub value_map: Vec<StateLabel>,
    /// For a text object: the text it must equal. Any other text makes the sensor Down.
    #[serde(default)]
    pub expected_text: Option<String>,
    /// Added after scaling, so that `value * scale + offset` can turn an idle percentage into a
    /// busy one (`scale: -1`, `offset: 100`) or Fahrenheit into Celsius.
    #[serde(default)]
    pub offset: f64,
    /// What the object stands for, such as `temperature` or `state`. Part of the sensor's
    /// identity, so that a template can read one object as two different things; leave it out
    /// otherwise.
    #[serde(default)]
    pub class: Option<String>,
    /// For a text object such as `23.5 C`: read the first number in it rather than
    /// requiring the whole text to be a number.
    #[serde(default)]
    pub number_in_text: bool,
}

pub struct SnmpCustomOid;

impl KindSpec for SnmpCustomOid {
    const KIND: &'static str = "snmp_custom_oid";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Snmp;
    type Params = SnmpCustomOidParams;
    const DECLARES_CHANNELS: bool = true;

    fn declared_channels(p: &SnmpCustomOidParams) -> Vec<ChannelDescriptor> {
        if p.name.is_none() && p.unit.is_none() && p.value_map.is_empty() {
            return Vec::new();
        }
        vec![
            ChannelDescriptor::new(
                "value",
                p.name.as_deref().unwrap_or("Value"),
                p.unit.as_deref().unwrap_or_default(),
            )
            .with_labels(p.value_map.iter().map(|e| ValueLabel {
                value: e.value,
                label: e.label.clone(),
                health: e.health.map(Health::from),
            })),
        ]
    }

    fn validate(p: &SnmpCustomOidParams) -> Result<(), ParamError> {
        common::validate_port(p.port)?;
        parse_oid_param("oid", &p.oid)?;
        if !p.scale.is_finite() || p.scale == 0.0 {
            return Err(ParamError::field("scale", "must be a non-zero number"));
        }
        if p.value_map.len() > 100 {
            return Err(ParamError::field("value_map", "at most 100 entries"));
        }
        let mut seen = BTreeSet::new();
        for e in &p.value_map {
            if !seen.insert(e.value) {
                return Err(ParamError::field(
                    "value_map",
                    format!("value {} is listed twice", e.value),
                ));
            }
            if e.label.trim().is_empty() || e.label.len() > 80 {
                return Err(ParamError::field(
                    "value_map",
                    "labels are 1 to 80 characters",
                ));
            }
        }
        if p.expected_text
            .as_deref()
            .is_some_and(|t| t.is_empty() || t.len() > 200)
        {
            return Err(ParamError::field(
                "expected_text",
                "must be 1 to 200 characters; leave it out to skip the check",
            ));
        }
        if p.unit.as_deref().is_some_and(|u| u.len() > 20) {
            return Err(ParamError::field("unit", "at most 20 characters"));
        }
        if !p.offset.is_finite() {
            return Err(ParamError::field("offset", "must be a number"));
        }
        if p.class.as_deref().is_some_and(|c| !valid_channel_key(c)) {
            return Err(ParamError::field(
                "class",
                "must be 1 to 40 characters of a-z, 0-9 and `_`",
            ));
        }
        Ok(())
    }

    fn identity(p: &SnmpCustomOidParams) -> String {
        let oid = Oid::parse(&p.oid)
            .map(|o| o.to_string())
            .unwrap_or_default();
        match &p.class {
            Some(class) => format!("snmp_custom_oid:{oid}:{class}"),
            None => format!("snmp_custom_oid:{oid}"),
        }
    }

    fn build(p: SnmpCustomOidParams) -> Box<dyn Sensor> {
        Box::new(CustomOidSensor(p))
    }
}

struct CustomOidSensor(SnmpCustomOidParams);

#[async_trait]
impl Sensor for CustomOidSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let Some(oid) = Oid::parse(&p.oid) else {
            return PollOutput::failed(FailureKind::Config, "the OID cannot be parsed", previous);
        };
        let session = match common::open(ctx, p.port).await {
            Ok(s) => s,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let value = match session.get(std::slice::from_ref(&oid)).await {
            Ok(mut v) => v
                .pop()
                .map(|vb| vb.value)
                .unwrap_or(SnmpValue::NoSuchObject),
            Err(e) => return PollOutput::from_error(e, previous),
        };
        if value.is_missing() || value == SnmpValue::Null {
            return PollOutput::failed(
                FailureKind::Protocol,
                format!(
                    "the device has no object {oid}. For a table column, give the whole instance, \
                     including its row index"
                ),
                previous,
            );
        }
        if let Some(expected) = &p.expected_text {
            let got = text_of(&value);
            let (verdict, message) = if got.trim() == expected.trim() {
                (None, format!("{oid} is {got:?}, as expected"))
            } else {
                (
                    Some(Health::Down),
                    format!("{oid} is {got:?} but {expected:?} was expected"),
                )
            };
            return PollOutput::ok(
                vec![ChannelValue::new(
                    "matches",
                    f64::from(u8::from(verdict.is_none())),
                )],
                verdict,
                Some(message),
                previous,
            );
        }
        // Some state objects report the state's name rather than its number.
        let by_label = || {
            let text = text_of(&value);
            p.value_map
                .iter()
                .find(|e| e.label == text.trim())
                .map(|e| e.value as f64)
        };
        let in_text = || {
            p.number_in_text
                .then(|| crate::discovery::compare::first_number(&text_of(&value)))
                .flatten()
        };
        let Some(raw) = number_of(&value).or_else(by_label).or_else(in_text) else {
            return PollOutput::ok(
                vec![ChannelValue::unknown("value")],
                None,
                Some(text_of(&value)),
                previous,
            );
        };
        let label = (raw.fract() == 0.0 && raw.abs() < 9e15)
            .then(|| p.value_map.iter().find(|e| e.value == raw as i64))
            .flatten();
        let scaled = raw * p.scale + p.offset;
        let unit = p.unit.as_deref().unwrap_or("");
        let message = match label {
            Some(l) => format!("{} ({raw})", l.label),
            None => format!(
                "{}{}{unit}",
                fmt_num(scaled),
                if unit.is_empty() { "" } else { " " }
            ),
        };
        PollOutput::ok(
            vec![ChannelValue::new("value", scaled)],
            label.and_then(|l| l.health).map(Health::from),
            Some(message),
            previous,
        )
    }
}

fn fmt_num(v: f64) -> String {
    if v.fract() == 0.0 && v.abs() < 1e15 {
        format!("{v:.0}")
    } else {
        format!("{v:.3}")
            .trim_end_matches('0')
            .trim_end_matches('.')
            .to_owned()
    }
}

// -------------------------------------------------------------------------- custom table

/// One numeric column of the chosen row.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TableColumn {
    /// Channel key: lower case letters, digits and `_`, at most 40 characters.
    pub key: String,
    /// The column object (no row index), for example `1.3.6.1.2.1.2.2.1.10`.
    pub oid: String,
    #[serde(default = "default_scale")]
    pub scale: f64,
    /// The name shown for the channel. Defaults to the key.
    #[serde(default)]
    pub name: Option<String>,
    /// The unit of the reported value (after `scale`), for example `B`, `%`, `packets`.
    #[serde(default)]
    pub unit: Option<String>,
}

/// Parameters of the `snmp_custom_table` sensor. Choose the row by index or by name.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SnmpCustomTableParams {
    /// UDP port of the SNMP agent.
    #[serde(default = "common::default_port")]
    pub port: u16,
    /// The row's index: the arcs after the column OID, for example `3` or `1.4`. Use this for
    /// tables whose rows stay where they are.
    #[serde(default)]
    pub row_index: Option<String>,
    /// The column that names the rows (for example ifDescr, `1.3.6.1.2.1.2.2.1.2`). With
    /// `row_name`, the sensor finds the row by name on every poll, so it survives renumbering.
    #[serde(default)]
    pub name_column: Option<String>,
    /// The name of the row to read, as the name column shows it.
    #[serde(default)]
    pub row_name: Option<String>,
    /// The numeric columns to report (1 to 30).
    pub columns: Vec<TableColumn>,
}

pub struct SnmpCustomTable;

fn parse_index(text: &str) -> Option<Vec<u32>> {
    let t = text.trim().trim_start_matches('.');
    if t.is_empty() || t.split('.').count() > 16 {
        return None;
    }
    t.split('.').map(|p| p.parse::<u32>().ok()).collect()
}

impl KindSpec for SnmpCustomTable {
    const KIND: &'static str = "snmp_custom_table";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Snmp;
    type Params = SnmpCustomTableParams;
    const DECLARES_CHANNELS: bool = true;

    fn declared_channels(p: &SnmpCustomTableParams) -> Vec<ChannelDescriptor> {
        p.columns
            .iter()
            .map(|c| {
                ChannelDescriptor::new(
                    c.key.as_str(),
                    c.name.as_deref().unwrap_or_default(),
                    c.unit.as_deref().unwrap_or_default(),
                )
            })
            .collect()
    }

    fn validate(p: &SnmpCustomTableParams) -> Result<(), ParamError> {
        common::validate_port(p.port)?;
        match (&p.row_index, &p.name_column, &p.row_name) {
            (Some(i), None, None) => {
                parse_index(i).ok_or_else(|| {
                    ParamError::field("row_index", "must be dotted numbers such as `3` or `1.4`")
                })?;
            }
            (None, Some(c), Some(n)) => {
                parse_oid_param("name_column", c)?;
                if n.is_empty() || n.len() > 200 {
                    return Err(ParamError::field("row_name", "must be 1 to 200 characters"));
                }
            }
            _ => {
                return Err(ParamError::field(
                    "row_index",
                    "choose the row either by `row_index`, or by `name_column` together with `row_name`",
                ));
            }
        }
        if p.columns.is_empty() || p.columns.len() > 30 {
            return Err(ParamError::field("columns", "needs 1 to 30 entries"));
        }
        let mut keys = BTreeSet::new();
        for c in &p.columns {
            if !valid_channel_key(&c.key) || c.key == "columns_read" {
                return Err(ParamError::field(
                    "columns",
                    format!(
                        "channel key {:?} must be 1 to 40 characters of a-z, 0-9 and `_`, and not `columns_read`",
                        c.key
                    ),
                ));
            }
            if !keys.insert(&c.key) {
                return Err(ParamError::field(
                    "columns",
                    format!("key {:?} is used twice", c.key),
                ));
            }
            parse_oid_param("columns", &c.oid)?;
            if !c.scale.is_finite() || c.scale == 0.0 {
                return Err(ParamError::field(
                    "columns",
                    "`scale` must be a non-zero number",
                ));
            }
        }
        Ok(())
    }

    fn identity(p: &SnmpCustomTableParams) -> String {
        let row = p
            .row_name
            .clone()
            .or_else(|| p.row_index.clone())
            .unwrap_or_default();
        let first = p.columns.first().map(|c| c.oid.as_str()).unwrap_or("");
        format!("snmp_custom_table:{first}:{row}")
    }

    fn build(p: SnmpCustomTableParams) -> Box<dyn Sensor> {
        Box::new(CustomTableSensor(p))
    }
}

struct CustomTableSensor(SnmpCustomTableParams);

#[async_trait]
impl Sensor for CustomTableSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let session = match common::open(ctx, p.port).await {
            Ok(s) => s,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let index: Vec<u32> = match (&p.row_index, &p.name_column, &p.row_name) {
            (Some(i), _, _) => parse_index(i).unwrap_or_default(),
            (None, Some(col), Some(name)) => {
                let Some(col) = Oid::parse(col) else {
                    return PollOutput::failed(
                        FailureKind::Config,
                        "bad name column OID",
                        previous,
                    );
                };
                let rows = match session.walk(&col).await {
                    Ok(r) => r,
                    Err(e) => return PollOutput::from_error(e, previous),
                };
                let names = common::column(&rows, &col);
                let hits: Vec<&Vec<u32>> = names
                    .iter()
                    .filter(|(_, v)| text_of(v).trim() == name.trim())
                    .map(|(i, _)| i)
                    .collect();
                match hits.as_slice() {
                    [one] => (*one).clone(),
                    [] => {
                        let known: Vec<String> =
                            names.values().take(10).map(|v| text_of(v)).collect();
                        return PollOutput::failed(
                            FailureKind::Protocol,
                            format!(
                                "no row is named {name:?} (rows: {}{})",
                                known.join(", "),
                                if names.len() > 10 { ", ..." } else { "" }
                            ),
                            previous,
                        );
                    }
                    _ => {
                        return PollOutput::failed(
                            FailureKind::Protocol,
                            format!(
                                "{} rows are named {name:?}; the sensor cannot tell which one it monitors",
                                hits.len()
                            ),
                            previous,
                        );
                    }
                }
            }
            _ => {
                return PollOutput::failed(FailureKind::Config, "no row is chosen", previous);
            }
        };
        let oids: Vec<Oid> = p
            .columns
            .iter()
            .filter_map(|c| Oid::parse(&c.oid))
            .map(|o| o.child(&index))
            .collect();
        let got = match common::get_present(session.as_ref(), &oids).await {
            Ok(g) => g,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let mut channels = Vec::new();
        let mut read = 0;
        let mut missing = Vec::new();
        for (c, oid) in p.columns.iter().zip(&oids) {
            match got.get(oid).and_then(number_of) {
                Some(v) => {
                    read += 1;
                    channels.push(ChannelValue::new(c.key.as_str(), v * c.scale));
                }
                None => {
                    missing.push(c.key.as_str());
                    channels.push(ChannelValue::unknown(c.key.as_str()));
                }
            }
        }
        channels.push(ChannelValue::new("columns_read", f64::from(read)));
        if read == 0 {
            return PollOutput::failed(
                FailureKind::Protocol,
                format!(
                    "row {} has no numeric value in any chosen column",
                    index
                        .iter()
                        .map(u32::to_string)
                        .collect::<Vec<_>>()
                        .join(".")
                ),
                previous,
            );
        }
        let message = if missing.is_empty() {
            format!("{read} column(s) read")
        } else {
            format!("{read} column(s) read; no value for {}", missing.join(", "))
        };
        PollOutput::ok(channels, None, Some(message), previous)
    }
}
