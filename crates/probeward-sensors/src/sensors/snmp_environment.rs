//! `snmp_environment`: temperature and humidity probes of an environment monitor, a rack
//! power distribution unit, a UPS card or any device with sensors in a standard MIB.
//!
//! Every source gives probes with a name and a temperature, a humidity or both; the sensor
//! reports the lowest and highest of each, which is what a limit is set on, and one channel for
//! every probe, for the graphs.

use super::snmp_common::{self as common};
use crate::proto::snmp::{Oid, SnmpSession, oid};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelDescriptor, ChannelValue, FailureKind, MAX_DESCRIPTORS};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Where the probes are.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// Try the APC tables, then ENTITY-SENSOR-MIB, then LM-SENSORS-MIB, and use the first that
    /// has probes.
    #[default]
    Auto,
    /// APC PowerNet MIB: Environmental Monitoring Units and probes on UPS cards (`iem`, `em`,
    /// `ems`, `mem`), wireless sensors and the sensors of rack PDUs.
    Apc,
    /// The standard ENTITY-SENSOR-MIB: the sensors of type celsius and percentRH.
    Entity,
    /// The UCD LM-SENSORS-MIB of net-snmp agents: temperature sensors, in thousandths of a
    /// degree.
    LmSensors,
}

/// Parameters of the `snmp_environment` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SnmpEnvironmentParams {
    /// UDP port of the SNMP agent.
    #[serde(default = "common::default_port")]
    pub port: u16,
    /// Where to look for probes. Defaults to `auto`.
    #[serde(default)]
    pub source: Source,
    /// Only probes whose name contains this text (without regard to case). Use it to give each
    /// rack its own sensor when one device serves several.
    #[serde(default)]
    pub probe_contains: Option<String>,
}

pub struct SnmpEnvironment;

impl KindSpec for SnmpEnvironment {
    const KIND: &'static str = "snmp_environment";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Snmp;
    type Params = SnmpEnvironmentParams;

    fn validate(p: &SnmpEnvironmentParams) -> Result<(), ParamError> {
        common::validate_port(p.port)?;
        if let Some(t) = &p.probe_contains
            && (t.trim().is_empty() || t.chars().count() > 80)
        {
            return Err(ParamError::field(
                "probe_contains",
                "must be 1 to 80 characters; leave it out to read every probe",
            ));
        }
        Ok(())
    }
    fn identity(p: &SnmpEnvironmentParams) -> String {
        format!(
            "snmp_environment:{:?}:{}",
            p.source,
            p.probe_contains.as_deref().unwrap_or("")
        )
        .to_lowercase()
    }
    fn build(p: SnmpEnvironmentParams) -> Box<dyn Sensor> {
        Box::new(EnvironmentSensor(p))
    }
}

struct EnvironmentSensor(SnmpEnvironmentParams);

/// The name column of each table of environment probes in the APC MIB, which discovery looks at
/// to find out whether a device has probes at all. The standard entity sensor table is left out:
/// switches list their optics in it. So is the net-snmp sensors table: it lists the chips of a
/// host, whose temperatures are far above those of a room and would page at once.
fn probe_name_columns() -> Vec<Oid> {
    [
        "1.3.6.1.4.1.318.1.1.10.2.3.2.1.2",
        "1.3.6.1.4.1.318.1.1.10.1.3.3.1.2",
        "1.3.6.1.4.1.318.1.1.10.3.13.1.1.2",
        "1.3.6.1.4.1.318.1.1.10.4.2.3.1.3",
        "1.3.6.1.4.1.318.1.1.10.5.1.1.1.3",
        "1.3.6.1.4.1.318.1.1.26.10.2.2.1.3",
    ]
    .iter()
    .map(|s| oid(s))
    .collect()
}

#[derive(Clone, Debug, PartialEq)]
struct Probe {
    /// Where the probe is, for keys that stay put when probes are added.
    id: String,
    name: String,
    temp_c: Option<f64>,
    humidity: Option<f64>,
}

fn fahrenheit(f: f64) -> f64 {
    (f - 32.0) * 5.0 / 9.0
}

/// A temperature that is the sensor's "nothing here" value is no temperature.
fn plausible_temp(c: f64) -> Option<f64> {
    (-60.0..=250.0).contains(&c).then_some(c)
}

fn plausible_humidity(h: f64) -> Option<f64> {
    // Probes without a humidity element report 0.
    (h > 0.0 && h <= 100.0).then_some(h)
}

async fn units_scalar(session: &dyn SnmpSession, o: Oid) -> bool {
    // celsius(1), fahrenheit(2). A device that does not say is read as Celsius.
    common::get_present(session, std::slice::from_ref(&o))
        .await
        .ok()
        .and_then(|m| m.get(&o).and_then(|v| v.as_i64()))
        == Some(2)
}

/// Probes of the APC PowerNet MIB, from every table that answers.
async fn apc(session: &dyn SnmpSession) -> Result<Vec<Probe>, crate::ProtoError> {
    let mut out = Vec::new();
    let b = oid("1.3.6.1.4.1.318.1.1.10");

    // Environmental monitors of UPS cards: `iem` (integrated) and `em`. Per-probe units.
    for (table, tag) in [(vec![2, 3, 2, 1], "iem"), (vec![1, 3, 3, 1], "em")] {
        let t = b.child(&table);
        let cols: Vec<Oid> = [2, 3, 4, 5, 6].iter().map(|c| t.child(&[*c])).collect();
        for r in common::read_columns(session, &cols).await?.iter() {
            // disconnected(1), connected(2)
            if r.int(1) != Some(2) {
                continue;
            }
            let f = r.int(3) == Some(2);
            let conv = |v: i64| if f { fahrenheit(v as f64) } else { v as f64 };
            out.push(Probe {
                id: format!("{tag}{}", r.index_text()),
                name: r
                    .text(0)
                    .unwrap_or_else(|| format!("Probe {}", r.index_text())),
                temp_c: r.int(2).map(conv).and_then(plausible_temp),
                humidity: r.int(4).and_then(|h| plausible_humidity(h as f64)),
            });
        }
    }

    // Environmental Management System probes: name, temperature, humidity, comms status.
    let t = b.child(&[3, 13, 1, 1]);
    let cols: Vec<Oid> = [2, 3, 6, 10].iter().map(|c| t.child(&[*c])).collect();
    let rows = common::read_columns(session, &cols).await?;
    if !rows.is_empty() {
        let f = units_scalar(session, b.child(&[3, 12, 11, 0])).await;
        for r in rows.iter() {
            // commsEstablished(2)
            if r.int(3).is_some_and(|c| c != 2) {
                continue;
            }
            let conv = |v: i64| if f { fahrenheit(v as f64) } else { v as f64 };
            out.push(Probe {
                id: format!("ems{}", r.index_text()),
                name: r
                    .text(0)
                    .unwrap_or_else(|| format!("Probe {}", r.index_text())),
                temp_c: r.int(1).map(conv).and_then(plausible_temp),
                humidity: r.int(2).and_then(|h| plausible_humidity(h as f64)),
            });
        }
    }

    // Modular environmental monitor sensors: name, temperature, humidity, comms status, and a
    // temperature in tenths. One units object for the unit.
    let t = b.child(&[4, 2, 3, 1]);
    let cols: Vec<Oid> = [3, 5, 6, 7, 9].iter().map(|c| t.child(&[*c])).collect();
    let rows = common::read_columns(session, &cols).await?;
    if !rows.is_empty() {
        let f = units_scalar(session, b.child(&[4, 2, 1, 0])).await;
        for r in rows.iter() {
            // commsOK(2)
            if r.int(3).is_some_and(|c| c != 2) {
                continue;
            }
            let conv = |v: f64| if f { fahrenheit(v) } else { v };
            let temp = r
                .int(4)
                .map(|v| v as f64 / 10.0)
                .or_else(|| r.int(1).map(|v| v as f64))
                .map(conv)
                .and_then(plausible_temp);
            out.push(Probe {
                id: format!("mem{}", r.index_text()),
                name: r
                    .text(0)
                    .unwrap_or_else(|| format!("Sensor {}", r.index_text())),
                temp_c: temp,
                humidity: r.int(2).and_then(|h| plausible_humidity(h as f64)),
            });
        }
    }

    // Wireless sensors: name, temperature in tenths, humidity, comms status (active 1).
    let t = b.child(&[5, 1, 1, 1]);
    let cols: Vec<Oid> = [3, 5, 8, 11].iter().map(|c| t.child(&[*c])).collect();
    let rows = common::read_columns(session, &cols).await?;
    if !rows.is_empty() {
        let f = units_scalar(session, b.child(&[3, 12, 11, 0])).await;
        for r in rows.iter() {
            if r.int(3).is_some_and(|c| c != 1) {
                continue;
            }
            let conv = |v: f64| if f { fahrenheit(v) } else { v };
            out.push(Probe {
                id: format!("wl{}", r.index_text()),
                name: r
                    .text(0)
                    .unwrap_or_else(|| format!("Sensor {}", r.index_text())),
                temp_c: r
                    .int(1)
                    .map(|v| conv(v as f64 / 10.0))
                    .and_then(plausible_temp),
                humidity: r.int(2).and_then(|h| plausible_humidity(h as f64)),
            });
        }
    }

    // Rack PDU sensors: name, type (temperature only 1, with humidity 2), comms status
    // (commsOK 2), temperature in tenths of a degree Celsius, humidity.
    let t = oid("1.3.6.1.4.1.318.1.1.26.10.2.2.1");
    let cols: Vec<Oid> = [3, 5, 6, 8, 10].iter().map(|c| t.child(&[*c])).collect();
    for r in common::read_columns(session, &cols).await?.iter() {
        if r.int(2).is_some_and(|c| c != 2) || !matches!(r.int(1), Some(1 | 2) | None) {
            continue;
        }
        out.push(Probe {
            id: format!("pdu{}", r.index_text()),
            name: r
                .text(0)
                .unwrap_or_else(|| format!("Sensor {}", r.index_text())),
            temp_c: r.int(3).map(|v| v as f64 / 10.0).and_then(plausible_temp),
            humidity: if r.int(1) == Some(1) {
                None
            } else {
                r.int(4).and_then(|h| plausible_humidity(h as f64))
            },
        });
    }
    Ok(without_repeats(out))
}

/// The table a probe came from, from the start of its id (`ems1`, `mem0.2`).
fn table_of(id: &str) -> &str {
    let end = id
        .find(|c: char| !c.is_ascii_alphabetic())
        .unwrap_or(id.len());
    &id[..end]
}

/// An environment unit lists the same probes in more than one table, and names them differently
/// in each. A probe of a later table whose temperature and humidity are those of a probe of an
/// earlier table that has not been matched yet is taken to be that probe. Within one table every
/// probe stays, however alike their readings.
fn without_repeats(probes: Vec<Probe>) -> Vec<Probe> {
    let key = |p: &Probe| {
        (
            p.temp_c.map_or(i64::MIN, |t| (t * 10.0).round() as i64),
            p.humidity.map_or(i64::MIN, |h| (h * 10.0).round() as i64),
        )
    };
    let mut earlier: Vec<(String, (i64, i64))> = Vec::new();
    let mut out: Vec<Probe> = Vec::new();
    for p in probes {
        let table = table_of(&p.id).to_owned();
        let k = key(&p);
        let hit = earlier.iter().position(|(t, e)| *t != table && *e == k);
        match hit {
            Some(i) => {
                earlier.remove(i);
            }
            None => {
                earlier.push((table, k));
                out.push(p);
            }
        }
    }
    out
}

/// ENTITY-SENSOR-MIB sensors of type celsius (8) and percentRH (9), by physical entity.
async fn entity(session: &dyn SnmpSession) -> Result<Vec<Probe>, crate::ProtoError> {
    let e = oid("1.3.6.1.2.1.99.1.1.1");
    let cols: Vec<Oid> = (1..=5).map(|c| e.child(&[c])).collect();
    let rows = common::read_columns(session, &cols).await?;
    let wanted: Vec<_> = rows
        .iter()
        .filter(|r| matches!(r.int(0), Some(8 | 9)) && r.int(4) == Some(1))
        .collect();
    if wanted.is_empty() {
        return Ok(Vec::new());
    }
    let names = common::read_columns(
        session,
        &[
            oid("1.3.6.1.2.1.47.1.1.1.1.7"),
            oid("1.3.6.1.2.1.47.1.1.1.1.2"),
        ],
    )
    .await
    .map(|n| {
        n.iter()
            .filter_map(|r| Some((r.index.first().copied()?, r.text(0).or_else(|| r.text(1))?)))
            .collect::<std::collections::BTreeMap<u32, String>>()
    })
    .unwrap_or_default();
    let exponent = |scale: i64| -> Option<i32> {
        Some(match scale {
            1..=13 => (scale as i32 - 9) * 3,
            _ => return None,
        })
    };
    let mut out = Vec::new();
    for r in wanted {
        let Some(&id) = r.index.first() else {
            continue;
        };
        let value = r
            .int(3)
            .zip(exponent(r.int(1).unwrap_or(9)))
            .map(|(raw, exp)| {
                common::shift_decimal(raw, exp - r.int(2).unwrap_or(0).clamp(-8, 9) as i32)
            });
        let is_temp = r.int(0) == Some(8);
        out.push(Probe {
            id: format!("ent{id}"),
            name: names
                .get(&id)
                .cloned()
                .unwrap_or_else(|| format!("Sensor {id}")),
            temp_c: value.filter(|_| is_temp).and_then(plausible_temp),
            humidity: value.filter(|_| !is_temp).and_then(plausible_humidity),
        });
    }
    Ok(out)
}

/// LM-SENSORS-MIB temperatures: name and value in thousandths of a degree.
async fn lm_sensors(session: &dyn SnmpSession) -> Result<Vec<Probe>, crate::ProtoError> {
    let t = oid("1.3.6.1.4.1.2021.13.16.2.1");
    let rows = common::read_columns(session, &[t.child(&[2]), t.child(&[3])]).await?;
    Ok(rows
        .iter()
        .map(|r| Probe {
            id: format!("lm{}", r.index_text()),
            name: r
                .text(0)
                .unwrap_or_else(|| format!("Sensor {}", r.index_text())),
            temp_c: r.int(1).map(|m| m as f64 / 1000.0).and_then(plausible_temp),
            humidity: None,
        })
        .collect())
}

/// Whether a device has an APC probe that answers, for discovery. A table of probes is looked for
/// first, which is one answer from a device that has none; only then are the probes read, so that
/// a device whose probes are all unplugged does not get a sensor that can only fail.
pub(crate) async fn has_probes(session: &dyn SnmpSession) -> bool {
    let mut listed = false;
    for column in probe_name_columns() {
        if session.walk(&column).await.is_ok_and(|r| !r.is_empty()) {
            listed = true;
            break;
        }
    }
    if !listed {
        return false;
    }
    apc(session)
        .await
        .unwrap_or_default()
        .iter()
        .any(|p| p.temp_c.is_some() || p.humidity.is_some())
}

fn key_part(id: &str) -> String {
    id.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}

fn chan(key: &str, v: Option<f64>) -> ChannelValue {
    match v {
        Some(v) => ChannelValue::new(key, v),
        None => ChannelValue::unknown(key),
    }
}

#[async_trait]
impl Sensor for EnvironmentSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let session = match common::open(ctx, p.port).await {
            Ok(s) => s,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let s = session.as_ref();
        let found = match p.source {
            Source::Apc => apc(s).await,
            Source::Entity => entity(s).await,
            Source::LmSensors => lm_sensors(s).await,
            Source::Auto => {
                let mut probes = apc(s).await;
                if probes.as_ref().is_ok_and(Vec::is_empty) {
                    probes = entity(s).await;
                }
                if probes.as_ref().is_ok_and(Vec::is_empty) {
                    probes = lm_sensors(s).await;
                }
                probes
            }
        };
        let mut probes = match found {
            Ok(v) => v,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        probes.retain(|x| x.temp_c.is_some() || x.humidity.is_some());
        if let Some(t) = &p.probe_contains {
            let t = t.trim().to_lowercase();
            probes.retain(|x| x.name.to_lowercase().contains(&t));
        }
        if probes.is_empty() {
            let why = match &p.probe_contains {
                Some(t) => format!(" whose name contains {:?}", t.trim()),
                None => String::new(),
            };
            let source = format!("{:?}", p.source).to_lowercase();
            return PollOutput::failed(
                FailureKind::Protocol,
                format!(
                    "the device has no temperature or humidity probe{why} that answers \
                     (source: {source}); an unplugged probe is left out"
                ),
                previous,
            );
        }
        let temps: Vec<f64> = probes.iter().filter_map(|x| x.temp_c).collect();
        let hums: Vec<f64> = probes.iter().filter_map(|x| x.humidity).collect();
        let max = |v: &[f64]| v.iter().copied().max_by(f64::total_cmp);
        let min = |v: &[f64]| v.iter().copied().min_by(f64::total_cmp);
        let mut channels = vec![
            chan("temperature_max_c", max(&temps)),
            chan("temperature_min_c", min(&temps)),
            chan("humidity_max_pct", max(&hums)),
            chan("humidity_min_pct", min(&hums)),
            ChannelValue::new("probes", probes.len() as f64),
        ];
        let mut descriptors = Vec::new();
        for x in probes.iter().take(MAX_DESCRIPTORS.min(24) / 2) {
            let k = key_part(&x.id);
            if let Some(t) = x.temp_c {
                let key = format!("probe_{k}_temp_c");
                channels.push(ChannelValue::new(key.as_str(), t));
                descriptors.push(ChannelDescriptor::new(
                    key.as_str(),
                    &format!("{} temperature", x.name),
                    "°C",
                ));
            }
            if let Some(h) = x.humidity {
                let key = format!("probe_{k}_humidity_pct");
                channels.push(ChannelValue::new(key.as_str(), h));
                descriptors.push(ChannelDescriptor::new(
                    key.as_str(),
                    &format!("{} humidity", x.name),
                    "%",
                ));
            }
        }
        let range = |v: &[f64], unit: &str| match (min(v), max(v)) {
            (Some(lo), Some(hi)) if (hi - lo).abs() < 0.05 => format!("{hi:.1} {unit}"),
            (Some(lo), Some(hi)) => format!("{lo:.1} to {hi:.1} {unit}"),
            _ => String::new(),
        };
        let mut parts = vec![format!(
            "{} probe{}",
            probes.len(),
            if probes.len() == 1 { "" } else { "s" }
        )];
        if !temps.is_empty() {
            parts.push(range(&temps, "°C"));
        }
        if !hums.is_empty() {
            parts.push(format!("humidity {}", range(&hums, "%")));
        }
        PollOutput::ok(channels, None, Some(parts.join(", ")), previous)
            .with_descriptors(descriptors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversions_and_plausibility() {
        assert!((fahrenheit(212.0) - 100.0).abs() < 1e-9);
        assert_eq!(plausible_temp(-500.0), None);
        assert_eq!(plausible_temp(23.5), Some(23.5));
        assert_eq!(plausible_humidity(0.0), None);
        assert_eq!(plausible_humidity(45.0), Some(45.0));
        assert_eq!(key_part("ems1.2"), "ems1_2");
    }
}
