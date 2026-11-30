//! Cisco environment monitoring and entity sensors.
//!
//! CISCO-ENVMON-MIB lists voltages, temperatures, fans and power supplies with a state each.
//! CISCO-ENTITY-SENSOR-MIB, and the standard ENTITY-SENSOR-MIB it is modelled on, list
//! sensors by physical entity with a value, a scale and a precision; Cisco's adds thresholds,
//! and the sensor is in alarm when one of them is crossed. Both tables of sensors have the same
//! columns, so one reader serves both, and serves any device that has only the standard one.

use super::{Component, Level, Part, Report};
use crate::error::ProtoError;
use crate::proto::snmp::{Oid, SnmpSession, oid};
use crate::sensors::snmp_common as common;
use std::collections::BTreeMap;

/// CISCO-ENVMON-MIB state: normal, warning, critical, shutdown, notPresent, notFunctioning.
fn envmon_level(state: i64) -> Option<Level> {
    match state {
        1 => Some(Level::Ok),
        2 => Some(Level::Warning),
        3 | 4 | 6 => Some(Level::Critical),
        // Not present: the slot is empty, which is not a fault.
        _ => None,
    }
}

async fn envmon(session: &dyn SnmpSession, report: &mut Report) -> Result<(), ProtoError> {
    let base = oid("1.3.6.1.4.1.9.9.13.1");
    let col = |table: u32, c: u32| base.child(&[table, 1, c]);
    // Voltage: description, value in millivolts, state.
    let rows = common::read_columns(session, &[col(2, 2), col(2, 3), col(2, 7)]).await?;
    for r in rows.iter() {
        let Some(level) = r.int(2).and_then(envmon_level) else {
            continue;
        };
        let name = r
            .text(0)
            .unwrap_or_else(|| format!("Voltage {}", r.index_text()));
        report.push(
            Component::new(Part::Voltage, name, level)
                .reading(r.int(1).map(|mv| mv as f64 / 1000.0)),
        );
    }
    // Temperature: description, value in degrees Celsius, state.
    let rows = common::read_columns(session, &[col(3, 2), col(3, 3), col(3, 6)]).await?;
    for r in rows.iter() {
        let Some(level) = r.int(2).and_then(envmon_level) else {
            continue;
        };
        let name = r
            .text(0)
            .unwrap_or_else(|| format!("Temperature {}", r.index_text()));
        report.push(
            Component::new(Part::Temperature, name, level).reading(r.int(1).map(|t| t as f64)),
        );
    }
    for (table, part, state_col, label) in [
        (4, Part::Fan, 3, "Fan"),
        (5, Part::Power, 3, "Power supply"),
    ] {
        let rows = common::read_columns(session, &[col(table, 2), col(table, state_col)]).await?;
        for r in rows.iter() {
            let Some(level) = r.int(1).and_then(envmon_level) else {
                continue;
            };
            let name = r
                .text(0)
                .unwrap_or_else(|| format!("{label} {}", r.index_text()));
            report.push(Component::new(part, name, level));
        }
    }
    Ok(())
}

/// The power of ten that an `EntitySensorDataScale` stands for.
fn scale_exponent(scale: i64) -> Option<i32> {
    Some(match scale {
        1..=13 => (scale as i32 - 9) * 3,
        14 => 18,
        15 => 15,
        16 => 21,
        17 => 24,
        _ => return None,
    })
}

/// A sensor's value in the unit of its type: the raw value, shifted by the precision (decimal
/// places) and by the scale.
fn sensor_value(raw: i64, scale: i64, precision: i64) -> Option<f64> {
    let exp = scale_exponent(scale)? - i32::try_from(precision.clamp(-8, 9)).ok()?;
    let v = common::shift_decimal(raw, exp);
    v.is_finite().then_some(v)
}

async fn entity_names(session: &dyn SnmpSession) -> Result<BTreeMap<u32, String>, ProtoError> {
    // entPhysicalName, then entPhysicalDescr for the entities that have no name.
    let rows = common::read_columns(
        session,
        &[
            oid("1.3.6.1.2.1.47.1.1.1.1.7"),
            oid("1.3.6.1.2.1.47.1.1.1.1.2"),
        ],
    )
    .await?;
    Ok(rows
        .iter()
        .filter_map(|r| {
            let id = *r.index.first()?;
            Some((id, r.text(0).or_else(|| r.text(1))?))
        })
        .collect())
}

/// Cisco's threshold table: the worst level among the thresholds an entity is beyond. A
/// threshold is crossed when its evaluation is true.
async fn thresholds(session: &dyn SnmpSession) -> Result<BTreeMap<u32, Level>, ProtoError> {
    let base = oid("1.3.6.1.4.1.9.9.91.1.2.1.1");
    let rows = common::read_columns(session, &[base.child(&[2]), base.child(&[5])]).await?;
    let mut out: BTreeMap<u32, Level> = BTreeMap::new();
    for r in rows.iter() {
        if r.int(1) != Some(1) {
            continue;
        }
        let Some(&entity) = r.index.first() else {
            continue;
        };
        // other(1), minor(10), major(20), critical(30)
        let level = match r.int(0) {
            Some(20 | 30) => Level::Critical,
            _ => Level::Warning,
        };
        let e = out.entry(entity).or_insert(Level::Ok);
        *e = (*e).max(level);
    }
    Ok(out)
}

async fn entity_sensors(
    session: &dyn SnmpSession,
    entry: Oid,
    cisco_thresholds: bool,
    report: &mut Report,
) -> Result<bool, ProtoError> {
    let cols: Vec<Oid> = (1..=5).map(|c| entry.child(&[c])).collect();
    let rows = common::read_columns(session, &cols).await?;
    if rows.is_empty() {
        return Ok(false);
    }
    let names = entity_names(session).await.unwrap_or_default();
    let crossed = if cisco_thresholds {
        thresholds(session).await.unwrap_or_default()
    } else {
        BTreeMap::new()
    };
    for r in rows.iter() {
        let Some(&id) = r.index.first() else {
            continue;
        };
        let part = match r.int(0) {
            Some(8) => Part::Temperature,
            Some(10) => Part::Fan,
            Some(3 | 4) => Part::Voltage,
            _ => continue,
        };
        // ok(1), unavailable(2), nonoperational(3). An unavailable sensor has nothing to say.
        let mut level = match r.int(4) {
            Some(1) => Level::Ok,
            Some(3) => Level::Critical,
            _ => continue,
        };
        if let Some(c) = crossed.get(&id) {
            level = level.max(*c);
        }
        let reading = r
            .int(3)
            .zip(r.int(1))
            .and_then(|(raw, scale)| sensor_value(raw, scale, r.int(2).unwrap_or(0)));
        let name = names
            .get(&id)
            .cloned()
            .unwrap_or_else(|| format!("Sensor {id}"));
        report.push(Component::new(part, name, level).reading(reading));
    }
    Ok(true)
}

/// Read the device. With `cisco`, the Cisco objects first; the standard sensor table is the
/// fallback, and the only source when `cisco` is false.
pub(super) async fn read(session: &dyn SnmpSession, cisco: bool) -> Result<Report, ProtoError> {
    let mut report = Report::default();
    if cisco {
        envmon(session, &mut report).await?;
        entity_sensors(
            session,
            oid("1.3.6.1.4.1.9.9.91.1.1.1.1"),
            true,
            &mut report,
        )
        .await?;
    }
    if !cisco || report.is_empty() {
        entity_sensors(session, oid("1.3.6.1.2.1.99.1.1.1"), false, &mut report).await?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_shifted_by_scale_and_precision() {
        // 4350 with two decimal places, in units: 43.50
        assert_eq!(sensor_value(4350, 9, 2), Some(43.5));
        // 12000 millivolts
        assert_eq!(sensor_value(12000, 8, 0), Some(12.0));
        // 3 kilo-units
        assert_eq!(sensor_value(3, 10, 0), Some(3000.0));
        assert_eq!(sensor_value(1, 99, 0), None);
    }

    #[test]
    fn envmon_states() {
        assert_eq!(envmon_level(1), Some(Level::Ok));
        assert_eq!(envmon_level(2), Some(Level::Warning));
        assert_eq!(envmon_level(4), Some(Level::Critical));
        assert_eq!(envmon_level(5), None);
        assert_eq!(envmon_level(6), Some(Level::Critical));
    }
}
