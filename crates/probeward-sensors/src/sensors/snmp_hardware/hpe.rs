//! HPE ProLiant servers: the CPQ health MIB (`232.6`) and the array MIB (`232.3`) that the iLO
//! agent serves. Their condition objects share one scale: other, ok, degraded, failed.

use super::{Component, Level, Part, Report};
use crate::error::ProtoError;
use crate::proto::snmp::{SnmpSession, oid};
use crate::sensors::snmp_common as common;

fn condition(v: i64) -> Option<Level> {
    match v {
        2 => Some(Level::Ok),
        3 => Some(Level::Warning),
        4 => Some(Level::Critical),
        // other(1): the agent has no opinion.
        _ => None,
    }
}

/// Where a temperature sensor or fan sits, from the `locale` object.
fn locale(v: Option<i64>) -> &'static str {
    match v {
        Some(3) => "system",
        Some(4) => "system board",
        Some(5) => "I/O board",
        Some(6) => "CPU",
        Some(7) => "memory",
        Some(8) => "storage",
        Some(9) => "removable media",
        Some(10) => "power supply",
        Some(11) => "ambient",
        Some(12) => "chassis",
        Some(13) => "bridge card",
        _ => "",
    }
}

fn named(prefix: &str, place: &str, index: &str) -> String {
    if place.is_empty() {
        format!("{prefix} {index}")
    } else {
        format!("{prefix} {place} {index}")
    }
}

pub(super) async fn read(session: &dyn SnmpSession) -> Result<Report, ProtoError> {
    let mut report = Report::default();
    let health = oid("1.3.6.1.4.1.232.6");
    let array = oid("1.3.6.1.4.1.232.3");

    // The agent's own verdicts: server health, and the array controllers' as one.
    let overall = [health.child(&[1, 3, 0]), array.child(&[1, 3, 0])];
    let got = common::get_present(session, &overall).await?;
    for o in &overall {
        if let Some(level) = got.get(o).and_then(|v| v.as_i64()).and_then(condition) {
            report.overall = Some(report.overall.map_or(level, |x| x.max(level)));
        }
    }

    // Temperatures: locale, degrees Celsius, condition, hardware location.
    let t = health.child(&[2, 6, 8, 1]);
    let rows = common::read_columns(
        session,
        &[t.child(&[3]), t.child(&[4]), t.child(&[6]), t.child(&[8])],
    )
    .await?;
    for r in rows.iter() {
        let Some(level) = r.int(2).and_then(condition) else {
            continue;
        };
        let name = r
            .text(3)
            .unwrap_or_else(|| named("Temperature", locale(r.int(0)), &r.index_text()));
        // A sensor that reads nothing reports 0 or less; that is no temperature.
        let reading = r.int(1).filter(|c| *c > 0).map(|c| c as f64);
        report.push(Component::new(Part::Temperature, name, level).reading(reading));
    }

    // Fans: locale, whether present (absent 2, present 3), condition, hardware location.
    let f = health.child(&[2, 6, 7, 1]);
    let rows = common::read_columns(
        session,
        &[f.child(&[3]), f.child(&[4]), f.child(&[9]), f.child(&[11])],
    )
    .await?;
    for r in rows.iter() {
        if r.int(1) == Some(2) {
            continue;
        }
        let Some(level) = r.int(2).and_then(condition) else {
            continue;
        };
        let name = r
            .text(3)
            .unwrap_or_else(|| named("Fan", locale(r.int(0)), &r.index_text()));
        report.push(Component::new(Part::Fan, name, level));
    }

    // Power supplies: present, condition, hardware location.
    let p = health.child(&[2, 9, 3, 1]);
    let rows =
        common::read_columns(session, &[p.child(&[3]), p.child(&[4]), p.child(&[15])]).await?;
    for r in rows.iter() {
        if r.int(0) == Some(2) {
            continue;
        }
        let Some(level) = r.int(1).and_then(condition) else {
            continue;
        };
        let name = r
            .text(2)
            .unwrap_or_else(|| format!("Power supply {}", r.index_text()));
        report.push(Component::new(Part::Power, name, level));
    }

    // Array controllers, logical drives and physical drives, each by its condition.
    for (path, label, part) in [
        ([2, 2, 1, 1, 6], "Array controller", Part::Other),
        ([2, 3, 1, 1, 11], "Logical drive", Part::Disk),
        ([2, 5, 1, 1, 37], "Physical drive", Part::Disk),
    ] {
        let rows = common::read_columns(session, &[array.child(&path)]).await?;
        for r in rows.iter() {
            if let Some(level) = r.int(0).and_then(condition) {
                report.push(Component::new(
                    part,
                    format!("{label} {}", r.index_text()),
                    level,
                ));
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conditions_and_places() {
        assert_eq!(condition(2), Some(Level::Ok));
        assert_eq!(condition(3), Some(Level::Warning));
        assert_eq!(condition(4), Some(Level::Critical));
        assert_eq!(condition(1), None);
        assert_eq!(named("Fan", locale(Some(6)), "0.2"), "Fan CPU 0.2");
        assert_eq!(named("Fan", locale(Some(99)), "0.2"), "Fan 0.2");
    }
}
