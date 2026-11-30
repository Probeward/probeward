//! Dell PowerEdge servers: the iDRAC MIB (`674.10892.5`), and the OpenManage Server
//! Administrator MIB (`674.10892.1`) that older servers and agents on the host serve with the
//! same table layout for the chassis parts.

use super::{Component, Level, Part, Report};
use crate::error::ProtoError;
use crate::proto::snmp::{Oid, SnmpSession, oid};
use crate::sensors::snmp_common as common;

/// `ObjectStatusEnum`: other, unknown, ok, nonCritical, critical, nonRecoverable.
fn object_level(v: i64) -> Option<Level> {
    match v {
        3 => Some(Level::Ok),
        4 => Some(Level::Warning),
        5 | 6 => Some(Level::Critical),
        _ => None,
    }
}

/// The status of a probe: ok, then the non-critical, critical and non-recoverable states for
/// readings above and below the thresholds, and failed.
fn probe_level(v: i64) -> Option<Level> {
    match v {
        3 => Some(Level::Ok),
        4 | 7 => Some(Level::Warning),
        5 | 6 | 8 | 9 | 10 => Some(Level::Critical),
        _ => None,
    }
}

/// Probe and power supply tables share their layout: chassis and index, then the status in
/// column 5, the reading in column 6 and the location name in column 8.
async fn chassis_part(
    session: &dyn SnmpSession,
    table: Oid,
    part: Part,
    label: &str,
    report: &mut Report,
) -> Result<(), ProtoError> {
    let cols: Vec<Oid> = [5, 6, 8].iter().map(|c| table.child(&[1, *c])).collect();
    let rows = common::read_columns(session, &cols).await?;
    for r in rows.iter() {
        let level = r.int(0).and_then(|v| {
            if part == Part::Power {
                object_level(v)
            } else {
                probe_level(v)
            }
        });
        let Some(level) = level else {
            continue;
        };
        let name = r
            .text(2)
            .unwrap_or_else(|| format!("{label} {}", r.index_text()));
        let reading = r.int(1).map(|v| match part {
            // Tenths of a degree, and millivolts.
            Part::Temperature => v as f64 / 10.0,
            Part::Voltage => v as f64 / 1000.0,
            _ => v as f64,
        });
        let reading = if part == Part::Power { None } else { reading };
        report.push(Component::new(part, name, level).reading(reading));
    }
    Ok(())
}

async fn disks(session: &dyn SnmpSession, report: &mut Report) -> Result<(), ProtoError> {
    let base = oid("1.3.6.1.4.1.674.10892.5.5.1.20");
    // Physical disks: name and component status.
    let phys = base.child(&[130, 4, 1]);
    let rows = common::read_columns(session, &[phys.child(&[2]), phys.child(&[24])]).await?;
    for r in rows.iter() {
        if let Some(level) = r.int(1).and_then(object_level) {
            let name = r
                .text(0)
                .unwrap_or_else(|| format!("Disk {}", r.index_text()));
            report.push(Component::new(Part::Disk, name, level));
        }
    }
    // Virtual disks: name and component status.
    let virt = base.child(&[140, 1, 1]);
    let rows = common::read_columns(session, &[virt.child(&[2]), virt.child(&[20])]).await?;
    for r in rows.iter() {
        if let Some(level) = r.int(1).and_then(object_level) {
            let name = r
                .text(0)
                .unwrap_or_else(|| format!("Virtual disk {}", r.index_text()));
            report.push(Component::new(Part::Disk, name, level));
        }
    }
    // RAID controller batteries: display name and component status.
    let bat = base.child(&[130, 15, 1]);
    let rows = common::read_columns(session, &[bat.child(&[21]), bat.child(&[6])]).await?;
    for r in rows.iter() {
        if let Some(level) = r.int(1).and_then(object_level) {
            let name = r
                .text(0)
                .unwrap_or_else(|| format!("Battery {}", r.index_text()));
            report.push(Component::new(Part::Other, name, level));
        }
    }
    Ok(())
}

pub(super) async fn read(session: &dyn SnmpSession) -> Result<Report, ProtoError> {
    // iDRAC: global status, and the chassis tables one level down at `.4`.
    let mut report = Report::default();
    let idrac = oid("1.3.6.1.4.1.674.10892.5");
    let global = common::get_present(session, &[idrac.child(&[2, 1, 0])]).await?;
    if let Some(level) = global
        .values()
        .next()
        .and_then(|v| v.as_i64())
        .and_then(object_level)
    {
        report.overall = Some(level);
    }
    let chassis = idrac.child(&[4]);
    chassis_part(
        session,
        chassis.child(&[700, 20]),
        Part::Temperature,
        "Temperature",
        &mut report,
    )
    .await?;
    chassis_part(
        session,
        chassis.child(&[700, 12]),
        Part::Fan,
        "Fan",
        &mut report,
    )
    .await?;
    chassis_part(
        session,
        chassis.child(&[600, 12]),
        Part::Power,
        "Power supply",
        &mut report,
    )
    .await?;
    chassis_part(
        session,
        chassis.child(&[600, 20]),
        Part::Voltage,
        "Voltage",
        &mut report,
    )
    .await?;
    if !report.is_empty() {
        disks(session, &mut report).await?;
        return Ok(report);
    }
    // OpenManage: the same tables directly below `.1`; the global status is in a table of
    // chassis, of which the first is the server itself.
    let omsa = oid("1.3.6.1.4.1.674.10892.1");
    let global = common::get_present(session, &[omsa.child(&[200, 10, 1, 2, 1])]).await?;
    if let Some(level) = global
        .values()
        .next()
        .and_then(|v| v.as_i64())
        .and_then(object_level)
    {
        report.overall = Some(level);
    }
    chassis_part(
        session,
        omsa.child(&[700, 20]),
        Part::Temperature,
        "Temperature",
        &mut report,
    )
    .await?;
    chassis_part(
        session,
        omsa.child(&[700, 12]),
        Part::Fan,
        "Fan",
        &mut report,
    )
    .await?;
    chassis_part(
        session,
        omsa.child(&[600, 12]),
        Part::Power,
        "Power supply",
        &mut report,
    )
    .await?;
    chassis_part(
        session,
        omsa.child(&[600, 20]),
        Part::Voltage,
        "Voltage",
        &mut report,
    )
    .await?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses() {
        assert_eq!(object_level(3), Some(Level::Ok));
        assert_eq!(object_level(4), Some(Level::Warning));
        assert_eq!(object_level(6), Some(Level::Critical));
        assert_eq!(object_level(2), None);
        assert_eq!(probe_level(7), Some(Level::Warning));
        assert_eq!(probe_level(10), Some(Level::Critical));
        assert_eq!(probe_level(1), None);
    }
}
