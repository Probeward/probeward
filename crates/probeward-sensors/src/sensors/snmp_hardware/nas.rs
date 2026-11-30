//! Storage appliances: NetApp, Synology and QNAP.

use super::{Component, Level, Part, Report};
use crate::discovery::compare::first_number;
use crate::error::ProtoError;
use crate::proto::snmp::{Oid, SnmpSession, SnmpValue, oid};
use crate::sensors::snmp_common as common;
use std::collections::BTreeMap;

/// Several scalars in one request, by OID.
async fn scalars(
    session: &dyn SnmpSession,
    oids: &[Oid],
) -> Result<BTreeMap<Oid, SnmpValue>, ProtoError> {
    common::get_present(session, oids).await
}

fn int_of(m: &BTreeMap<Oid, SnmpValue>, o: &Oid) -> Option<i64> {
    m.get(o).and_then(common::int_value)
}

// ----------------------------------------------------------------------------------- NetApp

/// NETAPP-MIB (Data ONTAP): the global status, the environment group, the NVRAM battery and the
/// failed disk count.
pub(super) async fn read_netapp(session: &dyn SnmpSession) -> Result<Report, ProtoError> {
    let misc = oid("1.3.6.1.4.1.789.1.2");
    let global = misc.child(&[2, 4, 0]);
    let over_temp = misc.child(&[4, 1, 0]);
    let failed_fans = misc.child(&[4, 2, 0]);
    let failed_psu = misc.child(&[4, 4, 0]);
    let battery = misc.child(&[5, 1, 0]);
    let disks_total = oid("1.3.6.1.4.1.789.1.6.4.1.0");
    let disks_failed = oid("1.3.6.1.4.1.789.1.6.4.7.0");
    let got = scalars(
        session,
        &[
            global.clone(),
            over_temp.clone(),
            failed_fans.clone(),
            failed_psu.clone(),
            battery.clone(),
            disks_total.clone(),
            disks_failed.clone(),
        ],
    )
    .await?;
    // other, unknown, ok, nonCritical, critical, nonRecoverable
    let mut r = Report {
        overall: match int_of(&got, &global) {
            Some(3) => Some(Level::Ok),
            Some(4) => Some(Level::Warning),
            Some(5 | 6) => Some(Level::Critical),
            _ => None,
        },
        ..Report::default()
    };
    // envOverTemperature: no(1), yes(2)
    if let Some(v) = int_of(&got, &over_temp) {
        let level = if v == 2 { Level::Critical } else { Level::Ok };
        r.push(Component::new(Part::Temperature, "Over temperature", level));
    }
    for (o, part, what) in [
        (&failed_fans, Part::Fan, "failed fans"),
        (&failed_psu, Part::Power, "failed power supplies"),
    ] {
        if let Some(n) = int_of(&got, o) {
            let level = if n > 0 { Level::Critical } else { Level::Ok };
            r.push(Component::new(part, format!("{n} {what}"), level));
        }
    }
    // nvramBatteryStatus: ok, partiallyDischarged, fullyDischarged, notPresent, nearEndOfLife,
    // atEndOfLife, unknown, overCharged, fullyCharged
    if let Some(level) = int_of(&got, &battery).and_then(|v| match v {
        1 | 9 => Some(Level::Ok),
        2 | 3 | 5 | 8 => Some(Level::Warning),
        6 => Some(Level::Critical),
        _ => None,
    }) {
        r.push(Component::new(Part::Other, "NVRAM battery", level));
    }
    if let Some(n) = int_of(&got, &disks_failed) {
        let total = int_of(&got, &disks_total).map_or(String::new(), |t| format!(" of {t}"));
        let level = if n > 0 { Level::Critical } else { Level::Ok };
        r.push(Component::new(
            Part::Disk,
            format!("{n}{total} disks failed"),
            level,
        ));
    }
    Ok(r)
}

// --------------------------------------------------------------------------------- Synology

/// Synology's disk status: normal, initialized, notInitialized, systemPartitionFailed, crashed.
fn synology_disk(v: i64) -> Option<Level> {
    match v {
        1..=3 => Some(Level::Ok),
        4 | 5 => Some(Level::Critical),
        _ => None,
    }
}

/// The disk's SMART assessment: normal, warning, critical, failing.
fn synology_health(v: i64) -> Option<Level> {
    match v {
        1 => Some(Level::Ok),
        2 => Some(Level::Warning),
        3 | 4 => Some(Level::Critical),
        _ => None,
    }
}

/// Volume and pool states. Normal is fine, so is a scheduled check. A degraded set has lost
/// its redundancy, a crashed one its data. Anything else is the set being built, repaired or
/// changed, which is worth seeing but is not yet a loss.
fn synology_raid(v: i64) -> Option<Level> {
    match v {
        1 | 8 | 13 => Some(Level::Ok),
        12 => Some(Level::Critical),
        2..=11 | 14..=40 => Some(Level::Warning),
        _ => None,
    }
}

/// SYNOLOGY-SYSTEM-MIB, -DISK-MIB and -RAID-MIB.
pub(super) async fn read_synology(session: &dyn SnmpSession) -> Result<Report, ProtoError> {
    let sys = oid("1.3.6.1.4.1.6574.1");
    let status = sys.child(&[1, 0]);
    let temp = sys.child(&[2, 0]);
    let power = sys.child(&[3, 0]);
    let sys_fan = sys.child(&[4, 1, 0]);
    let cpu_fan = sys.child(&[4, 2, 0]);
    let got = scalars(
        session,
        &[
            status.clone(),
            temp.clone(),
            power.clone(),
            sys_fan.clone(),
            cpu_fan.clone(),
        ],
    )
    .await?;
    let mut r = Report::default();
    // normal(1), failed(2)
    let ok_or_failed = |v: i64| match v {
        1 => Some(Level::Ok),
        2 => Some(Level::Critical),
        _ => None,
    };
    if let Some(l) = int_of(&got, &status).and_then(ok_or_failed) {
        r.overall = Some(l);
    }
    if let Some(t) = int_of(&got, &temp) {
        r.push(Component::new(Part::Temperature, "System", Level::Ok).reading(Some(t as f64)));
    }
    for (o, part, name) in [
        (&power, Part::Power, "Power supply"),
        (&sys_fan, Part::Fan, "System fan"),
        (&cpu_fan, Part::Fan, "CPU fan"),
    ] {
        if let Some(l) = int_of(&got, o).and_then(ok_or_failed) {
            r.push(Component::new(part, name, l));
        }
    }
    let d = oid("1.3.6.1.4.1.6574.2.1.1");
    let rows = common::read_columns(
        session,
        &[d.child(&[2]), d.child(&[5]), d.child(&[6]), d.child(&[13])],
    )
    .await?;
    for row in rows.iter() {
        let level = [
            row.int(1).and_then(synology_disk),
            row.int(3).and_then(synology_health),
        ]
        .into_iter()
        .flatten()
        .max();
        let Some(level) = level else {
            continue;
        };
        let name = row
            .text(0)
            .unwrap_or_else(|| format!("Disk {}", row.index_text()));
        let temp = row.int(2).filter(|t| *t > 0).map(|t| t as f64);
        r.push(Component::new(Part::Disk, name, level).reading(temp));
    }
    let v = oid("1.3.6.1.4.1.6574.3.1.1");
    let rows = common::read_columns(session, &[v.child(&[2]), v.child(&[3])]).await?;
    for row in rows.iter() {
        if let Some(level) = row.int(1).and_then(synology_raid) {
            let name = row
                .text(0)
                .unwrap_or_else(|| format!("Volume {}", row.index_text()));
            r.push(Component::new(Part::Disk, name, level));
        }
    }
    Ok(r)
}

// -------------------------------------------------------------------------------------- QNAP

fn qnap_ok_or_fail(v: i64) -> Option<Level> {
    match v {
        0 => Some(Level::Ok),
        v if v < 0 => Some(Level::Critical),
        _ => None,
    }
}

/// The SMART state a QNAP disk table gives as a number: good, warning, abnormal, error.
fn qnap_smart(v: i64) -> Option<Level> {
    match v {
        0 => Some(Level::Ok),
        1 => Some(Level::Warning),
        2 | -1 => Some(Level::Critical),
        _ => None,
    }
}

/// The older disk table gives the SMART state as text such as `GOOD`.
fn qnap_smart_text(t: &str) -> Level {
    let t = t.to_lowercase();
    if ["abnormal", "error", "fail", "bad"]
        .iter()
        .any(|w| t.contains(w))
    {
        Level::Critical
    } else if t.contains("warn") {
        Level::Warning
    } else {
        Level::Ok
    }
}

/// NAS-MIB: the current objects (`24681.1.4`) first, then the older ones (`24681.1.2`) for
/// the parts the current ones did not give.
pub(super) async fn read_qnap(session: &dyn SnmpSession) -> Result<Report, ProtoError> {
    let mut r = Report::default();
    let cur = oid("1.3.6.1.4.1.24681.1.4.1.1.1.1");

    // Enclosure temperatures: the system temperature of each enclosure.
    let e = cur.child(&[1, 2, 1]);
    let rows = common::read_columns(session, &[e.child(&[6]), e.child(&[7])]).await?;
    for row in rows.iter() {
        if let Some(t) = row.int(1).filter(|t| *t > 0) {
            let name = row
                .text(0)
                .unwrap_or_else(|| format!("Enclosure {}", row.index_text()));
            r.push(Component::new(Part::Temperature, name, Level::Ok).reading(Some(t as f64)));
        }
    }
    let cpu_temp = cur.child(&[4, 2, 0]);
    let got = scalars(session, std::slice::from_ref(&cpu_temp)).await?;
    if let Some(t) = int_of(&got, &cpu_temp).filter(|t| *t > 0) {
        r.push(Component::new(Part::Temperature, "CPU", Level::Ok).reading(Some(t as f64)));
    }

    // Fans (status, speed in rpm) and power supplies (status, temperature).
    let f = cur.child(&[2, 2, 1]);
    let rows = common::read_columns(session, &[f.child(&[4]), f.child(&[5])]).await?;
    for row in rows.iter() {
        if let Some(l) = row.int(0).and_then(qnap_ok_or_fail) {
            r.push(
                Component::new(Part::Fan, format!("Fan {}", row.index_text()), l)
                    .reading(row.int(1).map(|v| v as f64)),
            );
        }
    }
    let p = cur.child(&[3, 2, 1]);
    let rows = common::read_columns(session, &[p.child(&[4])]).await?;
    for row in rows.iter() {
        if let Some(l) = row.int(0).and_then(qnap_ok_or_fail) {
            r.push(Component::new(
                Part::Power,
                format!("Power supply {}", row.index_text()),
                l,
            ));
        }
    }

    // Disks: model, SMART state, temperature.
    let d = cur.child(&[5, 2, 1]);
    let rows = common::read_columns(
        session,
        &[d.child(&[8]), d.child(&[5]), d.child(&[6]), d.child(&[4])],
    )
    .await?;
    for row in rows.iter() {
        if let Some(l) = row.int(1).and_then(qnap_smart) {
            let name = row.text(3).or_else(|| row.text(0)).map_or_else(
                || format!("Disk {}", row.index_text()),
                |m| format!("Disk {} ({m})", row.index_text()),
            );
            r.push(
                Component::new(Part::Disk, name, l)
                    .reading(row.int(2).filter(|t| *t > 0).map(|t| t as f64)),
            );
        }
    }

    // The older objects, for what the current ones lacked.
    let old = oid("1.3.6.1.4.1.24681.1.2");
    let has = |r: &Report, part: Part| r.components.iter().any(|c| c.part == part);
    if !has(&r, Part::Temperature) {
        let sys_t = old.child(&[6, 0]);
        let cpu_t = old.child(&[5, 0]);
        let got = scalars(session, &[sys_t.clone(), cpu_t.clone()]).await?;
        for (o, name) in [(&sys_t, "System"), (&cpu_t, "CPU")] {
            let t = got
                .get(o)
                .and_then(common::value_text)
                .and_then(|s| first_number(&s));
            if let Some(t) = t {
                r.push(Component::new(Part::Temperature, name, Level::Ok).reading(Some(t)));
            }
        }
    }
    if !has(&r, Part::Disk) {
        let h = old.child(&[11, 1]);
        let rows = common::read_columns(
            session,
            &[h.child(&[2]), h.child(&[3]), h.child(&[4]), h.child(&[7])],
        )
        .await?;
        for row in rows.iter() {
            // ready(0); noDisk(-5) is an empty bay.
            let status = match row.int(2) {
                Some(0) => Level::Ok,
                Some(-5) | None => continue,
                Some(_) => Level::Critical,
            };
            let smart = row.text(3).map_or(Level::Ok, |t| qnap_smart_text(&t));
            let name = row
                .text(0)
                .unwrap_or_else(|| format!("Disk {}", row.index_text()));
            let temp = row
                .text(1)
                .and_then(|t| first_number(&t))
                .filter(|t| *t > 0.0);
            r.push(Component::new(Part::Disk, name, status.max(smart)).reading(temp));
        }
    }
    if !has(&r, Part::Fan) {
        let fan = old.child(&[15, 1]);
        let rows = common::read_columns(session, &[fan.child(&[2]), fan.child(&[3])]).await?;
        for row in rows.iter() {
            let rpm = row.text(1).and_then(|t| first_number(&t));
            let name = row
                .text(0)
                .unwrap_or_else(|| format!("Fan {}", row.index_text()));
            // The old table has no status: a fan reading 0 rpm has stopped.
            let level = match rpm {
                Some(v) if v <= 0.0 => Level::Critical,
                Some(_) => Level::Ok,
                None => continue,
            };
            r.push(Component::new(Part::Fan, name, level).reading(rpm));
        }
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synology_states() {
        assert_eq!(synology_raid(1), Some(Level::Ok));
        assert_eq!(synology_raid(11), Some(Level::Warning));
        assert_eq!(synology_raid(12), Some(Level::Critical));
        assert_eq!(synology_raid(2), Some(Level::Warning));
        assert_eq!(synology_raid(13), Some(Level::Ok));
        assert_eq!(synology_disk(5), Some(Level::Critical));
        assert_eq!(synology_health(2), Some(Level::Warning));
    }

    #[test]
    fn qnap_states() {
        assert_eq!(qnap_ok_or_fail(0), Some(Level::Ok));
        assert_eq!(qnap_ok_or_fail(-1), Some(Level::Critical));
        assert_eq!(qnap_smart(2), Some(Level::Critical));
        assert_eq!(qnap_smart_text("GOOD"), Level::Ok);
        assert_eq!(qnap_smart_text("Warning"), Level::Warning);
        assert_eq!(qnap_smart_text("ABNORMAL"), Level::Critical);
    }
}
