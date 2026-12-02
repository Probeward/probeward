//! Helpers and OIDs shared by the SNMP sensors and by discovery.

use crate::error::ProtoError;
use crate::proto::snmp::{Oid, SnmpSession, SnmpValue, SnmpVarbind, oid};
use crate::sensor::PollContext;
use probeward_model::Credential;
use std::collections::BTreeMap;

pub(crate) fn default_port() -> u16 {
    161
}

pub(crate) fn validate_port(port: u16) -> Result<(), crate::registry::ParamError> {
    if port == 0 {
        return Err(crate::registry::ParamError::field(
            "port",
            "must be between 1 and 65535",
        ));
    }
    Ok(())
}

/// Open a session with the SNMP credential the server resolved for this sensor.
pub(crate) async fn open(ctx: &PollContext, port: u16) -> Result<Box<dyn SnmpSession>, ProtoError> {
    match &ctx.credential {
        Some(c @ (Credential::SnmpV2c { .. } | Credential::SnmpV3 { .. })) => {
            ctx.clients
                .snmp
                .open(ctx.socket(port), c, crate::sensor::step_timeout(ctx))
                .await
        }
        Some(other) => Err(ProtoError::config(format!(
            "this sensor needs an SNMP credential but the one assigned is {}",
            other.kind()
        ))),
        None => Err(ProtoError::config(
            "this sensor needs an SNMP credential and none is assigned to it or inherited",
        )),
    }
}

/// GET several OIDs and keep only the ones that exist.
pub(crate) async fn get_present(
    session: &dyn SnmpSession,
    oids: &[Oid],
) -> Result<BTreeMap<Oid, SnmpValue>, ProtoError> {
    let rows = session.get(oids).await?;
    Ok(rows
        .into_iter()
        .filter(|r| !r.value.is_missing() && r.value != SnmpValue::Null)
        .map(|r| (r.oid, r.value))
        .collect())
}

/// One table column from a walk: row index (the OID arcs after the column OID) to value.
/// Rows whose value is an exception are dropped.
pub(crate) fn column<'a>(
    rows: &'a [SnmpVarbind],
    column: &Oid,
) -> BTreeMap<Vec<u32>, &'a SnmpValue> {
    rows.iter()
        .filter(|r| !r.value.is_missing())
        .filter_map(|r| r.oid.suffix(column).map(|s| (s.to_vec(), &r.value)))
        .collect()
}

/// The rows of a table, read column by column: the row index (the arcs after the column) to
/// the cell of each requested column. A cell the device does not have is `None`.
pub(crate) struct Rows {
    rows: BTreeMap<Vec<u32>, Vec<Option<SnmpValue>>>,
}

/// Rows kept per table, so that a broken device cannot make a sensor hold more.
const MAX_TABLE_ROWS: usize = 4096;

impl Rows {
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
    /// The rows in index order.
    pub fn iter(&self) -> impl Iterator<Item = Row<'_>> {
        self.rows.iter().map(|(index, cells)| Row { index, cells })
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Row<'a> {
    pub index: &'a [u32],
    cells: &'a [Option<SnmpValue>],
}

impl<'a> Row<'a> {
    pub fn get(&self, column: usize) -> Option<&'a SnmpValue> {
        self.cells.get(column).and_then(Option::as_ref)
    }
    pub fn int(&self, column: usize) -> Option<i64> {
        self.get(column).and_then(int_value)
    }
    /// Text with control characters removed and at most 120 characters, or `None` when the
    /// cell is missing or blank.
    pub fn text(&self, column: usize) -> Option<String> {
        self.get(column)
            .and_then(value_text)
            .map(|t| t.chars().take(120).collect::<String>().trim().to_owned())
            .filter(|t| !t.is_empty())
    }
    /// The row index as dotted text, for names such as `Fan 1.3`.
    pub fn index_text(&self) -> String {
        self.index
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(".")
    }
}

/// Walk each column and join the cells by row index. A column the device does not have gives
/// `None` cells, not an error; a transport error is one.
pub(crate) async fn read_columns(
    session: &dyn SnmpSession,
    columns: &[Oid],
) -> Result<Rows, ProtoError> {
    let mut rows: BTreeMap<Vec<u32>, Vec<Option<SnmpValue>>> = BTreeMap::new();
    for (i, col) in columns.iter().enumerate() {
        for vb in session.walk(col).await? {
            if vb.value.is_missing() || vb.value == SnmpValue::Null {
                continue;
            }
            let Some(index) = vb.oid.suffix(col) else {
                continue;
            };
            if index.is_empty() {
                continue;
            }
            if !rows.contains_key(index) && rows.len() >= MAX_TABLE_ROWS {
                continue;
            }
            rows.entry(index.to_vec())
                .or_insert_with(|| vec![None; columns.len()])[i] = Some(vb.value);
        }
    }
    Ok(Rows { rows })
}

/// An integer from a value that is one, or from text that is only a number: some agents (and some
/// recordings of them) answer numbers as strings.
pub(crate) fn int_value(v: &SnmpValue) -> Option<i64> {
    v.as_i64().or_else(|| match v {
        SnmpValue::OctetString(b) => std::str::from_utf8(b).ok()?.trim().parse().ok(),
        _ => None,
    })
}

/// `raw` times ten to the power `exp`, computed so that a negative power divides: 415 shifted by -1
/// is 41.5, not 41.5 plus the error of multiplying by 0.1.
pub(crate) fn shift_decimal(raw: i64, exp: i32) -> f64 {
    if exp >= 0 {
        raw as f64 * 10f64.powi(exp)
    } else {
        raw as f64 / 10f64.powi(-exp)
    }
}

/// A value as text, the way discovery compares and stores it: numbers in decimal, object
/// identifiers with a leading dot, text with control characters removed. `None` for the
/// "not here" exceptions and null.
pub fn value_text(v: &SnmpValue) -> Option<String> {
    Some(match v {
        SnmpValue::Integer(i) => i.to_string(),
        SnmpValue::Counter32(c) | SnmpValue::Gauge32(c) | SnmpValue::TimeTicks(c) => c.to_string(),
        SnmpValue::Counter64(c) => c.to_string(),
        SnmpValue::OctetString(b) | SnmpValue::Opaque(b) => String::from_utf8_lossy(b)
            .chars()
            .filter(|c| !c.is_control() || *c == ' ')
            .take(256)
            .collect(),
        SnmpValue::ObjectId(o) => format!(".{o}"),
        SnmpValue::IpAddress(a) => std::net::Ipv4Addr::from(*a).to_string(),
        SnmpValue::Null
        | SnmpValue::NoSuchObject
        | SnmpValue::NoSuchInstance
        | SnmpValue::EndOfMibView => return None,
    })
}

pub(crate) mod oids {
    use super::*;
    pub fn sys_descr() -> Oid {
        oid("1.3.6.1.2.1.1.1.0")
    }
    pub fn sys_object_id() -> Oid {
        oid("1.3.6.1.2.1.1.2.0")
    }
    pub fn sys_uptime() -> Oid {
        oid("1.3.6.1.2.1.1.3.0")
    }
    pub fn sys_name() -> Oid {
        oid("1.3.6.1.2.1.1.5.0")
    }
    pub fn hr_system_uptime() -> Oid {
        oid("1.3.6.1.2.1.25.1.1.0")
    }
    pub fn snmp_engine_time() -> Oid {
        oid("1.3.6.1.6.3.10.2.1.3.0")
    }
    pub fn hr_processor_load() -> Oid {
        oid("1.3.6.1.2.1.25.3.3.1.2")
    }
    pub fn ss_cpu_idle() -> Oid {
        oid("1.3.6.1.4.1.2021.11.11.0")
    }
    pub fn hr_storage_type() -> Oid {
        oid("1.3.6.1.2.1.25.2.3.1.2")
    }
    pub fn hr_storage_descr() -> Oid {
        oid("1.3.6.1.2.1.25.2.3.1.3")
    }
    pub fn hr_storage_units() -> Oid {
        oid("1.3.6.1.2.1.25.2.3.1.4")
    }
    pub fn hr_storage_size() -> Oid {
        oid("1.3.6.1.2.1.25.2.3.1.5")
    }
    pub fn hr_storage_used() -> Oid {
        oid("1.3.6.1.2.1.25.2.3.1.6")
    }
    pub fn hr_storage_ram() -> Oid {
        oid("1.3.6.1.2.1.25.2.1.2")
    }
    pub fn mem_total_real() -> Oid {
        oid("1.3.6.1.4.1.2021.4.5.0")
    }
    pub fn mem_avail_real() -> Oid {
        oid("1.3.6.1.4.1.2021.4.6.0")
    }
    pub fn mem_buffer() -> Oid {
        oid("1.3.6.1.4.1.2021.4.14.0")
    }
    pub fn mem_cached() -> Oid {
        oid("1.3.6.1.4.1.2021.4.15.0")
    }
    pub fn if_descr() -> Oid {
        oid("1.3.6.1.2.1.2.2.1.2")
    }
    pub fn if_type() -> Oid {
        oid("1.3.6.1.2.1.2.2.1.3")
    }
    pub fn if_admin_status() -> Oid {
        oid("1.3.6.1.2.1.2.2.1.7")
    }
    pub fn if_oper_status() -> Oid {
        oid("1.3.6.1.2.1.2.2.1.8")
    }
    pub fn if_last_change() -> Oid {
        oid("1.3.6.1.2.1.2.2.1.9")
    }
    pub fn if_in_octets() -> Oid {
        oid("1.3.6.1.2.1.2.2.1.10")
    }
    pub fn if_in_discards() -> Oid {
        oid("1.3.6.1.2.1.2.2.1.13")
    }
    pub fn if_in_errors() -> Oid {
        oid("1.3.6.1.2.1.2.2.1.14")
    }
    pub fn if_out_octets() -> Oid {
        oid("1.3.6.1.2.1.2.2.1.16")
    }
    pub fn if_out_discards() -> Oid {
        oid("1.3.6.1.2.1.2.2.1.19")
    }
    pub fn if_out_errors() -> Oid {
        oid("1.3.6.1.2.1.2.2.1.20")
    }
    pub fn if_name() -> Oid {
        oid("1.3.6.1.2.1.31.1.1.1.1")
    }
    pub fn if_hc_in_octets() -> Oid {
        oid("1.3.6.1.2.1.31.1.1.1.6")
    }
    pub fn if_hc_out_octets() -> Oid {
        oid("1.3.6.1.2.1.31.1.1.1.10")
    }
}
