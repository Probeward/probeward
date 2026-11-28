//! The second, template-driven SNMP round of a fingerprint.
//!
//! The first round reads the same few objects from every device. Templates that test further
//! objects (`snmp_get`) or build sensors from a table (`snmp_table`) need more, and asking
//! every device for everything every template might want would cost one request per template.
//! So the templates are first matched locally against what the first round found; only those
//! still undecided have their objects read, and only the templates that then match have their
//! tables walked. A device that matches no such template costs nothing more.

use super::fingerprint::{CheckResult, DiscoveryRequest, Fingerprint, TableCell};
use super::proposal::{
    Tri, condition_holds, select_templates, template_before_gets, undecided_gets,
};
use crate::proto::Clients;
use crate::proto::snmp::{Oid, SnmpSession};
use crate::sensors::snmp_common::value_text;
use crate::templates::{Expansion, MAX_TABLE_ROWS, Templates};
use std::collections::BTreeSet;
use std::net::SocketAddr;

/// Objects asked for in one request: small enough for agents that refuse large PDUs.
const GET_BATCH: usize = 16;
/// At most this many objects are read for `snmp_get` conditions, whatever the templates ask.
pub const MAX_GETS: usize = 512;
/// At most this many columns are walked for one device.
pub const MAX_COLUMNS: usize = 256;

/// Read what the templates need beyond the first round into `fp.snmp`, and record what was
/// done in `fp.checks`.
pub async fn enrich(
    clients: &Clients,
    req: &DiscoveryRequest,
    templates: &Templates,
    fp: &mut Fingerprint,
) {
    let Some(snmp) = fp.snmp.as_ref() else {
        return;
    };
    let mut gets: BTreeSet<String> = BTreeSet::new();
    let mut candidates = 0usize;
    for t in templates.device_templates() {
        if template_before_gets(t, fp) != Tri::Unknown {
            continue;
        }
        candidates += 1;
        for c in t.rules.all.iter().chain(&t.rules.any) {
            undecided_gets(c, fp, &mut gets);
        }
    }
    let needs_tables = || {
        let (primary, addons) = select_templates(templates, fp);
        primary.into_iter().chain(addons).any(|t| {
            t.sensors
                .iter()
                .any(|s| matches!(s.expand, Some(Expansion::SnmpTable(_))))
        })
    };
    if gets.is_empty() && !needs_tables() {
        return;
    }

    let Some(cred) = req
        .snmp_credentials
        .iter()
        .find(|c| c.id == snmp.credential_id)
    else {
        return;
    };
    let addr = SocketAddr::new(req.address, snmp.port);
    let session = match clients
        .snmp
        .open(addr, &cred.credential, req.check_timeout)
        .await
    {
        Ok(s) => s,
        Err(e) => {
            fp.checks.push(CheckResult::failed("snmp:templates", &e));
            return;
        }
    };

    if !gets.is_empty() {
        let wanted: Vec<Oid> = gets
            .iter()
            .filter_map(|o| Oid::parse(o))
            .take(MAX_GETS)
            .collect();
        let (found, failure) = read_objects(session.as_ref(), &wanted).await;
        let read = found.len();
        if let Some(s) = fp.snmp.as_mut() {
            s.objects.extend(found);
        }
        fp.checks.push(match failure {
            None => CheckResult::ok(
                "snmp:template-gets",
                format!(
                    "{} of {} objects present, for {candidates} candidate templates",
                    read,
                    wanted.len()
                ),
            ),
            Some(e) => CheckResult::failed("snmp:template-gets", &e),
        });
    }

    let columns = wanted_columns(templates, fp);
    if columns.is_empty() {
        return;
    }
    let mut walked = 0usize;
    let mut rows = 0usize;
    for column in &columns {
        match read_column(session.as_ref(), column).await {
            Ok(cells) => {
                walked += 1;
                rows += cells.len();
                if let Some(s) = fp.snmp.as_mut() {
                    s.columns.insert(column.to_string(), cells);
                }
            }
            Err(e) => {
                fp.checks.push(CheckResult::failed(
                    "snmp:tables",
                    &crate::error::ProtoError {
                        message: format!("walking {column}: {}", e.message),
                        ..e
                    },
                ));
                return;
            }
        }
    }
    fp.checks.push(CheckResult::ok(
        "snmp:tables",
        format!("walked {walked} columns, {rows} rows"),
    ));
}

async fn read_objects(
    session: &dyn SnmpSession,
    wanted: &[Oid],
) -> (Vec<(String, String)>, Option<crate::error::ProtoError>) {
    let mut found = Vec::new();
    for chunk in wanted.chunks(GET_BATCH) {
        match session.get(chunk).await {
            Ok(rows) => {
                for r in rows {
                    if let Some(text) = value_text(&r.value) {
                        found.push((r.oid.to_string(), text));
                    }
                }
            }
            Err(e) => return (found, Some(e)),
        }
    }
    (found, None)
}

/// The columns the selected templates' table expansions read, in a stable order.
fn wanted_columns(templates: &Templates, fp: &Fingerprint) -> Vec<Oid> {
    let (primary, addons) = select_templates(templates, fp);
    let mut out: BTreeSet<Oid> = BTreeSet::new();
    for t in primary.into_iter().chain(addons) {
        for s in &t.sensors {
            let Some(Expansion::SnmpTable(table)) = &s.expand else {
                continue;
            };
            if !s.when.iter().all(|c| condition_holds(c, fp)) {
                continue;
            }
            for o in std::iter::once(&table.value_column).chain(table.columns.values()) {
                if let Some(o) = Oid::parse(o) {
                    out.insert(o);
                }
            }
        }
    }
    out.into_iter().take(MAX_COLUMNS).collect()
}

async fn read_column(
    session: &dyn SnmpSession,
    column: &Oid,
) -> Result<Vec<TableCell>, crate::error::ProtoError> {
    let rows = session.walk(column).await?;
    let mut cells: Vec<TableCell> = rows
        .iter()
        .filter_map(|r| {
            let index = r.oid.suffix(column)?;
            if index.is_empty() {
                return None;
            }
            let value = value_text(&r.value)?;
            Some(TableCell {
                index: index
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join("."),
                value,
            })
        })
        .take(MAX_TABLE_ROWS as usize)
        .collect();
    // A definition may name an object instance rather than a column; a walk below an
    // instance is empty, so read the instance itself.
    if cells.is_empty() {
        let got = session.get(std::slice::from_ref(column)).await?;
        if let Some(value) = got.first().and_then(|r| value_text(&r.value)) {
            cells.push(TableCell {
                index: String::new(),
                value,
            });
        }
    }
    Ok(cells)
}
