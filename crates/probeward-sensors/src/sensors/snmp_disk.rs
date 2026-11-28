use super::snmp_common::{self as common, oids};
use crate::proto::snmp::{Oid, SnmpSession};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Parameters of the `snmp_disk` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SnmpDiskParams {
    /// UDP port of the SNMP agent.
    #[serde(default = "common::default_port")]
    pub port: u16,
    /// hrStorageIndex when the entry was added. Agents may renumber entries; the sensor then
    /// finds the entry again by its description.
    pub storage_index: u32,
    /// hrStorageDescr: a mount point such as `/var` or a drive such as `C:\`. This is the
    /// identity that survives renumbering.
    pub storage_descr: String,
}

pub struct SnmpDisk;

impl KindSpec for SnmpDisk {
    const KIND: &'static str = "snmp_disk";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Snmp;
    type Params = SnmpDiskParams;

    fn validate(p: &SnmpDiskParams) -> Result<(), ParamError> {
        common::validate_port(p.port)?;
        if p.storage_index == 0 {
            return Err(ParamError::field("storage_index", "must be at least 1"));
        }
        if p.storage_descr.trim().is_empty() {
            return Err(ParamError::field("storage_descr", "must not be empty"));
        }
        Ok(())
    }

    fn identity(p: &SnmpDiskParams) -> String {
        format!("snmp_disk:{}", p.storage_descr)
    }

    fn build(p: SnmpDiskParams) -> Box<dyn Sensor> {
        Box::new(DiskSensor(p))
    }
}

struct DiskSensor(SnmpDiskParams);

struct Row {
    descr: Option<String>,
    units: Option<u64>,
    size: Option<u64>,
    used: Option<u64>,
}

async fn read_row(session: &dyn SnmpSession, idx: u32) -> Result<Row, crate::ProtoError> {
    let i = [idx];
    let list = [
        oids::hr_storage_descr().child(&i),
        oids::hr_storage_units().child(&i),
        oids::hr_storage_size().child(&i),
        oids::hr_storage_used().child(&i),
    ];
    let got = common::get_present(session, &list).await?;
    Ok(Row {
        descr: got.get(&list[0]).and_then(|v| v.as_text()),
        units: got.get(&list[1]).and_then(|v| v.as_u64()),
        size: got.get(&list[2]).and_then(|v| v.as_u64()),
        used: got.get(&list[3]).and_then(|v| v.as_u64()),
    })
}

async fn find_by_descr(
    session: &dyn SnmpSession,
    descr: &str,
) -> Result<Vec<u32>, crate::ProtoError> {
    let col: Oid = oids::hr_storage_descr();
    let rows = session.walk(&col).await?;
    Ok(common::column(&rows, &col)
        .into_iter()
        .filter(|(_, v)| v.as_text().as_deref().map(str::trim) == Some(descr))
        .filter_map(|(idx, _)| idx.first().copied())
        .collect())
}

#[async_trait]
impl Sensor for DiskSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let session = match common::open(ctx, p.port).await {
            Ok(s) => s,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let mut idx = p.storage_index;
        let mut row = match read_row(session.as_ref(), idx).await {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let mut moved = false;
        if row.descr.as_deref().map(str::trim) != Some(p.storage_descr.as_str()) {
            let hits = match find_by_descr(session.as_ref(), &p.storage_descr).await {
                Ok(h) => h,
                Err(e) => return PollOutput::from_error(e, previous),
            };
            match hits.as_slice() {
                [one] => {
                    idx = *one;
                    moved = true;
                    row = match read_row(session.as_ref(), idx).await {
                        Ok(r) => r,
                        Err(e) => return PollOutput::from_error(e, previous),
                    };
                }
                [] => {
                    return PollOutput::failed(
                        FailureKind::Protocol,
                        format!(
                            "the storage entry {:?} is no longer listed by the device; it was \
                             removed or renamed, and the sensor needs review",
                            p.storage_descr
                        ),
                        previous,
                    );
                }
                _ => {
                    return PollOutput::failed(
                        FailureKind::Protocol,
                        format!(
                            "{} storage entries are now described as {:?}; the sensor cannot \
                             tell which one it monitors",
                            hits.len(),
                            p.storage_descr
                        ),
                        previous,
                    );
                }
            }
        }
        let (Some(units), Some(size), Some(used)) = (row.units, row.size, row.used) else {
            return PollOutput::failed(
                FailureKind::Protocol,
                format!(
                    "the device reports no size or usage for storage entry {:?}",
                    p.storage_descr
                ),
                previous,
            );
        };
        let (total, used) = (size as f64 * units as f64, used as f64 * units as f64);
        let used_pct = if size > 0 {
            ChannelValue::new("used_pct", (used / total * 100.0).clamp(0.0, 100.0))
        } else {
            ChannelValue::unknown("used_pct")
        };
        let message = format!(
            "{}: {:.1} GiB free of {:.1} GiB{}",
            p.storage_descr,
            (total - used).max(0.0) / (1024.0 * 1024.0 * 1024.0),
            total / (1024.0 * 1024.0 * 1024.0),
            if moved {
                format!(" (found at index {idx} now)")
            } else {
                String::new()
            }
        );
        PollOutput::ok(
            vec![
                used_pct,
                ChannelValue::new("free_bytes", (total - used).max(0.0)),
                ChannelValue::new("total_bytes", total),
            ],
            None,
            Some(message),
            previous,
        )
    }
}
