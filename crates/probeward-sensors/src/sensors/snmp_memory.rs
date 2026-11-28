use super::snmp_common::{self as common, oids};
use crate::proto::snmp::SnmpSession;
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Parameters of the `snmp_memory` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SnmpMemoryParams {
    /// UDP port of the SNMP agent.
    #[serde(default = "common::default_port")]
    pub port: u16,
}

pub struct SnmpMemory;

impl KindSpec for SnmpMemory {
    const KIND: &'static str = "snmp_memory";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Snmp;
    type Params = SnmpMemoryParams;

    fn validate(p: &SnmpMemoryParams) -> Result<(), ParamError> {
        common::validate_port(p.port)
    }
    fn identity(_: &SnmpMemoryParams) -> String {
        "snmp_memory".into()
    }
    fn build(p: SnmpMemoryParams) -> Box<dyn Sensor> {
        Box::new(MemorySensor(p))
    }
}

struct MemorySensor(SnmpMemoryParams);

struct Memory {
    used_bytes: f64,
    total_bytes: f64,
    how: &'static str,
}

#[async_trait]
impl Sensor for MemorySensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let session = match common::open(ctx, self.0.port).await {
            Ok(s) => s,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        // The UCD memory group first, although the Host Resources table is the standard
        // one: an agent builds hrStorage by calling statfs on every mounted filesystem, and
        // a single stalled network or FUSE mount then blocks the agent, and with it every
        // other request, for as long as the stall lasts. UCD reads /proc/meminfo only. The
        // standard table is the fallback for devices that do not offer UCD.
        let mem = match from_ucd(session.as_ref()).await {
            Ok(Some(m)) => Some(m),
            Ok(None) => match from_host_resources(session.as_ref()).await {
                Ok(m) => m,
                Err(e) => return PollOutput::from_error(e, previous),
            },
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let Some(m) = mem.filter(|m| m.total_bytes > 0.0) else {
            return PollOutput::failed(
                FailureKind::Protocol,
                "the device reports no usable physical memory (neither an hrStorageRam row nor the UCD memory group)",
                previous,
            );
        };
        let used_pct = (m.used_bytes / m.total_bytes * 100.0).clamp(0.0, 100.0);
        PollOutput::ok(
            vec![
                ChannelValue::new("used_pct", used_pct),
                ChannelValue::new("used_bytes", m.used_bytes),
                ChannelValue::new("total_bytes", m.total_bytes),
            ],
            None,
            Some(format!("{used_pct:.0}% used ({})", m.how)),
            previous,
        )
    }
}

/// hrStorageTable. The RAM row's "used" includes page cache on Linux agents, so when the
/// agent also lists "Available memory" we use that, and otherwise subtract the buffer and
/// cache rows.
async fn from_host_resources(
    session: &dyn SnmpSession,
) -> Result<Option<Memory>, crate::ProtoError> {
    let types = session.walk(&oids::hr_storage_type()).await?;
    let types = common::column(&types, &oids::hr_storage_type());
    let Some(ram) = types
        .iter()
        .find(|(_, v)| v.as_oid() == Some(&oids::hr_storage_ram()))
        .map(|(idx, _)| idx.clone())
    else {
        return Ok(None);
    };
    let descrs = session.walk(&oids::hr_storage_descr()).await?;
    let descrs = common::column(&descrs, &oids::hr_storage_descr());
    let find_row = |name: &str| {
        descrs
            .iter()
            .find(|(_, v)| v.as_text().is_some_and(|t| t.eq_ignore_ascii_case(name)))
            .map(|(idx, _)| idx.clone())
    };
    let available = find_row("Available memory");
    let buffers = find_row("Memory buffers");
    let cached = find_row("Cached memory");

    let mut wanted = Vec::new();
    for idx in [
        Some(&ram),
        available.as_ref(),
        buffers.as_ref(),
        cached.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        wanted.push(oids::hr_storage_units().child(idx));
        wanted.push(oids::hr_storage_size().child(idx));
        wanted.push(oids::hr_storage_used().child(idx));
    }
    let got = common::get_present(session, &wanted).await?;
    let num = |col: &crate::proto::snmp::Oid, idx: &[u32]| {
        got.get(&col.child(idx)).and_then(|v| v.as_u64())
    };
    let (Some(unit), Some(size), Some(used)) = (
        num(&oids::hr_storage_units(), &ram),
        num(&oids::hr_storage_size(), &ram),
        num(&oids::hr_storage_used(), &ram),
    ) else {
        return Ok(None);
    };
    let bytes = |col: &crate::proto::snmp::Oid, idx: &Option<Vec<u32>>| -> Option<f64> {
        let idx = idx.as_ref()?;
        Some(num(col, idx)? as f64 * num(&oids::hr_storage_units(), idx)? as f64)
    };
    let total = size as f64 * unit as f64;
    let (used_bytes, how) = if let Some(avail) = bytes(&oids::hr_storage_size(), &available) {
        (
            (total - avail).max(0.0),
            "hrStorage, total minus available memory",
        )
    } else {
        let cache = bytes(&oids::hr_storage_used(), &buffers).unwrap_or(0.0)
            + bytes(&oids::hr_storage_used(), &cached).unwrap_or(0.0);
        (
            (used as f64 * unit as f64 - cache).max(0.0),
            if buffers.is_some() || cached.is_some() {
                "hrStorage, buffers and cache excluded"
            } else {
                "hrStorage"
            },
        )
    };
    Ok(Some(Memory {
        used_bytes,
        total_bytes: total,
        how,
    }))
}

/// UCD-SNMP memory group, values in kilobytes.
async fn from_ucd(session: &dyn SnmpSession) -> Result<Option<Memory>, crate::ProtoError> {
    let wanted = [
        oids::mem_total_real(),
        oids::mem_avail_real(),
        oids::mem_buffer(),
        oids::mem_cached(),
    ];
    let got = common::get_present(session, &wanted).await?;
    let kb = |o: &crate::proto::snmp::Oid| got.get(o).and_then(|v| v.as_u64());
    let (Some(total), Some(free)) = (kb(&wanted[0]), kb(&wanted[1])) else {
        return Ok(None);
    };
    let reclaimable = kb(&wanted[2]).unwrap_or(0) + kb(&wanted[3]).unwrap_or(0);
    let used = total.saturating_sub(free).saturating_sub(reclaimable);
    Ok(Some(Memory {
        used_bytes: used as f64 * 1024.0,
        total_bytes: total as f64 * 1024.0,
        how: "UCD memory group, buffers and cache excluded",
    }))
}
