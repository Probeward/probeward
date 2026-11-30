//! `snmp_printer`: a printer or multifunction device with a Printer-MIB (RFC 3805) agent:
//! its status, the level of every supply, paper, the active alerts and the page count.

use super::snmp_common::{self as common};
use crate::proto::snmp::{Oid, SnmpSession, SnmpValue, oid};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelDescriptor, ChannelValue, FailureKind, Health, MAX_DESCRIPTORS};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

fn yes() -> bool {
    true
}

/// Parameters of the `snmp_printer` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SnmpPrinterParams {
    /// UDP port of the SNMP agent.
    #[serde(default = "common::default_port")]
    pub port: u16,
    /// Report each supply (each toner, drum, waste container) as a channel of its own, named
    /// as the printer names it. Switch it off to keep only the lowest and fullest.
    #[serde(default = "yes")]
    pub supply_channels: bool,
}

pub struct SnmpPrinter;

impl KindSpec for SnmpPrinter {
    const KIND: &'static str = "snmp_printer";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Snmp;
    type Params = SnmpPrinterParams;

    fn validate(p: &SnmpPrinterParams) -> Result<(), ParamError> {
        common::validate_port(p.port)
    }
    fn identity(_: &SnmpPrinterParams) -> String {
        "snmp_printer".into()
    }
    fn build(p: SnmpPrinterParams) -> Box<dyn Sensor> {
        Box::new(PrinterSensor(p))
    }
}

struct PrinterSensor(SnmpPrinterParams);

/// `hrPrinterTable`: status and detected error state, by `hrDeviceIndex`.
fn hr_printer() -> Oid {
    oid("1.3.6.1.2.1.25.3.5.1")
}

/// The table that tells discovery a device has a printer agent. Some agents answer only the error
/// state column, so the whole table is looked at.
pub(crate) fn printer_table() -> Oid {
    hr_printer()
}

/// What `hrPrinterDetectedErrorState` says, as words, from its two octets of flags.
fn error_words(bytes: &[u8]) -> Vec<&'static str> {
    const FIRST: [&str; 8] = [
        "low paper",
        "out of paper",
        "low toner",
        "out of toner",
        "door open",
        "paper jam",
        "offline",
        "service requested",
    ];
    const SECOND: [&str; 7] = [
        "input tray missing",
        "output tray missing",
        "supply missing",
        "output nearly full",
        "output full",
        "input tray empty",
        "maintenance overdue",
    ];
    let mut out = Vec::new();
    for (i, word) in FIRST.iter().enumerate() {
        if bytes.first().is_some_and(|b| b & (0x80 >> i) != 0) {
            out.push(*word);
        }
    }
    for (i, word) in SECOND.iter().enumerate() {
        if bytes.get(1).is_some_and(|b| b & (0x80 >> i) != 0) {
            out.push(*word);
        }
    }
    out
}

/// Error flags that stop or threaten printing, as opposed to a tray running low.
fn stops_printing(words: &[&str]) -> bool {
    words.iter().any(|w| {
        matches!(
            *w,
            "out of paper" | "out of toner" | "door open" | "paper jam" | "offline"
        )
    })
}

/// A level as a percentage of the capacity. The MIB uses -1 for "other", -2 for "unknown" and
/// -3 for "some remaining", none of which is a number. A printer that cannot say how much a
/// supply holds, and reports 0 for it, may mean empty or may mean "no reading", so it is not
/// taken for 0 %: its own error flags (no toner) say it when it is.
fn percent(level: Option<i64>, capacity: Option<i64>) -> Option<f64> {
    let (level, capacity) = (level?, capacity?);
    if level < 0 || capacity <= 0 {
        return None;
    }
    Some((level as f64 / capacity as f64 * 100.0).clamp(0.0, 100.0))
}

fn chan(key: &str, v: Option<f64>) -> ChannelValue {
    match v {
        Some(v) => ChannelValue::new(key, v),
        None => ChannelValue::unknown(key),
    }
}

struct Supply {
    index: String,
    name: String,
    consumed: bool,
    pct: Option<f64>,
}

async fn supplies(session: &dyn SnmpSession) -> Result<Vec<Supply>, crate::ProtoError> {
    let b = oid("1.3.6.1.2.1.43.11.1.1");
    let rows = common::read_columns(
        session,
        &[
            b.child(&[4]),
            b.child(&[5]),
            b.child(&[6]),
            b.child(&[8]),
            b.child(&[9]),
        ],
    )
    .await?;
    Ok(rows
        .iter()
        .take(64)
        .filter_map(|r| {
            let index = r.index.last()?.to_string();
            let name = r.text(2).unwrap_or_else(|| format!("Supply {index}"));
            // The class says whether a supply is used up (3) or filled (4). Many printers leave
            // it out and give the type instead, and a waste container is one of a few types.
            let waste_type = matches!(r.int(1), Some(4 | 8 | 14 | 24 | 26));
            let consumed = match r.int(0) {
                Some(3) => true,
                Some(4) => false,
                _ => !waste_type && !name.to_lowercase().contains("waste"),
            };
            Some(Supply {
                consumed,
                pct: percent(r.int(4), r.int(3)),
                index,
                name,
            })
        })
        .collect())
}

#[async_trait]
impl Sensor for PrinterSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let session = match common::open(ctx, p.port).await {
            Ok(s) => s,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let s = session.as_ref();
        let read = async {
            let printers =
                common::read_columns(s, &[hr_printer().child(&[1]), hr_printer().child(&[2])])
                    .await?;
            let supplies = supplies(s).await?;
            let alerts = {
                let b = oid("1.3.6.1.2.1.43.18.1.1");
                common::read_columns(s, &[b.child(&[2]), b.child(&[8])]).await?
            };
            let trays = {
                let b = oid("1.3.6.1.2.1.43.8.2.1");
                common::read_columns(s, &[b.child(&[9]), b.child(&[10])]).await?
            };
            let life = common::read_columns(s, &[oid("1.3.6.1.2.1.43.10.2.1.4")]).await?;
            Ok::<_, crate::ProtoError>((printers, supplies, alerts, trays, life))
        };
        let (printers, supplies, alerts, trays, life) = match read.await {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let first = printers.iter().next();
        if first.is_none() && supplies.is_empty() && alerts.is_empty() {
            return PollOutput::failed(
                FailureKind::Protocol,
                "the device offers no Printer-MIB or HOST-RESOURCES printer objects; is it a \
                 printer, and is SNMP switched on in its network settings?",
                previous,
            );
        }
        // The device status of the first printer in HOST-RESOURCES.
        let device_status = match first.and_then(|r| r.index.first()) {
            Some(&dev) => {
                let o = oid("1.3.6.1.2.1.25.3.2.1.5").child(&[dev]);
                common::get_present(s, std::slice::from_ref(&o))
                    .await
                    .ok()
                    .and_then(|m| m.get(&o).and_then(SnmpValue::as_i64))
            }
            None => None,
        };
        let printer_status = first.and_then(|r| r.int(0));
        let flags = match first.and_then(|r| r.get(1)) {
            Some(SnmpValue::OctetString(b)) => error_words(b.as_slice()),
            _ => Vec::new(),
        };

        let (mut critical, mut warning) = (0.0, 0.0);
        let mut first_alert: Option<String> = None;
        for a in alerts.iter() {
            match a.int(0) {
                Some(3) => critical += 1.0,
                Some(4 | 5) => warning += 1.0,
                _ => continue,
            }
            if first_alert.is_none() {
                first_alert = a.text(1);
            }
        }
        let alert_count = if alerts.is_empty() { None } else { Some(()) };

        let supply_min = supplies
            .iter()
            .filter(|x| x.consumed)
            .filter_map(|x| x.pct)
            .min_by(f64::total_cmp);
        let waste_max = supplies
            .iter()
            .filter(|x| !x.consumed)
            .filter_map(|x| x.pct)
            .max_by(f64::total_cmp);
        let paper_min = trays
            .iter()
            .filter_map(|r| percent(r.int(1), r.int(0)))
            .min_by(f64::total_cmp);
        let pages = life.iter().next().and_then(|r| r.get(0)?.as_u64());

        let mut channels = vec![
            chan("device_status", device_status.map(|v| v as f64)),
            chan("printer_status", printer_status.map(|v| v as f64)),
            chan("alerts_critical", alert_count.map(|()| critical)),
            chan("alerts_warning", alert_count.map(|()| warning)),
            chan("supply_min_pct", supply_min),
            chan("waste_max_pct", waste_max),
            chan("paper_min_pct", paper_min),
            chan("pages_total", pages.map(|v| v as f64)),
        ];
        let mut descriptors: Vec<ChannelDescriptor> = Vec::new();
        if p.supply_channels {
            for x in supplies.iter().take(MAX_DESCRIPTORS.min(24)) {
                let key = format!("supply_{}", x.index);
                channels.push(chan(&key, x.pct));
                let what = if x.consumed { "level" } else { "full" };
                descriptors.push(ChannelDescriptor::new(
                    key.as_str(),
                    &format!("{} {what}", x.name),
                    "%",
                ));
            }
        }

        let mut notes: Vec<String> = flags.iter().map(|w| (*w).to_owned()).collect();
        if let Some(a) = &first_alert
            && notes.is_empty()
        {
            notes.push(a.clone());
        }
        let verdict = if device_status == Some(5) {
            Some(Health::Down)
        } else if device_status == Some(3) || critical > 0.0 || stops_printing(&flags) {
            Some(Health::Warning)
        } else {
            None
        };
        let state = match printer_status {
            Some(3) => "idle",
            Some(4) => "printing",
            Some(5) => "warming up",
            _ => match device_status {
                Some(5) => "down",
                Some(3) => "reports a warning",
                _ => "answering",
            },
        };
        let mut message = format!("printer {state}");
        if let Some(l) = supply_min {
            message.push_str(&format!(", lowest supply {l:.0}%"));
        }
        if let Some(w) = waste_max {
            message.push_str(&format!(", waste {w:.0}% full"));
        }
        if !notes.is_empty() {
            message.push_str(&format!("; {}", notes.join(", ")));
        }
        PollOutput::ok(channels, verdict, Some(message), previous).with_descriptors(descriptors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_are_percentages_only_when_they_are_numbers() {
        assert_eq!(percent(Some(50), Some(200)), Some(25.0));
        assert_eq!(percent(Some(-3), Some(100)), None);
        assert_eq!(percent(Some(10), Some(-2)), None);
        // 0 of an unknown capacity may mean empty or no reading: it is not taken for 0 %.
        assert_eq!(percent(Some(0), Some(-2)), None);
        assert_eq!(percent(Some(0), Some(100)), Some(0.0));
        assert_eq!(percent(Some(250), Some(100)), Some(100.0));
        assert_eq!(percent(None, Some(100)), None);
    }

    #[test]
    fn error_flags_are_named() {
        assert_eq!(error_words(&[0x00]), Vec::<&str>::new());
        assert_eq!(error_words(&[0x80]), ["low paper"]);
        assert_eq!(error_words(&[0x24]), ["low toner", "paper jam"]);
        assert_eq!(error_words(&[0x00, 0x04]), ["input tray empty"]);
        assert!(stops_printing(&["paper jam"]));
        assert!(!stops_printing(&["low toner", "low paper"]));
    }
}
