//! `snmp_hardware`: the health of the hardware of a network device, a server or a storage
//! appliance, read from the vendor's own SNMP objects.
//!
//! One kind serves every vendor. The vendor modules ([`cisco`], [`dell`], [`hpe`], [`nas`]) read
//! what their device offers and say what they found as a [`Report`]: the device's own verdict,
//! if it has one, and the parts it lists, each with a [`Level`]. What the sensor makes of a
//! report is the same for all of them: the worst level is the status, and the parts are counted
//! by kind, so a template, a limit or a message does not depend on the vendor.

mod cisco;
mod dell;
mod hpe;
mod nas;

use super::snmp_common as common;
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Whose objects to read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Vendor {
    /// Cisco: CISCO-ENVMON-MIB and CISCO-ENTITY-SENSOR-MIB, as far as the device offers them.
    Cisco,
    /// Dell PowerEdge servers: the iDRAC MIB, and the older OpenManage one.
    Dell,
    /// HPE ProLiant servers: the CPQ health and array MIBs of the iLO agent.
    Hpe,
    /// NetApp (Data ONTAP): the miscellaneous, environment and disk groups of NETAPP-MIB.
    Netapp,
    /// Synology DiskStation: the SYNOLOGY system, disk and RAID MIBs.
    Synology,
    /// QNAP NAS: the NAS MIB, the current objects and the older ones.
    Qnap,
    /// Any device with the standard ENTITY-SENSOR-MIB: temperatures, fans and voltages as the
    /// device reports them, without the vendor's own verdict.
    Entity,
}

impl Vendor {
    fn label(self) -> &'static str {
        match self {
            Vendor::Cisco => "Cisco",
            Vendor::Dell => "Dell",
            Vendor::Hpe => "HPE",
            Vendor::Netapp => "NetApp",
            Vendor::Synology => "Synology",
            Vendor::Qnap => "QNAP",
            Vendor::Entity => "ENTITY-SENSOR-MIB",
        }
    }
}

/// Parameters of the `snmp_hardware` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SnmpHardwareParams {
    /// UDP port of the SNMP agent.
    #[serde(default = "common::default_port")]
    pub port: u16,
    /// Whose objects to read.
    pub vendor: Vendor,
}

pub struct SnmpHardware;

impl KindSpec for SnmpHardware {
    const KIND: &'static str = "snmp_hardware";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Snmp;
    type Params = SnmpHardwareParams;

    fn validate(p: &SnmpHardwareParams) -> Result<(), ParamError> {
        common::validate_port(p.port)
    }
    fn identity(p: &SnmpHardwareParams) -> String {
        format!("snmp_hardware:{:?}", p.vendor).to_lowercase()
    }
    fn build(p: SnmpHardwareParams) -> Box<dyn Sensor> {
        Box::new(HardwareSensor(p))
    }
}

/// How bad a part is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Level {
    Ok = 1,
    Warning = 2,
    Critical = 3,
}

impl Level {
    fn word(self) -> &'static str {
        match self {
            Level::Ok => "ok",
            Level::Warning => "warning",
            Level::Critical => "critical",
        }
    }
}

/// What a part is, which decides the channel it is counted in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Part {
    /// Reading in degrees Celsius.
    Temperature,
    /// Reading in revolutions per minute.
    Fan,
    Power,
    /// Reading in volts.
    Voltage,
    /// A physical disk, or a RAID set or volume. Reading, when there is one, is the disk's
    /// temperature in degrees Celsius.
    Disk,
    /// Controllers, batteries, the chassis and the like.
    Other,
}

#[derive(Clone, Debug)]
pub(crate) struct Component {
    pub part: Part,
    pub name: String,
    pub level: Level,
    pub reading: Option<f64>,
}

impl Component {
    pub fn new(part: Part, name: impl Into<String>, level: Level) -> Self {
        Component {
            part,
            name: name.into(),
            level,
            reading: None,
        }
    }
    pub fn reading(mut self, value: Option<f64>) -> Self {
        self.reading = value.filter(|v| v.is_finite());
        self
    }
}

/// What a vendor module found on one device.
#[derive(Default)]
pub(crate) struct Report {
    /// The device's own verdict about itself, when it gives one.
    pub overall: Option<Level>,
    pub components: Vec<Component>,
}

impl Report {
    /// True when the device offered something to report.
    pub fn is_empty(&self) -> bool {
        self.overall.is_none() && self.components.is_empty()
    }
    pub fn push(&mut self, c: Component) {
        // A device with thousands of sensors is a device with something wrong in its table.
        if self.components.len() < 1000 {
            self.components.push(c);
        }
    }
}

struct HardwareSensor(SnmpHardwareParams);

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The channels, verdict and message for a report.
fn summarise(report: &Report) -> (Vec<ChannelValue>, Option<Health>, String) {
    let comps = &report.components;
    let worst = comps
        .iter()
        .map(|c| c.level)
        .chain(report.overall)
        .max()
        .unwrap_or(Level::Ok);
    let of = |part: Part| comps.iter().filter(move |c| c.part == part);
    let problems = |part: Part| -> Option<f64> {
        let n = of(part).count();
        (n > 0).then(|| of(part).filter(|c| c.level > Level::Ok).count() as f64)
    };
    let hottest = |part: Part| of(part).filter_map(|c| c.reading).max_by(f64::total_cmp);
    let opt = |key: &str, v: Option<f64>| match v {
        Some(v) => ChannelValue::new(key, v),
        None => ChannelValue::unknown(key),
    };
    let channels = vec![
        ChannelValue::new("status", f64::from(worst as u8)),
        opt("temperature_max_c", hottest(Part::Temperature)),
        opt("disk_temperature_max_c", hottest(Part::Disk)),
        opt("fan_problems", problems(Part::Fan)),
        opt("power_problems", problems(Part::Power)),
        opt("voltage_problems", problems(Part::Voltage)),
        opt("disk_problems", problems(Part::Disk)),
        opt("other_problems", problems(Part::Other)),
    ];
    let verdict = match worst {
        Level::Ok => None,
        Level::Warning => Some(Health::Warning),
        Level::Critical => Some(Health::Down),
    };
    let message = if worst == Level::Ok {
        let mut bits = Vec::new();
        for (part, one, many) in [
            (Part::Fan, "fan", "fans"),
            (Part::Power, "power supply", "power supplies"),
            (Part::Temperature, "temperature probe", "temperature probes"),
            (Part::Voltage, "voltage probe", "voltage probes"),
            (Part::Disk, "disk or volume", "disks and volumes"),
            (Part::Other, "other part", "other parts"),
        ] {
            let n = of(part).count();
            if n > 0 {
                bits.push(plural(n, one, many));
            }
        }
        let mut m = if bits.is_empty() {
            "no problem reported".to_owned()
        } else {
            format!("all well: {}", bits.join(", "))
        };
        if let Some(t) = hottest(Part::Temperature) {
            m.push_str(&format!(", hottest {t:.0} °C"));
        }
        m
    } else {
        let bad: Vec<&Component> = comps.iter().filter(|c| c.level > Level::Ok).collect();
        let mut listed: Vec<String> = bad
            .iter()
            .take(4)
            .map(|c| format!("{} ({})", c.name, c.level.word()))
            .collect();
        if bad.len() > 4 {
            listed.push(format!("and {} more", bad.len() - 4));
        }
        if listed.is_empty() {
            format!("the device reports its own status as {}", worst.word())
        } else {
            let mut m = format!("{}: {}", worst.word(), listed.join(", "));
            if report.overall.is_some_and(|o| o > Level::Ok) {
                m.push_str(&format!("; the device reports {}", worst.word()));
            }
            m
        }
    };
    (channels, verdict, message)
}

#[async_trait]
impl Sensor for HardwareSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let session = match common::open(ctx, p.port).await {
            Ok(s) => s,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let s = session.as_ref();
        let read = match p.vendor {
            Vendor::Cisco => cisco::read(s, true).await,
            Vendor::Entity => cisco::read(s, false).await,
            Vendor::Dell => dell::read(s).await,
            Vendor::Hpe => hpe::read(s).await,
            Vendor::Netapp => nas::read_netapp(s).await,
            Vendor::Synology => nas::read_synology(s).await,
            Vendor::Qnap => nas::read_qnap(s).await,
        };
        let report = match read {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        if report.is_empty() {
            return PollOutput::failed(
                FailureKind::Protocol,
                format!(
                    "the device offers none of the {} hardware objects; is the vendor the right one \
                     and is SNMP switched on for the hardware agent?",
                    p.vendor.label()
                ),
                previous,
            );
        }
        let (channels, verdict, message) = summarise(&report);
        PollOutput::ok(channels, verdict, Some(message), previous)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rep(parts: &[(Part, &str, Level, Option<f64>)]) -> Report {
        let mut r = Report::default();
        for (p, n, l, v) in parts {
            r.push(Component::new(*p, *n, *l).reading(*v));
        }
        r
    }

    #[test]
    fn the_worst_part_is_the_status_and_the_parts_are_counted_by_kind() {
        let r = rep(&[
            (Part::Fan, "Fan 1", Level::Ok, Some(4200.0)),
            (Part::Fan, "Fan 2", Level::Critical, Some(0.0)),
            (Part::Temperature, "Inlet", Level::Ok, Some(24.0)),
            (Part::Temperature, "CPU", Level::Warning, Some(81.0)),
            (Part::Disk, "Disk 1", Level::Ok, Some(33.0)),
        ]);
        let (ch, verdict, message) = summarise(&r);
        let get = |k: &str| {
            ch.iter()
                .find(|c| c.key.as_str() == k)
                .and_then(|c| c.value)
        };
        assert_eq!(get("status"), Some(3.0));
        assert_eq!(get("temperature_max_c"), Some(81.0));
        assert_eq!(get("disk_temperature_max_c"), Some(33.0));
        assert_eq!(get("fan_problems"), Some(1.0));
        assert_eq!(
            get("power_problems"),
            None,
            "no power supplies listed: unknown, not zero"
        );
        assert_eq!(verdict, Some(Health::Down));
        assert!(
            message.starts_with("critical: Fan 2 (critical), CPU (warning)"),
            "{message}"
        );
    }

    #[test]
    fn a_device_verdict_counts_even_when_no_part_is_bad() {
        let mut r = rep(&[(Part::Fan, "Fan 1", Level::Ok, None)]);
        r.overall = Some(Level::Warning);
        let (ch, verdict, message) = summarise(&r);
        assert_eq!(verdict, Some(Health::Warning));
        assert_eq!(ch[0].value, Some(2.0));
        assert!(
            message.contains("device reports its own status as warning"),
            "{message}"
        );
    }

    #[test]
    fn a_healthy_device_says_what_it_has() {
        let r = rep(&[
            (Part::Fan, "Fan 1", Level::Ok, None),
            (Part::Power, "PSU 1", Level::Ok, None),
            (Part::Power, "PSU 2", Level::Ok, None),
            (Part::Temperature, "Inlet", Level::Ok, Some(23.6)),
        ]);
        let (_, verdict, message) = summarise(&r);
        assert_eq!(verdict, None);
        assert_eq!(
            message,
            "all well: 1 fan, 2 power supplies, 1 temperature probe, hottest 24 °C"
        );
    }
}
