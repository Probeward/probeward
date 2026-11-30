//! The `snmp_trap` sensor: counts the SNMP traps and informs a device sent, with filters on
//! the trap's OID and on its variable bindings.
//!
//! It listens through the process's receiver (see [`crate::proto::receiver`]); the poll only
//! counts what the receiver stored for the device in the sensor's window. See
//! `docs/sensors/snmp-trap.md`.

use super::receiver_common::{
    self as common, OnMatch, Spec, compile, default_window, parse_oid, under, validate_sources,
    validate_window,
};
use crate::proto::receiver::{Body, Received, ReceiverKind, TrapMessage};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::Health;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::net::IpAddr;

/// Most trap OIDs and variable-binding filters one sensor holds.
pub const MAX_TRAP_OIDS: usize = 32;
pub const MAX_VARBIND_FILTERS: usize = 16;

/// A condition on one variable binding of the trap.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VarbindFilter {
    /// The binding's OID, or the OID it lies below: `1.3.6.1.2.1.2.2.1.8` matches the
    /// `ifOperStatus` of every interface.
    pub oid: String,
    /// A regular expression the binding's value (as text) must match. Without one, the
    /// binding only has to be present.
    #[serde(default)]
    pub pattern: Option<String>,
}

/// Parameters of the `snmp_trap` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SnmpTrapParams {
    /// How far back the poll counts, in seconds. A message counts at every poll until it is
    /// older than this, so keep it at least as long as the poll interval.
    #[serde(default = "default_window")]
    pub window_secs: u32,
    /// Count only traps whose OID is one of these, or lies below one (`1.3.6.1.6.3.1.1.5.3`
    /// is `linkDown`). Empty counts every trap.
    #[serde(default)]
    pub trap_oids: Vec<String>,
    /// Count only traps in which every one of these conditions holds.
    #[serde(default)]
    pub varbinds: Vec<VarbindFilter>,
    /// More addresses the device sends from, besides the one the sensor's device has (a router
    /// that sends from a loopback address, for example).
    #[serde(default)]
    pub extra_sources: Vec<IpAddr>,
    /// What a match does to the sensor's state besides the counts: nothing, a warning or Down,
    /// for as long as a match is in the window.
    #[serde(default)]
    pub state_on_match: OnMatch,
}

pub struct SnmpTrap;

impl KindSpec for SnmpTrap {
    const KIND: &'static str = "snmp_trap";
    // SNMPv3 traps are read with the inherited SNMPv3 credential, when there is one.
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::OptionalSnmp;
    type Params = SnmpTrapParams;

    fn validate(p: &SnmpTrapParams) -> Result<(), ParamError> {
        validate_window(p.window_secs)?;
        validate_sources(&p.extra_sources)?;
        if p.trap_oids.len() > MAX_TRAP_OIDS {
            return Err(ParamError::field(
                "trap_oids",
                format!("at most {MAX_TRAP_OIDS} OIDs"),
            ));
        }
        for o in &p.trap_oids {
            if parse_oid(o).is_none() {
                return Err(ParamError::field(
                    "trap_oids",
                    format!("`{o}` is not a dotted OID such as 1.3.6.1.6.3.1.1.5.3"),
                ));
            }
        }
        if p.varbinds.len() > MAX_VARBIND_FILTERS {
            return Err(ParamError::field(
                "varbinds",
                format!("at most {MAX_VARBIND_FILTERS} conditions"),
            ));
        }
        for v in &p.varbinds {
            if parse_oid(&v.oid).is_none() {
                return Err(ParamError::field(
                    "varbinds",
                    format!("`{}` is not a dotted OID", v.oid),
                ));
            }
            if let Some(pat) = &v.pattern {
                compile("varbinds", pat)?;
            }
        }
        Ok(())
    }

    fn identity(_: &SnmpTrapParams) -> String {
        // Nothing discovery could find twice: what a trap sensor watches is a choice.
        "snmp_trap".to_owned()
    }

    fn build(p: SnmpTrapParams) -> Box<dyn Sensor> {
        Box::new(TrapSensor::new(p))
    }
}

struct Filter {
    oid: Vec<u32>,
    pattern: Option<regex::Regex>,
}

struct TrapSensor {
    params: SnmpTrapParams,
    trap_oids: Vec<Vec<u32>>,
    filters: Vec<Filter>,
}

impl TrapSensor {
    fn new(params: SnmpTrapParams) -> Self {
        let trap_oids = params
            .trap_oids
            .iter()
            .filter_map(|o| parse_oid(o))
            .collect();
        // Validation has already compiled these; one that somehow does not matches nothing.
        let filters = params
            .varbinds
            .iter()
            .map(|v| Filter {
                oid: parse_oid(&v.oid).unwrap_or_default(),
                pattern: v
                    .pattern
                    .as_deref()
                    .and_then(|p| compile("varbinds", p).ok()),
            })
            .collect();
        TrapSensor {
            params,
            trap_oids,
            filters,
        }
    }

    fn matches(&self, m: &Received) -> bool {
        let Body::Trap(t) = &m.body else {
            return false;
        };
        if !self.trap_oids.is_empty() && !self.trap_oids.iter().any(|p| under(p, &t.trap_oid)) {
            return false;
        }
        self.filters.iter().all(|f| {
            t.varbinds.iter().any(|vb| {
                under(&f.oid, &vb.oid) && f.pattern.as_ref().is_none_or(|re| re.is_match(&vb.value))
            })
        })
    }
}

/// One line for a trap: its name or OID, then its first bindings as `last-arc=value`.
fn summary(t: &TrapMessage, from: IpAddr) -> String {
    let name = t.trap_name.as_deref().unwrap_or(&t.trap_oid);
    let kind = if t.confirmed { "inform" } else { "trap" };
    let mut s = format!("{name} {kind} (v{}) from {from}", t.version);
    let shown: Vec<String> = t
        .varbinds
        .iter()
        .take(4)
        .map(|v| {
            let label = v
                .name
                .as_deref()
                .unwrap_or_else(|| v.oid.rsplit('.').next().unwrap_or(&v.oid));
            format!("{label}={}", v.value)
        })
        .collect();
    if !shown.is_empty() {
        s.push_str(": ");
        s.push_str(&shown.join(", "));
    }
    s
}

#[async_trait]
impl Sensor for TrapSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let spec = Spec {
            kind: ReceiverKind::Trap,
            window_secs: self.params.window_secs,
            extra_sources: &self.params.extra_sources,
            on_match: self.params.state_on_match,
            noun: "trap",
        };
        common::poll(
            &spec,
            ctx,
            previous,
            &|m| self.matches(m),
            &|m| match &m.body {
                Body::Trap(t) => (
                    None::<Health>,
                    summary(t, m.source),
                    json!({ "source": m.source.to_string(), "trap": t }),
                ),
                Body::Syslog(_) => (None, String::new(), Value::Null),
            },
        )
        .await
    }
}
