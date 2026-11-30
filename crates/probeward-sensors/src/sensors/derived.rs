//! The `combined` and `business_process` sensors: a result computed from other sensors.
//!
//! This module holds what is the same for every kind: the parameter objects (defined in the
//! model, because the engine evaluates them) and their validation. Nothing here ever runs a
//! poll, because a derived sensor is never polled: the engine reads the status and the channel
//! values of the sensors named in the parameters and computes the result (see "Derived
//! sensors" in `docs/architecture.md`, `docs/sensors/combined.md` and
//! `docs/sensors/business-process.md`).

use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{
    BUSINESS_PROCESS_KIND, COMBINED_KIND, ChannelDescriptor, CombinedSpec, FailureKind,
    ProcessSpec, SpecError,
};
use serde_json::Value;

fn refused(e: SpecError) -> ParamError {
    ParamError::field(&e.field, e.message)
}

pub struct Combined;

impl KindSpec for Combined {
    const KIND: &'static str = COMBINED_KIND;
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::None;
    const DECLARES_CHANNELS: bool = true;
    type Params = CombinedSpec;

    fn validate(p: &CombinedSpec) -> Result<(), ParamError> {
        p.validate().map_err(refused)
    }

    fn declared_channels(p: &CombinedSpec) -> Vec<ChannelDescriptor> {
        p.channels
            .iter()
            .map(|c| ChannelDescriptor::new(c.key.clone(), &c.name, &c.unit))
            .collect()
    }

    fn identity(p: &CombinedSpec) -> String {
        // Nothing here is found by discovery; the first source tells two sensors apart.
        match p.sources().first() {
            Some(s) => format!("{COMBINED_KIND}:{s}"),
            None => COMBINED_KIND.to_owned(),
        }
    }

    fn build(_: CombinedSpec) -> Box<dyn Sensor> {
        Box::new(NeverPolled)
    }
}

pub struct BusinessProcess;

impl KindSpec for BusinessProcess {
    const KIND: &'static str = BUSINESS_PROCESS_KIND;
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::None;
    type Params = ProcessSpec;

    fn validate(p: &ProcessSpec) -> Result<(), ParamError> {
        p.validate().map_err(refused)
    }

    fn identity(p: &ProcessSpec) -> String {
        match p.sources.first() {
            Some(s) => format!("{BUSINESS_PROCESS_KIND}:{s}"),
            None => BUSINESS_PROCESS_KIND.to_owned(),
        }
    }

    fn build(_: ProcessSpec) -> Box<dyn Sensor> {
        Box::new(NeverPolled)
    }
}

struct NeverPolled;

#[async_trait]
impl Sensor for NeverPolled {
    async fn poll(&self, _: &PollContext, previous: Option<Value>) -> PollOutput {
        // The engine never starts a poll of a derived sensor; this guards a runtime that does.
        PollOutput::failed(
            FailureKind::Config,
            "a derived sensor is not polled; the engine computes it from its sources",
            previous,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Registry;
    use probeward_model::SensorId;
    use serde_json::json;

    #[test]
    fn combined_parameters_are_checked_and_name_their_channels() {
        let r = Registry::new();
        let a = SensorId::new();
        let ok = json!({"channels": [{
            "key": "total", "name": "Total traffic", "unit": "bit/s", "function": "sum",
            "inputs": [{"sensor": a, "channel": "in_bps"}, {"sensor": a, "channel": "out_bps"}]
        }]});
        assert!(r.validate(COMBINED_KIND, &ok).is_ok());
        let names = r.declared_channels(COMBINED_KIND, &ok);
        assert_eq!(names.len(), 1);
        assert_eq!(
            (names[0].key.as_str(), names[0].name.as_str()),
            ("total", "Total traffic")
        );

        let no_inputs =
            json!({"channels": [{"key": "t", "name": "T", "function": "sum", "inputs": []}]});
        let e = r.validate(COMBINED_KIND, &no_inputs).unwrap_err();
        assert_eq!(e.field.as_deref(), Some("channels[0].inputs"));
        let unknown = json!({"channels": [], "nope": 1});
        assert!(r.validate(COMBINED_KIND, &unknown).is_err());
        let bad_function = json!({"channels": [{"key": "t", "name": "T", "function": "median",
            "inputs": [{"sensor": a, "channel": "x"}]}]});
        assert!(r.validate(COMBINED_KIND, &bad_function).is_err());
        let not_an_id = json!({"channels": [{"key": "t", "name": "T", "function": "sum",
            "inputs": [{"sensor": "x", "channel": "x"}]}]});
        assert!(r.validate(COMBINED_KIND, &not_an_id).is_err());
    }

    #[test]
    fn a_process_defaults_to_the_worst_source_and_refuses_a_bad_rule() {
        let r = Registry::new();
        let (a, b) = (SensorId::new(), SensorId::new());
        assert!(
            r.validate(BUSINESS_PROCESS_KIND, &json!({"sources": [a, b]}))
                .is_ok()
        );
        let rule = json!({"sources": [a, b], "down_when": {"states": ["down"], "at_least": 2}});
        assert!(r.validate(BUSINESS_PROCESS_KIND, &rule).is_ok());
        let too_many = json!({"sources": [a, b], "down_when": {"states": ["down"], "at_least": 3}});
        let e = r.validate(BUSINESS_PROCESS_KIND, &too_many).unwrap_err();
        assert_eq!(e.field.as_deref(), Some("down_when.at_least"));
        assert!(
            r.validate(BUSINESS_PROCESS_KIND, &json!({"sources": []}))
                .is_err()
        );
        assert!(r.validate(BUSINESS_PROCESS_KIND, &json!({})).is_err());
    }
}
