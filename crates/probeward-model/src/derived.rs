//! What a derived sensor reads and how it turns the readings into a result.
//!
//! A combined sensor and a business process sensor take their result from other sensors. These
//! are the parameter objects of the two kinds, shared by the sensor registry (which validates
//! them and builds the form schema), the server (which hands them to the engine) and the engine
//! (which evaluates them). They hold identifiers and rules only: no sensor is read here.

use crate::{ChannelKey, SensorId};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The `kind` of a combined sensor.
pub const COMBINED_KIND: &str = "combined";
/// The `kind` of a business process sensor.
pub const BUSINESS_PROCESS_KIND: &str = "business_process";

/// The most channels one combined sensor computes.
pub const MAX_COMBINED_CHANNELS: usize = 20;
/// The most input channels one computed channel reads.
pub const MAX_CHANNEL_INPUTS: usize = 50;
/// The most sources one business process reads.
pub const MAX_PROCESS_SOURCES: usize = 100;

/// A parameter that cannot be used, with the field it is in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpecError {
    pub field: String,
    pub message: String,
}

impl SpecError {
    fn new(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            message: message.into(),
        }
    }
}

/// How a computed channel combines its inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Aggregate {
    Sum,
    Average,
    Min,
    Max,
    /// The first input minus the second. Takes exactly two inputs.
    Difference,
}

/// One channel of one source sensor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InputChannel {
    /// The sensor to read.
    pub sensor: SensorId,
    /// The key of the channel on that sensor.
    pub channel: ChannelKey,
}

/// A channel the combined sensor computes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CombinedChannel {
    /// The channel's key: lower-case letters, digits and underscores. History is stored under it.
    pub key: ChannelKey,
    /// The name shown for the channel.
    pub name: String,
    /// The unit shown for the channel, such as `B/s` or `%`.
    #[serde(default)]
    pub unit: String,
    /// How the inputs are combined.
    pub function: Aggregate,
    /// The channels to combine, each of one sensor. A difference takes exactly two.
    pub inputs: Vec<InputChannel>,
}

/// What a computed channel does when one of its inputs has no value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MissingInputs {
    /// The channel has no value: a total of some of the inputs would be taken for the total.
    #[default]
    Unknown,
    /// The channel is computed from the inputs that have a value. A difference still needs both.
    Skip,
}

/// Parameters of a combined sensor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CombinedSpec {
    /// The channels to compute, each from chosen channels of other sensors.
    pub channels: Vec<CombinedChannel>,
    /// Take the sensor's own health from its sources: the worst of their states. Limits on the
    /// computed channels apply either way.
    #[serde(default = "yes")]
    pub state_from_sources: bool,
    /// What a channel does when one of its inputs has no value.
    #[serde(default)]
    pub missing: MissingInputs,
}

fn yes() -> bool {
    true
}

/// How an unreadable source counts in a business process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UnknownAs {
    /// It is left out: it is neither counted nor part of "all".
    Ignore,
    #[default]
    Warning,
    Down,
}

/// A state a rule counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleState {
    Warning,
    Down,
}

/// "At least `at_least` of the sources are in one of `states`", or "all of them".
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// The states that count. `down` alone, or `warning` and `down` for "warning or worse".
    pub states: Vec<RuleState>,
    /// How many sources must be in those states. Give this or `all`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_least: Option<u32>,
    /// Every source that counts must be in those states.
    #[serde(default, skip_serializing_if = "is_false")]
    pub all: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl Rule {
    pub fn any_of(states: &[RuleState]) -> Self {
        Rule {
            states: states.to_vec(),
            at_least: Some(1),
            all: false,
        }
    }

    fn validate(&self, field: &str, sources: usize) -> Result<(), SpecError> {
        if self.states.is_empty() {
            return Err(SpecError::new(
                format!("{field}.states"),
                "name at least one state",
            ));
        }
        match (self.at_least, self.all) {
            (Some(_), true) => Err(SpecError::new(
                field,
                "give either at_least or all, not both",
            )),
            (None, false) => Err(SpecError::new(field, "give at_least or all")),
            (Some(0), false) => Err(SpecError::new(
                format!("{field}.at_least"),
                "must be at least 1",
            )),
            (Some(n), false) if usize::try_from(n).unwrap_or(usize::MAX) > sources => {
                Err(SpecError::new(
                    format!("{field}.at_least"),
                    format!("is more than the {sources} sources"),
                ))
            }
            _ => Ok(()),
        }
    }
}

/// Parameters of a business process sensor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessSpec {
    /// The sensors the process is made of.
    pub sources: Vec<SensorId>,
    /// The process is down when this holds. Default: any source is down.
    #[serde(default = "default_down_when")]
    pub down_when: Rule,
    /// The process is in warning when this holds and it is not down. Default: any source is in
    /// warning or down.
    #[serde(default = "default_warning_when")]
    pub warning_when: Rule,
    /// How a source that cannot be read (deleted, paused, stale, its probe not reporting)
    /// counts. A source that has not been sampled yet is always left out.
    #[serde(default)]
    pub unknown_as: UnknownAs,
}

fn default_down_when() -> Rule {
    Rule::any_of(&[RuleState::Down])
}

fn default_warning_when() -> Rule {
    Rule::any_of(&[RuleState::Warning, RuleState::Down])
}

fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

impl CombinedSpec {
    pub fn validate(&self) -> Result<(), SpecError> {
        if self.channels.is_empty() {
            return Err(SpecError::new("channels", "define at least one channel"));
        }
        if self.channels.len() > MAX_COMBINED_CHANNELS {
            return Err(SpecError::new(
                "channels",
                format!("at most {MAX_COMBINED_CHANNELS} channels"),
            ));
        }
        for (i, c) in self.channels.iter().enumerate() {
            let at = |f: &str| format!("channels[{i}].{f}");
            if !valid_key(c.key.as_str()) {
                return Err(SpecError::new(
                    at("key"),
                    "use 1 to 64 lower-case letters, digits and underscores",
                ));
            }
            if self.channels[..i].iter().any(|o| o.key == c.key) {
                return Err(SpecError::new(at("key"), "is used by another channel"));
            }
            if c.name.trim().is_empty() {
                return Err(SpecError::new(at("name"), "must not be empty"));
            }
            if c.inputs.is_empty() {
                return Err(SpecError::new(at("inputs"), "choose at least one input"));
            }
            if c.inputs.len() > MAX_CHANNEL_INPUTS {
                return Err(SpecError::new(
                    at("inputs"),
                    format!("at most {MAX_CHANNEL_INPUTS} inputs"),
                ));
            }
            if c.function == Aggregate::Difference && c.inputs.len() != 2 {
                return Err(SpecError::new(
                    at("inputs"),
                    "a difference needs exactly two inputs: the first minus the second",
                ));
            }
            if c.inputs.iter().any(|x| x.channel.as_str().is_empty()) {
                return Err(SpecError::new(at("inputs"), "every input names a channel"));
            }
        }
        Ok(())
    }

    /// Every sensor read, once, in the order first met.
    pub fn sources(&self) -> Vec<SensorId> {
        let mut out = Vec::new();
        for c in &self.channels {
            for i in &c.inputs {
                if !out.contains(&i.sensor) {
                    out.push(i.sensor);
                }
            }
        }
        out
    }
}

impl ProcessSpec {
    pub fn validate(&self) -> Result<(), SpecError> {
        if self.sources.is_empty() {
            return Err(SpecError::new("sources", "choose at least one sensor"));
        }
        if self.sources.len() > MAX_PROCESS_SOURCES {
            return Err(SpecError::new(
                "sources",
                format!("at most {MAX_PROCESS_SOURCES} sources"),
            ));
        }
        for (i, s) in self.sources.iter().enumerate() {
            if self.sources[..i].contains(s) {
                return Err(SpecError::new("sources", "a sensor is chosen twice"));
            }
        }
        self.down_when.validate("down_when", self.sources.len())?;
        self.warning_when
            .validate("warning_when", self.sources.len())
    }
}

/// The two derived kinds' parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DerivedSpec {
    Combined(CombinedSpec),
    Process(ProcessSpec),
}

impl DerivedSpec {
    /// The sensors this one reads, once each.
    pub fn sources(&self) -> Vec<SensorId> {
        match self {
            DerivedSpec::Combined(c) => c.sources(),
            DerivedSpec::Process(p) => p.sources.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(sensor: SensorId, channel: &str) -> InputChannel {
        InputChannel {
            sensor,
            channel: channel.into(),
        }
    }

    fn channel(key: &str, function: Aggregate, inputs: Vec<InputChannel>) -> CombinedChannel {
        CombinedChannel {
            key: key.into(),
            name: key.into(),
            unit: String::new(),
            function,
            inputs,
        }
    }

    #[test]
    fn a_difference_takes_exactly_two_inputs_and_keys_are_unique() {
        let (a, b, c) = (SensorId::new(), SensorId::new(), SensorId::new());
        let spec = |channels| CombinedSpec {
            channels,
            state_from_sources: true,
            missing: MissingInputs::Unknown,
        };
        let ok = spec(vec![channel(
            "gap",
            Aggregate::Difference,
            vec![input(a, "x"), input(b, "x")],
        )]);
        assert!(ok.validate().is_ok());
        assert_eq!(ok.sources(), vec![a, b]);
        let three = spec(vec![channel(
            "gap",
            Aggregate::Difference,
            vec![input(a, "x"), input(b, "x"), input(c, "x")],
        )]);
        assert_eq!(three.validate().unwrap_err().field, "channels[0].inputs");
        let twice = spec(vec![
            channel("t", Aggregate::Sum, vec![input(a, "x")]),
            channel("t", Aggregate::Max, vec![input(a, "x")]),
        ]);
        assert_eq!(twice.validate().unwrap_err().field, "channels[1].key");
        let bad_key = spec(vec![channel("Total!", Aggregate::Sum, vec![input(a, "x")])]);
        assert_eq!(bad_key.validate().unwrap_err().field, "channels[0].key");
        assert_eq!(spec(vec![]).validate().unwrap_err().field, "channels");
    }

    #[test]
    fn a_rule_names_a_count_or_all_and_not_more_than_the_sources() {
        let sources = vec![SensorId::new(), SensorId::new(), SensorId::new()];
        let process = |down_when| ProcessSpec {
            sources: sources.clone(),
            down_when,
            warning_when: default_warning_when(),
            unknown_as: UnknownAs::default(),
        };
        let rule = |at_least, all| Rule {
            states: vec![RuleState::Down],
            at_least,
            all,
        };
        assert!(process(rule(Some(2), false)).validate().is_ok());
        assert!(process(rule(None, true)).validate().is_ok());
        for bad in [rule(None, false), rule(Some(2), true), rule(Some(0), false)] {
            assert!(process(bad).validate().is_err());
        }
        assert_eq!(
            process(rule(Some(4), false)).validate().unwrap_err().field,
            "down_when.at_least"
        );
        let mut twice = process(rule(Some(1), false));
        twice.sources[1] = twice.sources[0];
        assert_eq!(twice.validate().unwrap_err().field, "sources");
    }
}
