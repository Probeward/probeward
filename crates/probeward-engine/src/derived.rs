//! The result of a derived sensor, computed from what its sources show.
//!
//! This is the pure half: it takes readings of the sources and the sensor's parameters and
//! returns a poll outcome. It reads no clock and no store. The engine builds the readings from
//! its own state (see `Engine::read_source`) and feeds the outcome through the same path as a
//! finished poll.

use probeward_model::{
    Aggregate, ChannelDescriptor, ChannelValue, CombinedSpec, DerivedSpec, Health, MissingInputs,
    PollOutcome, ProcessSpec, Rule, RuleState, SensorId, UnknownAs,
};

/// Why a source cannot be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnreadableSource {
    /// It is not in the configuration any more.
    Deleted,
    /// Paused, outside its monitoring schedule or in a window that stops polling.
    Paused,
    NeverSampled,
    Stale,
    ProbeNotReporting,
    /// Being polled afresh after a pause, a reconnect or a window.
    Waiting,
    /// A derived source with nothing to decide from.
    NoReadings,
}

impl UnreadableSource {
    /// Not known yet, as opposed to not knowable: a source that has not been sampled for the
    /// first time or is being polled again. It is left out of the rules whatever `unknown_as`
    /// says, so a restart or a new sensor cannot turn a process red while its sources report in.
    fn is_settling(self) -> bool {
        matches!(
            self,
            UnreadableSource::NeverSampled | UnreadableSource::Waiting
        )
    }

    fn describe(self) -> &'static str {
        match self {
            UnreadableSource::Deleted => "no longer exists",
            UnreadableSource::Paused => "paused",
            UnreadableSource::NeverSampled => "not sampled yet",
            UnreadableSource::Stale => "stale",
            UnreadableSource::ProbeNotReporting => "its probe is not reporting",
            UnreadableSource::Waiting => "being polled again",
            UnreadableSource::NoReadings => "has no readings itself",
        }
    }
}

/// A source as the engine reads it: its class, which is what rules count, and its channel
/// values, which are what functions combine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceState {
    Up,
    Warning,
    Down,
    Unknown(UnreadableSource),
}

impl SourceState {
    fn health(self) -> Option<Health> {
        match self {
            SourceState::Up => Some(Health::Up),
            SourceState::Warning => Some(Health::Warning),
            SourceState::Down => Some(Health::Down),
            SourceState::Unknown(_) => None,
        }
    }
}

/// One source at the moment of evaluation.
#[derive(Clone, Debug, PartialEq)]
pub struct Reading {
    pub id: SensorId,
    pub name: String,
    pub state: SourceState,
    /// The channel values of a fresh sample. Empty when the source has none that is current:
    /// a failing or silent source's last good sample is old news and is not combined.
    pub channels: Vec<ChannelValue>,
}

/// What evaluating produced.
#[derive(Clone, Debug, PartialEq)]
pub enum Evaluation {
    Outcome(PollOutcome),
    /// Nothing can be decided: no source has a state that counts.
    Undecided,
}

/// Evaluate a derived sensor. `readings` holds one entry per source, in `spec.sources()` order.
pub fn evaluate(spec: &DerivedSpec, readings: &[Reading]) -> Evaluation {
    match spec {
        DerivedSpec::Combined(c) => combined(c, readings),
        DerivedSpec::Process(p) => process(p, readings),
    }
}

fn names(readings: &[Reading], mut keep: impl FnMut(&Reading) -> bool) -> String {
    let all: Vec<&str> = readings
        .iter()
        .filter(|r| keep(r))
        .map(|r| r.name.as_str())
        .collect();
    let mut text = all.iter().take(4).copied().collect::<Vec<_>>().join(", ");
    if all.len() > 4 {
        text.push_str(&format!(" and {} more", all.len() - 4));
    }
    text
}

/// "1 down (a), 2 unreadable (b: paused, c: stale)": what is not well, for the message.
fn problems(readings: &[Reading]) -> Option<String> {
    let mut parts = Vec::new();
    for (state, label) in [
        (SourceState::Down, "down"),
        (SourceState::Warning, "warning"),
    ] {
        let n = readings.iter().filter(|r| r.state == state).count();
        if n > 0 {
            parts.push(format!(
                "{n} {label} ({})",
                names(readings, |r| r.state == state)
            ));
        }
    }
    let unreadable: Vec<String> = readings
        .iter()
        .filter_map(|r| match r.state {
            SourceState::Unknown(why) => Some(format!("{}: {}", r.name, why.describe())),
            _ => None,
        })
        .take(4)
        .collect();
    if !unreadable.is_empty() {
        let n = readings
            .iter()
            .filter(|r| matches!(r.state, SourceState::Unknown(_)))
            .count();
        parts.push(format!("{n} unreadable ({})", unreadable.join(", ")));
    }
    (!parts.is_empty()).then(|| parts.join("; "))
}

fn combined(spec: &CombinedSpec, readings: &[Reading]) -> Evaluation {
    if readings
        .iter()
        .all(|r| matches!(r.state, SourceState::Unknown(_)))
    {
        return Evaluation::Undecided;
    }
    let value_of = |sensor: SensorId, key: &probeward_model::ChannelKey| -> Option<f64> {
        readings
            .iter()
            .find(|r| r.id == sensor)?
            .channels
            .iter()
            .find(|c| &c.key == key)?
            .value
            .filter(|v| v.is_finite())
    };
    let mut channels = Vec::new();
    let mut descriptors = Vec::new();
    for c in &spec.channels {
        let inputs: Vec<Option<f64>> = c
            .inputs
            .iter()
            .map(|i| value_of(i.sensor, &i.channel))
            .collect();
        let have: Vec<f64> = inputs.iter().flatten().copied().collect();
        let complete = have.len() == inputs.len();
        let usable = complete || (spec.missing == MissingInputs::Skip && !have.is_empty());
        let value = if !usable {
            None
        } else {
            match c.function {
                Aggregate::Sum => Some(have.iter().sum::<f64>()),
                Aggregate::Average => Some(have.iter().sum::<f64>() / have.len() as f64),
                Aggregate::Min => have.iter().copied().reduce(f64::min),
                Aggregate::Max => have.iter().copied().reduce(f64::max),
                // The first minus the second, and only when both are there.
                Aggregate::Difference => match (inputs.first(), inputs.get(1)) {
                    (Some(Some(a)), Some(Some(b))) => Some(a - b),
                    _ => None,
                },
            }
            .filter(|v| v.is_finite())
        };
        channels.push(match value {
            Some(v) => ChannelValue::new(c.key.clone(), v),
            None => ChannelValue::unknown(c.key.clone()),
        });
        descriptors.push(ChannelDescriptor::new(c.key.clone(), &c.name, &c.unit));
    }
    let verdict = spec.state_from_sources.then(|| {
        readings
            .iter()
            .filter_map(|r| r.state.health())
            .max()
            .unwrap_or(Health::Up)
    });
    Evaluation::Outcome(PollOutcome::Ok {
        channels,
        verdict,
        message: problems(readings),
        descriptors: descriptors.into(),
        events: Box::default(),
    })
}

fn counts(rule: &Rule, mapped: &[SourceState]) -> bool {
    let n = mapped
        .iter()
        .filter(|s| match s {
            SourceState::Warning => rule.states.contains(&RuleState::Warning),
            SourceState::Down => rule.states.contains(&RuleState::Down),
            _ => false,
        })
        .count();
    if rule.all {
        !mapped.is_empty() && n == mapped.len()
    } else {
        usize::try_from(rule.at_least.unwrap_or(u32::MAX)).is_ok_and(|need| need > 0 && n >= need)
    }
}

fn process(spec: &ProcessSpec, readings: &[Reading]) -> Evaluation {
    // What each source counts as in the rules. An unreadable one follows `unknown_as`.
    let mapped: Vec<SourceState> = readings
        .iter()
        .filter_map(|r| match (r.state, spec.unknown_as) {
            (SourceState::Unknown(why), _) if why.is_settling() => None,
            (SourceState::Unknown(_), UnknownAs::Ignore) => None,
            (SourceState::Unknown(_), UnknownAs::Warning) => Some(SourceState::Warning),
            (SourceState::Unknown(_), UnknownAs::Down) => Some(SourceState::Down),
            (s, _) => Some(s),
        })
        .collect();
    // With nothing readable there is nothing to say, whatever an unreadable source counts as:
    // a restart or a lost probe makes every source stale at once and must not page.
    if readings
        .iter()
        .all(|r| matches!(r.state, SourceState::Unknown(_)))
        || mapped.is_empty()
    {
        return Evaluation::Undecided;
    }
    let count =
        |want: fn(&SourceState) -> bool| readings.iter().filter(|r| want(&r.state)).count() as f64;
    let channels = vec![
        ChannelValue::new("sources_up", count(|s| *s == SourceState::Up)),
        ChannelValue::new("sources_warning", count(|s| *s == SourceState::Warning)),
        ChannelValue::new("sources_down", count(|s| *s == SourceState::Down)),
        ChannelValue::new(
            "sources_unknown",
            count(|s| matches!(s, SourceState::Unknown(_))),
        ),
    ];
    let (verdict, headline) = if counts(&spec.down_when, &mapped) {
        (Health::Down, "the process is down")
    } else if counts(&spec.warning_when, &mapped) {
        (Health::Warning, "the process is in warning")
    } else {
        (Health::Up, "")
    };
    let message = match (verdict, problems(readings)) {
        (Health::Up, None) => None,
        (Health::Up, Some(p)) => Some(p),
        (_, p) => Some(match p {
            Some(p) => format!("{headline}: {p}"),
            None => headline.to_owned(),
        }),
    };
    Evaluation::Outcome(PollOutcome::Ok {
        channels,
        verdict: Some(verdict),
        message,
        descriptors: Box::default(),
        events: Box::default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use probeward_model::{CombinedChannel, InputChannel};

    fn reading(name: &str, state: SourceState, values: &[(&str, f64)]) -> Reading {
        Reading {
            id: SensorId::new(),
            name: name.into(),
            state,
            channels: values
                .iter()
                .map(|(k, v)| ChannelValue::new(*k, *v))
                .collect(),
        }
    }

    fn channel(key: &str, f: Aggregate, of: &[&Reading]) -> CombinedChannel {
        CombinedChannel {
            key: key.into(),
            name: key.into(),
            unit: "B/s".into(),
            function: f,
            inputs: of
                .iter()
                .map(|r| InputChannel {
                    sensor: r.id,
                    channel: "bps".into(),
                })
                .collect(),
        }
    }

    fn value(e: &Evaluation, key: &str) -> Option<f64> {
        match e {
            Evaluation::Outcome(PollOutcome::Ok { channels, .. }) => {
                channels.iter().find(|c| c.key.as_str() == key)?.value
            }
            _ => panic!("no outcome"),
        }
    }

    fn verdict(e: &Evaluation) -> Option<Health> {
        match e {
            Evaluation::Outcome(PollOutcome::Ok { verdict, .. }) => *verdict,
            _ => panic!("no outcome"),
        }
    }

    #[test]
    fn the_functions_combine_the_inputs() {
        let a = reading("a", SourceState::Up, &[("bps", 10.0)]);
        let b = reading("b", SourceState::Up, &[("bps", 4.0)]);
        let c = reading("c", SourceState::Up, &[("bps", 1.0)]);
        let spec = DerivedSpec::Combined(CombinedSpec {
            channels: vec![
                channel("sum", Aggregate::Sum, &[&a, &b, &c]),
                channel("avg", Aggregate::Average, &[&a, &b, &c]),
                channel("min", Aggregate::Min, &[&a, &b, &c]),
                channel("max", Aggregate::Max, &[&a, &b, &c]),
                channel("gap", Aggregate::Difference, &[&a, &b]),
            ],
            state_from_sources: true,
            missing: MissingInputs::Unknown,
        });
        let e = evaluate(&spec, &[a, b, c]);
        assert_eq!(value(&e, "sum"), Some(15.0));
        assert_eq!(value(&e, "avg"), Some(5.0));
        assert_eq!(value(&e, "min"), Some(1.0));
        assert_eq!(value(&e, "max"), Some(10.0));
        assert_eq!(value(&e, "gap"), Some(6.0));
        assert_eq!(verdict(&e), Some(Health::Up));
    }

    #[test]
    fn a_missing_input_makes_the_channel_unknown_unless_told_to_skip() {
        let a = reading("a", SourceState::Up, &[("bps", 10.0)]);
        let b = reading("b", SourceState::Unknown(UnreadableSource::Stale), &[]);
        let channels = vec![
            channel("sum", Aggregate::Sum, &[&a, &b]),
            channel("gap", Aggregate::Difference, &[&a, &b]),
        ];
        let strict = DerivedSpec::Combined(CombinedSpec {
            channels: channels.clone(),
            state_from_sources: true,
            missing: MissingInputs::Unknown,
        });
        let e = evaluate(&strict, &[a.clone(), b.clone()]);
        assert_eq!(value(&e, "sum"), None);
        let skip = DerivedSpec::Combined(CombinedSpec {
            channels,
            state_from_sources: true,
            missing: MissingInputs::Skip,
        });
        let e = evaluate(&skip, &[a, b]);
        assert_eq!(value(&e, "sum"), Some(10.0));
        assert_eq!(value(&e, "gap"), None, "a difference needs both");
    }

    #[test]
    fn the_state_is_the_worst_known_source_and_nothing_known_is_undecided() {
        let a = reading("a", SourceState::Warning, &[("bps", 1.0)]);
        let b = reading("b", SourceState::Down, &[]);
        let spec = DerivedSpec::Combined(CombinedSpec {
            channels: vec![channel("sum", Aggregate::Sum, &[&a])],
            state_from_sources: true,
            missing: MissingInputs::Unknown,
        });
        assert_eq!(
            verdict(&evaluate(&spec, &[a.clone(), b.clone()])),
            Some(Health::Down)
        );
        let own_limits_only = DerivedSpec::Combined(CombinedSpec {
            channels: vec![channel("sum", Aggregate::Sum, &[&a])],
            state_from_sources: false,
            missing: MissingInputs::Unknown,
        });
        assert_eq!(verdict(&evaluate(&own_limits_only, &[a, b])), None);
        let gone = reading("gone", SourceState::Unknown(UnreadableSource::Deleted), &[]);
        assert_eq!(evaluate(&spec, &[gone]), Evaluation::Undecided);
    }

    fn process_of(states: &[SourceState], spec: ProcessSpec) -> (Evaluation, Vec<Reading>) {
        let readings: Vec<Reading> = states
            .iter()
            .enumerate()
            .map(|(i, s)| reading(&format!("s{i}"), *s, &[]))
            .collect();
        let spec = ProcessSpec {
            sources: readings.iter().map(|r| r.id).collect(),
            ..spec
        };
        (evaluate(&DerivedSpec::Process(spec), &readings), readings)
    }

    fn rules(down: Rule, warning: Rule, unknown_as: UnknownAs) -> ProcessSpec {
        ProcessSpec {
            sources: Vec::new(),
            down_when: down,
            warning_when: warning,
            unknown_as,
        }
    }

    fn at_least(n: u32, states: &[RuleState]) -> Rule {
        Rule {
            states: states.to_vec(),
            at_least: Some(n),
            all: false,
        }
    }

    #[test]
    fn two_of_three_down_is_down_and_one_warning_is_a_warning() {
        use SourceState::*;
        let spec = || {
            rules(
                at_least(2, &[RuleState::Down]),
                at_least(1, &[RuleState::Warning]),
                UnknownAs::Warning,
            )
        };
        let (e, _) = process_of(&[Up, Down, Up], spec());
        assert_eq!(verdict(&e), Some(Health::Up), "one of three down is fine");
        let (e, _) = process_of(&[Down, Down, Up], spec());
        assert_eq!(verdict(&e), Some(Health::Down));
        assert_eq!(value(&e, "sources_down"), Some(2.0));
        assert_eq!(value(&e, "sources_up"), Some(1.0));
        let (e, _) = process_of(&[Up, Warning, Up], spec());
        assert_eq!(verdict(&e), Some(Health::Warning));
        assert_eq!(value(&e, "sources_warning"), Some(1.0));
    }

    #[test]
    fn all_means_every_source_that_counts() {
        use SourceState::*;
        let all_down = || {
            rules(
                Rule {
                    states: vec![RuleState::Down],
                    at_least: None,
                    all: true,
                },
                at_least(1, &[RuleState::Warning]),
                UnknownAs::Ignore,
            )
        };
        let (e, _) = process_of(&[Down, Down, Up], all_down());
        assert_eq!(verdict(&e), Some(Health::Up));
        let (e, _) = process_of(&[Down, Down], all_down());
        assert_eq!(verdict(&e), Some(Health::Down));
        // An ignored source is not part of "all".
        let (e, _) = process_of(&[Down, Unknown(UnreadableSource::Paused)], all_down());
        assert_eq!(verdict(&e), Some(Health::Down));
        assert_eq!(value(&e, "sources_unknown"), Some(1.0));
    }

    #[test]
    fn a_source_still_settling_is_left_out_whatever_the_setting() {
        use SourceState::*;
        let new = Unknown(UnreadableSource::NeverSampled);
        let spec = rules(
            at_least(1, &[RuleState::Down]),
            at_least(1, &[RuleState::Warning]),
            UnknownAs::Down,
        );
        let (e, _) = process_of(&[Up, new], spec);
        assert_eq!(verdict(&e), Some(Health::Up));
        assert_eq!(value(&e, "sources_unknown"), Some(1.0));
    }

    #[test]
    fn an_unreadable_source_counts_as_the_setting_says() {
        use SourceState::*;
        let stale = Unknown(UnreadableSource::Stale);
        let with = |u| {
            rules(
                at_least(2, &[RuleState::Down]),
                at_least(1, &[RuleState::Warning]),
                u,
            )
        };
        let (e, _) = process_of(&[Down, stale, Up], with(UnknownAs::Down));
        assert_eq!(verdict(&e), Some(Health::Down));
        let (e, _) = process_of(&[Down, stale, Up], with(UnknownAs::Warning));
        assert_eq!(verdict(&e), Some(Health::Warning));
        let (e, _) = process_of(&[Down, stale, Up], with(UnknownAs::Ignore));
        assert_eq!(verdict(&e), Some(Health::Up));
        for how in [UnknownAs::Ignore, UnknownAs::Warning, UnknownAs::Down] {
            let (e, _) = process_of(&[stale, stale], with(how));
            assert_eq!(e, Evaluation::Undecided, "{how:?}");
        }
    }

    #[test]
    fn the_message_names_what_is_wrong() {
        use SourceState::*;
        let (e, _) = process_of(
            &[Down, Up, Unknown(UnreadableSource::Deleted)],
            rules(
                at_least(1, &[RuleState::Down]),
                at_least(1, &[RuleState::Warning]),
                UnknownAs::Warning,
            ),
        );
        let Evaluation::Outcome(PollOutcome::Ok { message, .. }) = e else {
            panic!("no outcome")
        };
        let m = message.unwrap();
        assert!(m.contains("1 down (s0)"), "{m}");
        assert!(m.contains("s2: no longer exists"), "{m}");
    }
}
