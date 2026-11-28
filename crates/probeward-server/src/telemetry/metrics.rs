//! Metrics: a small set of counters and histograms the code feeds as things happen, and a
//! [`Batch`] that gauges and counters read from existing figures are added to at export time.
//!
//! Every attribute value that reaches here is from a short fixed list (a sensor kind, an outcome,
//! a route template). Nothing that grows with the size of the estate is an attribute, except the
//! probe id on a few per-probe figures: probes are few.

use super::proto::{self, KeyValue};
use std::collections::HashMap;
use std::sync::Mutex;

/// Name, unit and meaning of a metric. The documented list in `docs/telemetry.md` is these.
pub struct Def {
    pub name: &'static str,
    pub unit: &'static str,
    pub description: &'static str,
}

pub const POLLS_FINISHED: Def = Def {
    name: "probeward.polls.finished",
    unit: "{poll}",
    description: "Polls finished, by sensor kind and outcome",
};
pub const POLL_DURATION: Def = Def {
    name: "probeward.poll.duration",
    unit: "s",
    description: "How long a poll took, by sensor kind",
};
pub const HTTP_DURATION: Def = Def {
    name: "http.server.request.duration",
    unit: "s",
    description: "Duration of HTTP server requests",
};
pub const NOTIFY_ATTEMPTS: Def = Def {
    name: "probeward.notifications.attempts",
    unit: "{attempt}",
    description: "Notification delivery attempts, by channel kind and outcome",
};
pub const NOTIFY_DURATION: Def = Def {
    name: "probeward.notification.attempt.duration",
    unit: "s",
    description: "How long a notification delivery attempt took, by channel kind",
};
pub const LOOP_ITERATION: Def = Def {
    name: "probeward.engine.loop.iteration.duration",
    unit: "s",
    description: "Time the engine loop spent handling one wake-up",
};

/// The metrics the code feeds, for finding a definition by name.
const FED: [&Def; 6] = [
    &POLLS_FINISHED,
    &POLL_DURATION,
    &HTTP_DURATION,
    &NOTIFY_ATTEMPTS,
    &NOTIFY_DURATION,
    &LOOP_ITERATION,
];

/// Bounds in seconds for network-bound work, from a few milliseconds to a poll timeout.
const SLOW_BOUNDS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];
/// Bounds for work that is normally well under a millisecond.
const FAST_BOUNDS: &[f64] = &[
    0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.05, 0.25, 1.0,
];

fn bounds_for(name: &str) -> &'static [f64] {
    if name == LOOP_ITERATION.name {
        FAST_BOUNDS
    } else {
        SLOW_BOUNDS
    }
}

type Attrs = Vec<(&'static str, String)>;

fn own(attrs: &[(&'static str, &str)]) -> Attrs {
    attrs.iter().map(|(k, v)| (*k, (*v).to_owned())).collect()
}

fn key_values(a: &Attrs) -> Vec<KeyValue> {
    a.iter()
        .map(|(k, v)| match (*k, v.parse::<i64>()) {
            // The one attribute the conventions give as a number.
            ("http.response.status_code", Ok(n)) => KeyValue::int(k, n),
            _ => KeyValue::string(k, v.clone()),
        })
        .collect()
}

struct Hist {
    counts: Vec<u64>,
    sum: f64,
    count: u64,
}

/// What the code feeds directly.
pub struct Instruments {
    start_nanos: u64,
    counters: Mutex<HashMap<(&'static str, Attrs), u64>>,
    histograms: Mutex<HashMap<(&'static str, Attrs), Hist>>,
}

impl Instruments {
    pub fn new(start_nanos: u64) -> Self {
        Instruments {
            start_nanos,
            counters: Mutex::new(HashMap::new()),
            histograms: Mutex::new(HashMap::new()),
        }
    }

    pub fn add(&self, d: &'static Def, attrs: &[(&'static str, &str)], n: u64) {
        if let Ok(mut m) = self.counters.lock() {
            *m.entry((d.name, own(attrs))).or_insert(0) += n;
        }
    }

    pub fn record(&self, d: &'static Def, attrs: &[(&'static str, &str)], value: f64) {
        let bounds = bounds_for(d.name);
        if let Ok(mut m) = self.histograms.lock() {
            let h = m.entry((d.name, own(attrs))).or_insert_with(|| Hist {
                counts: vec![0; bounds.len() + 1],
                sum: 0.0,
                count: 0,
            });
            let i = bounds
                .iter()
                .position(|b| value <= *b)
                .unwrap_or(bounds.len());
            h.counts[i] += 1;
            h.sum += value;
            h.count += 1;
        }
    }

    /// Everything fed so far, as cumulative metrics.
    pub fn collect(&self, batch: &mut Batch) {
        let def = |name: &str| FED.iter().find(|d| d.name == name).copied();
        if let Ok(m) = self.counters.lock() {
            for ((name, attrs), v) in m.iter() {
                if let Some(d) = def(name) {
                    batch.sum(
                        d,
                        key_values(attrs),
                        Value::Int(i64::try_from(*v).unwrap_or(i64::MAX)),
                    );
                }
            }
        }
        if let Ok(m) = self.histograms.lock() {
            for ((name, attrs), h) in m.iter() {
                let Some(d) = def(name) else {
                    continue;
                };
                batch.add(
                    d,
                    Point::Histogram(proto::HistogramDataPoint {
                        start_time_unix_nano: self.start_nanos,
                        time_unix_nano: batch.now,
                        count: h.count,
                        sum: Some(h.sum),
                        bucket_counts: h.counts.clone(),
                        explicit_bounds: bounds_for(name).to_vec(),
                        attributes: key_values(attrs),
                    }),
                );
            }
        }
    }
}

pub enum Value {
    Int(i64),
    Double(f64),
}

impl From<u64> for Value {
    fn from(v: u64) -> Self {
        Value::Int(i64::try_from(v).unwrap_or(i64::MAX))
    }
}
impl From<i64> for Value {
    fn from(v: i64) -> Self {
        Value::Int(v)
    }
}
impl From<usize> for Value {
    fn from(v: usize) -> Self {
        Value::Int(i64::try_from(v).unwrap_or(i64::MAX))
    }
}
impl From<f64> for Value {
    fn from(v: f64) -> Self {
        Value::Double(v)
    }
}

enum Kind {
    Gauge,
    Sum { monotonic: bool },
    Histogram,
}

enum Point {
    Number(proto::NumberDataPoint),
    Histogram(proto::HistogramDataPoint),
}

/// The metrics of one export, gathered from the instruments and from the process's own figures.
pub struct Batch {
    now: u64,
    start: u64,
    order: Vec<&'static str>,
    by_name: HashMap<&'static str, (Kind, &'static Def, Vec<Point>)>,
}

impl Batch {
    pub fn new(now: u64, start: u64) -> Self {
        Batch {
            now,
            start,
            order: Vec::new(),
            by_name: HashMap::new(),
        }
    }

    fn add(&mut self, d: &'static Def, point: Point) {
        let kind = match &point {
            Point::Histogram(_) => Kind::Histogram,
            Point::Number(_) => Kind::Gauge,
        };
        self.push(d, kind, point);
    }

    fn push(&mut self, d: &'static Def, kind: Kind, point: Point) {
        match self.by_name.get_mut(d.name) {
            Some((_, _, points)) => points.push(point),
            None => {
                self.order.push(d.name);
                self.by_name.insert(d.name, (kind, d, vec![point]));
            }
        }
    }

    fn number(&self, attrs: Vec<KeyValue>, v: Value, since: u64) -> Point {
        Point::Number(proto::NumberDataPoint {
            start_time_unix_nano: since,
            time_unix_nano: self.now,
            value: Some(match v {
                Value::Int(i) => proto::number_data_point::Value::AsInt(i),
                Value::Double(f) => proto::number_data_point::Value::AsDouble(f),
            }),
            attributes: attrs,
        })
    }

    /// A value that can go up and down.
    pub fn gauge(&mut self, d: &'static Def, attrs: Vec<KeyValue>, v: impl Into<Value>) {
        let p = self.number(attrs, v.into(), 0);
        self.push(d, Kind::Gauge, p);
    }

    /// A total counted from the start of the process.
    pub fn sum(&mut self, d: &'static Def, attrs: Vec<KeyValue>, v: impl Into<Value>) {
        let p = self.number(attrs, v.into(), self.start);
        self.push(d, Kind::Sum { monotonic: true }, p);
    }

    pub fn finish(mut self) -> Vec<proto::Metric> {
        let mut out = Vec::new();
        for name in std::mem::take(&mut self.order) {
            let Some((kind, d, points)) = self.by_name.remove(name) else {
                continue;
            };
            let numbers = |points: Vec<Point>| -> Vec<proto::NumberDataPoint> {
                points
                    .into_iter()
                    .filter_map(|p| match p {
                        Point::Number(n) => Some(n),
                        Point::Histogram(_) => None,
                    })
                    .collect()
            };
            let data = match kind {
                Kind::Gauge => proto::metric::Data::Gauge(proto::Gauge {
                    data_points: numbers(points),
                }),
                Kind::Sum { monotonic } => proto::metric::Data::Sum(proto::Sum {
                    data_points: numbers(points),
                    aggregation_temporality: proto::CUMULATIVE,
                    is_monotonic: monotonic,
                }),
                Kind::Histogram => proto::metric::Data::Histogram(proto::Histogram {
                    data_points: points
                        .into_iter()
                        .filter_map(|p| match p {
                            Point::Histogram(h) => Some(h),
                            Point::Number(_) => None,
                        })
                        .collect(),
                    aggregation_temporality: proto::CUMULATIVE,
                }),
            };
            out.push(proto::Metric {
                name: d.name.to_owned(),
                description: d.description.to_owned(),
                unit: d.unit.to_owned(),
                data: Some(data),
            });
        }
        out
    }
}

pub fn kv(key: &str, v: impl Into<String>) -> KeyValue {
    KeyValue::string(key, v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histograms_count_into_buckets_and_points_group_by_name() {
        let ins = Instruments::new(5);
        ins.record(&POLL_DURATION, &[("probeward.sensor.kind", "ping")], 0.004);
        ins.record(&POLL_DURATION, &[("probeward.sensor.kind", "ping")], 0.2);
        ins.record(&POLL_DURATION, &[("probeward.sensor.kind", "http")], 100.0);
        ins.add(&POLLS_FINISHED, &[("probeward.sensor.kind", "ping")], 2);
        let mut b = Batch::new(10, 5);
        ins.collect(&mut b);
        let m = b.finish();
        let hist = m
            .iter()
            .find(|m| m.name == POLL_DURATION.name)
            .expect("hist");
        let Some(proto::metric::Data::Histogram(h)) = &hist.data else {
            panic!("not a histogram");
        };
        assert_eq!(h.data_points.len(), 2);
        let ping = h
            .data_points
            .iter()
            .find(|p| p.attributes[0].key == "probeward.sensor.kind"
                && matches!(&p.attributes[0].value, Some(proto::AnyValue { value: Some(proto::any_value::Value::String(s)) }) if s == "ping"))
            .expect("ping");
        assert_eq!(ping.count, 2);
        assert_eq!(ping.bucket_counts.iter().sum::<u64>(), 2);
        assert_eq!(ping.bucket_counts.len(), ping.explicit_bounds.len() + 1);
        let sum = m
            .iter()
            .find(|m| m.name == POLLS_FINISHED.name)
            .expect("sum");
        let Some(proto::metric::Data::Sum(s)) = &sum.data else {
            panic!("not a sum");
        };
        assert!(s.is_monotonic);
        assert_eq!(s.aggregation_temporality, proto::CUMULATIVE);
    }
}
