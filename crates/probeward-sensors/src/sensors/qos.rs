use crate::proto::qos::{DEFAULT_PORT, HEADER_LEN, MAX_PACKET, QosReply, QosRequest, QosResult};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, mean_abs_diff, ms, step_timeout};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

fn default_port() -> u16 {
    DEFAULT_PORT
}
fn default_count() -> u16 {
    20
}
fn default_interval() -> u64 {
    20
}
fn default_packet_size() -> usize {
    160
}
fn default_reply_wait() -> u64 {
    1000
}

/// Parameters of the `qos` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct QosParams {
    /// UDP port of the responder: a Probeward reflector, or any UDP echo service.
    #[serde(default = "default_port")]
    pub port: u16,
    /// Packets sent per poll (2 to 500).
    #[serde(default = "default_count")]
    pub count: u16,
    /// Delay between consecutive packets, in milliseconds (1 to 1000). The default of 20
    /// matches the spacing of voice packets.
    #[serde(default = "default_interval")]
    pub interval_ms: u64,
    /// Size of each UDP payload in bytes (48 to 1400). The default of 160 is the payload of a
    /// 20 ms voice packet.
    #[serde(default = "default_packet_size")]
    pub packet_size: usize,
    /// How long to keep listening after the last packet, in milliseconds. A packet that has
    /// not come back by then is counted as lost. Shortened if the poll timeout leaves less.
    #[serde(default = "default_reply_wait")]
    pub reply_wait_ms: u64,
    /// Also report the delay and jitter of each direction. Needs a Probeward reflector, which
    /// stamps the packets; the absolute one-way delays are only as good as the clocks of the
    /// two hosts agree. See the sensor's page.
    #[serde(default)]
    pub one_way: bool,
}

pub struct Qos;

impl KindSpec for Qos {
    const KIND: &'static str = "qos";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::None;
    type Params = QosParams;

    fn validate(p: &QosParams) -> Result<(), ParamError> {
        if p.port == 0 {
            return Err(ParamError::field("port", "must be between 1 and 65535"));
        }
        if !(2..=500).contains(&p.count) {
            return Err(ParamError::field("count", "must be between 2 and 500"));
        }
        if !(1..=1000).contains(&p.interval_ms) {
            return Err(ParamError::field(
                "interval_ms",
                "must be between 1 and 1000",
            ));
        }
        if !(HEADER_LEN..=MAX_PACKET).contains(&p.packet_size) {
            return Err(ParamError::field(
                "packet_size",
                format!("must be between {HEADER_LEN} and {MAX_PACKET}"),
            ));
        }
        if !(50..=10_000).contains(&p.reply_wait_ms) {
            return Err(ParamError::field(
                "reply_wait_ms",
                "must be between 50 and 10000",
            ));
        }
        Ok(())
    }

    fn identity(p: &QosParams) -> String {
        format!("qos:{}", p.port)
    }

    fn build(p: QosParams) -> Box<dyn Sensor> {
        Box::new(QosSensor(p))
    }
}

struct QosSensor(QosParams);

/// Everything one poll measured, before it becomes channels.
#[derive(Debug, PartialEq)]
pub(crate) struct Figures {
    pub rtt_avg: f64,
    pub rtt_min: f64,
    pub rtt_max: f64,
    pub jitter: Option<f64>,
    pub loss_pct: f64,
    pub out_of_order: u32,
    pub one_way: Option<OneWay>,
}

#[derive(Debug, PartialEq)]
pub(crate) struct OneWay {
    pub forward_delay: f64,
    pub return_delay: f64,
    pub forward_jitter: Option<f64>,
    pub return_jitter: Option<f64>,
    pub forward_loss_pct: f64,
    pub return_loss_pct: f64,
    /// The reflector's clock minus the sender's, from the delays: half the difference of the
    /// two directions. Zero when the clocks agree and the path is symmetric.
    pub clock_offset: f64,
}

/// Signed difference of two nanosecond timestamps, in milliseconds.
fn diff_ms(later: u64, earlier: u64) -> f64 {
    (i128::from(later) - i128::from(earlier)) as f64 / 1e6
}

/// Packets that arrived after one with a higher sequence number (RFC 4737's "reordered").
fn count_out_of_order(arrival_order: &[QosReply]) -> u32 {
    let mut highest: Option<u32> = None;
    let mut late = 0;
    for r in arrival_order {
        match highest {
            Some(h) if r.seq < h => late += 1,
            _ => highest = Some(r.seq),
        }
    }
    late
}

/// `None` when nothing came back.
pub(crate) fn analyse(r: &QosResult) -> Option<Figures> {
    if r.replies.is_empty() || r.sent == 0 {
        return None;
    }
    let mut by_seq: Vec<&QosReply> = r.replies.iter().collect();
    by_seq.sort_by_key(|x| x.seq);
    let rtts: Vec<f64> = by_seq.iter().map(|x| ms(x.rtt)).collect();
    let sent = f64::from(r.sent);

    let reflected: Vec<_> = by_seq
        .iter()
        .filter_map(|x| x.reflected.map(|f| (*x, f)))
        .collect();
    let one_way = (reflected.len() == by_seq.len()).then(|| {
        let forward: Vec<f64> = reflected
            .iter()
            .map(|(x, f)| diff_ms(f.received_ns, x.sent_ns))
            .collect();
        let back: Vec<f64> = reflected
            .iter()
            .map(|(x, f)| diff_ms(x.received_ns, f.sent_ns))
            .collect();
        let mean = |v: &[f64]| v.iter().sum::<f64>() / v.len() as f64;
        let (fwd, ret) = (mean(&forward), mean(&back));
        // The reflector counts the packets it has received. At the last answer that came back,
        // the packets sent so far are `seq + 1` and the reflector had `counter` of them, so
        // the rest were lost on the way there; of the `counter` it did receive, the answers
        // that arrived are `replies`, so the rest were lost on the way back. Packets sent
        // after the last answer cannot be told apart and are left out of both.
        let (last, f) = reflected.last().map(|(x, f)| (*x, *f)).unzip();
        let (sent_so_far, seen, answered) = match (last, f) {
            (Some(x), Some(f)) => (
                f64::from(x.seq) + 1.0,
                f64::from(f.counter),
                by_seq.len() as f64,
            ),
            _ => (sent, sent, sent),
        };
        OneWay {
            forward_delay: fwd,
            return_delay: ret,
            forward_jitter: mean_abs_diff(&forward),
            return_jitter: mean_abs_diff(&back),
            forward_loss_pct: ((sent_so_far - seen).max(0.0)) * 100.0 / sent_so_far,
            return_loss_pct: ((seen - answered).max(0.0)) * 100.0 / seen.max(1.0),
            clock_offset: (fwd - ret) / 2.0,
        }
    });

    Some(Figures {
        rtt_avg: rtts.iter().sum::<f64>() / rtts.len() as f64,
        rtt_min: rtts.iter().copied().fold(f64::INFINITY, f64::min),
        rtt_max: rtts.iter().copied().fold(f64::NEG_INFINITY, f64::max),
        jitter: mean_abs_diff(&rtts),
        loss_pct: (sent - by_seq.len() as f64) * 100.0 / sent,
        out_of_order: count_out_of_order(&r.replies),
        one_way,
    })
}

#[async_trait]
impl Sensor for QosSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let send_window = Duration::from_millis(p.interval_ms) * u32::from(p.count - 1);
        let budget = step_timeout(ctx);
        if send_window + Duration::from_millis(50) > budget {
            return PollOutput::failed(
                FailureKind::Config,
                format!(
                    "sending {} packets {} ms apart takes {} ms, which the {} ms poll timeout does not allow; \
                     send fewer packets, closer together, or raise the timeout",
                    p.count,
                    p.interval_ms,
                    send_window.as_millis(),
                    ctx.timeout.as_millis()
                ),
                previous,
            );
        }
        let req = QosRequest {
            server: ctx.socket(p.port),
            count: p.count,
            interval: Duration::from_millis(p.interval_ms),
            packet_size: p.packet_size,
            reply_wait: Duration::from_millis(p.reply_wait_ms).min(budget - send_window),
        };
        let result = match ctx.clients.qos.run(&req).await {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let Some(f) = analyse(&result) else {
            return PollOutput::failed(
                FailureKind::Timeout,
                format!(
                    "100% packet loss: no answer from {} to {} packets",
                    req.server,
                    result.sent.max(u32::from(p.count))
                ),
                previous,
            );
        };

        let mut channels = vec![
            ChannelValue::new("rtt_avg_ms", f.rtt_avg),
            ChannelValue::new("rtt_min_ms", f.rtt_min),
            ChannelValue::new("rtt_max_ms", f.rtt_max),
            ChannelValue::new("loss_pct", f.loss_pct),
            ChannelValue::new("out_of_order", f64::from(f.out_of_order)),
        ];
        if let Some(j) = f.jitter {
            channels.push(ChannelValue::new("jitter_ms", j));
        }
        let mut message = format!(
            "{:.1} ms round trip, {} jitter, {:.1}% loss, {} out of order",
            f.rtt_avg,
            f.jitter.map_or("no".into(), |j| format!("{j:.1} ms")),
            f.loss_pct,
            f.out_of_order
        );
        if p.one_way {
            let Some(o) = f.one_way else {
                return PollOutput::failed(
                    FailureKind::Config,
                    format!(
                        "one_way is set, but {} answered with the packets unchanged, as a plain UDP echo does; \
                         one-way figures need a Probeward reflector (`probeward reflector`) at the other end",
                        req.server
                    ),
                    previous,
                );
            };
            channels.extend([
                ChannelValue::new("forward_delay_ms", o.forward_delay),
                ChannelValue::new("return_delay_ms", o.return_delay),
                ChannelValue::new("forward_loss_pct", o.forward_loss_pct),
                ChannelValue::new("return_loss_pct", o.return_loss_pct),
                ChannelValue::new("clock_offset_ms", o.clock_offset),
            ]);
            if let Some(j) = o.forward_jitter {
                channels.push(ChannelValue::new("forward_jitter_ms", j));
            }
            if let Some(j) = o.return_jitter {
                channels.push(ChannelValue::new("return_jitter_ms", j));
            }
            message.push_str(&format!(
                "; there {:.1} ms and back {:.1} ms, clocks differ by {:.1} ms",
                o.forward_delay, o.return_delay, o.clock_offset
            ));
        }
        PollOutput::ok(channels, None, Some(message), previous)
    }
}
