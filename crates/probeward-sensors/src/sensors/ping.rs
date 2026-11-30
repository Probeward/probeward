use crate::proto::icmp::PingRequest;
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, mean_abs_diff, ms};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

fn default_count() -> u16 {
    4
}
fn default_spacing() -> u64 {
    200
}
fn default_reply_timeout() -> u64 {
    1000
}
fn default_size() -> u16 {
    56
}

/// Parameters of the `ping` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PingParams {
    /// Echo requests sent per poll (1 to 20).
    #[serde(default = "default_count")]
    pub count: u16,
    /// Delay between consecutive requests, in milliseconds.
    #[serde(default = "default_spacing")]
    pub spacing_ms: u64,
    /// How long to wait for each reply, in milliseconds. Shortened if the poll timeout
    /// leaves less time than this.
    #[serde(default = "default_reply_timeout")]
    pub reply_timeout_ms: u64,
    /// ICMP payload size in bytes (0 to 1400).
    #[serde(default = "default_size")]
    pub payload_size: u16,
}

pub struct Ping;

impl KindSpec for Ping {
    const KIND: &'static str = "ping";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::None;
    type Params = PingParams;

    fn validate(p: &PingParams) -> Result<(), ParamError> {
        if !(1..=20).contains(&p.count) {
            return Err(ParamError::field("count", "must be between 1 and 20"));
        }
        if p.spacing_ms > 5000 {
            return Err(ParamError::field("spacing_ms", "must be at most 5000"));
        }
        if !(10..=10_000).contains(&p.reply_timeout_ms) {
            return Err(ParamError::field(
                "reply_timeout_ms",
                "must be between 10 and 10000",
            ));
        }
        if p.payload_size > 1400 {
            return Err(ParamError::field("payload_size", "must be at most 1400"));
        }
        Ok(())
    }

    fn identity(_: &PingParams) -> String {
        "ping".into()
    }

    fn build(p: PingParams) -> Box<dyn Sensor> {
        Box::new(PingSensor(p))
    }
}

struct PingSensor(PingParams);

#[async_trait]
impl Sensor for PingSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let spacing = Duration::from_millis(p.spacing_ms);
        // All requests must be answered or given up on inside the poll timeout.
        let send_window = spacing * u32::from(p.count.saturating_sub(1));
        let budget = ctx
            .timeout
            .saturating_sub(send_window)
            .saturating_sub(Duration::from_millis(50));
        let reply_timeout = Duration::from_millis(p.reply_timeout_ms)
            .min(budget)
            .max(Duration::from_millis(10));
        let req = PingRequest {
            addr: ctx.target.address,
            count: p.count,
            spacing,
            reply_timeout,
            payload_size: usize::from(p.payload_size),
        };
        let replies = match ctx.clients.icmp.ping(&req).await {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let sent = replies.len();
        let rtts: Vec<f64> = replies.iter().flatten().map(|d| ms(*d)).collect();
        if sent == 0 || rtts.is_empty() {
            return PollOutput::failed(
                FailureKind::Timeout,
                format!(
                    "100% packet loss: no reply from {} to {} echo requests",
                    ctx.target.address,
                    sent.max(usize::from(p.count))
                ),
                previous,
            );
        }
        let loss = (sent - rtts.len()) as f64 * 100.0 / sent as f64;
        let avg = rtts.iter().sum::<f64>() / rtts.len() as f64;
        let min = rtts.iter().copied().fold(f64::INFINITY, f64::min);
        let max = rtts.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        let mut channels = vec![
            ChannelValue::new("rtt_avg_ms", avg),
            ChannelValue::new("rtt_min_ms", min),
            ChannelValue::new("rtt_max_ms", max),
            ChannelValue::new("loss_pct", loss),
        ];
        // Replies are in the order the requests were sent, with the lost ones left out, so
        // the jitter is the one between replies that arrived. One reply has none, and the
        // channel is left out rather than reported as a perfect zero.
        let jitter = mean_abs_diff(&rtts);
        let message = match jitter {
            Some(j) => {
                channels.push(ChannelValue::new("jitter_ms", j));
                format!("{avg:.1} ms average, {j:.1} ms jitter, {loss:.0}% loss")
            }
            None => format!("{avg:.1} ms average, {loss:.0}% loss"),
        };
        PollOutput::ok(channels, None, Some(message), previous)
    }
}
