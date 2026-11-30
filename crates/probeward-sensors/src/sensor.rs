use crate::proto::Clients;
use async_trait::async_trait;
use futures::FutureExt;
use probeward_model::{
    ChannelDescriptor, ChannelValue, Credential, FailureKind, Health, PollOutcome, PollTarget,
    Timestamp,
};
use serde_json::Value;
use std::net::SocketAddr;
use std::panic::AssertUnwindSafe;
use std::time::Duration;

/// Everything a sensor needs for one poll. The credential is the one the server resolved by
/// inheritance for this sensor's [`crate::CredentialRequirement`].
#[derive(Clone)]
pub struct PollContext {
    pub target: PollTarget,
    pub credential: Option<Credential>,
    /// The whole poll, including every protocol exchange in it, must finish within this.
    pub timeout: Duration,
    /// The clock the sensor uses for rates and certificate expiry. Injected so tests are
    /// deterministic.
    pub now: Timestamp,
    pub clients: Clients,
}

impl PollContext {
    pub fn socket(&self, port: u16) -> SocketAddr {
        SocketAddr::new(self.target.address, port)
    }
}

/// What a poll returns: the outcome and the opaque state to hand back next time.
///
/// `state` is stored by the runtime and passed as `previous` to the next poll of the same
/// sensor. A failed poll carries the previous state forward unchanged (a timeout must not
/// make the next successful poll forget its counter baseline or its recorded host key).
#[derive(Clone, PartialEq, Debug)]
pub struct PollOutput {
    pub outcome: PollOutcome,
    pub state: Option<Value>,
}

impl PollOutput {
    pub fn failed(kind: FailureKind, message: impl Into<String>, previous: Option<Value>) -> Self {
        Self {
            outcome: PollOutcome::failed(kind, message),
            state: previous,
        }
    }

    pub fn from_error(e: crate::ProtoError, previous: Option<Value>) -> Self {
        Self {
            outcome: e.into(),
            state: previous,
        }
    }

    /// Attach what the poll learnt about channel names and units. A failed outcome has no
    /// channels to describe and is returned unchanged.
    pub fn with_descriptors(mut self, found: Vec<ChannelDescriptor>) -> Self {
        if let PollOutcome::Ok { descriptors, .. } = &mut self.outcome {
            *descriptors = found.into_boxed_slice();
        }
        self
    }

    pub fn ok(
        channels: Vec<ChannelValue>,
        verdict: Option<Health>,
        message: Option<String>,
        state: Option<Value>,
    ) -> Self {
        Self {
            outcome: PollOutcome::Ok {
                channels,
                verdict,
                message,
                descriptors: Box::default(),
                events: Box::default(),
            },
            state,
        }
    }
}

#[async_trait]
pub trait Sensor: Send + Sync {
    /// Poll once. Must finish within `ctx.timeout`, never panic, and report every problem
    /// as a failed outcome.
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput;
}

/// Wraps a sensor so the poll timeout and panic safety hold whatever the inner logic does.
pub(crate) struct Guarded<S>(pub S);

#[async_trait]
impl<S: Sensor> Sensor for Guarded<S> {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let inner = AssertUnwindSafe(self.0.poll(ctx, previous.clone())).catch_unwind();
        match tokio::time::timeout(ctx.timeout, inner).await {
            Ok(Ok(out)) => out,
            Ok(Err(_)) => PollOutput::failed(
                FailureKind::Internal,
                "the sensor failed internally (this is a bug in Probeward)",
                previous,
            ),
            Err(_) => PollOutput::failed(
                FailureKind::Timeout,
                format!("poll did not finish within {} ms", ctx.timeout.as_millis()),
                previous,
            ),
        }
    }
}

/// The share of the poll budget a single protocol step may use, leaving room for the rest.
pub(crate) fn step_timeout(ctx: &PollContext) -> Duration {
    ctx.timeout.mul_f64(0.9).max(Duration::from_millis(100))
}

pub(crate) fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// The mean absolute difference between consecutive values, which is how RFC 3550 defines
/// interarrival jitter once the smoothing is left out. `None` when there are fewer than two
/// values, because one measurement has no neighbour to differ from.
pub(crate) fn mean_abs_diff(values: &[f64]) -> Option<f64> {
    if values.len() < 2 {
        return None;
    }
    let sum: f64 = values.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
    Some(sum / (values.len() - 1) as f64)
}
