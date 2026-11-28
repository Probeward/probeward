//! The `http_push` sensor: a job, script or agent reports its result by an inbound HTTP request
//! instead of being polled.
//!
//! This module holds only what is the same for every sensor kind: the parameter object and its
//! validation. Nothing here ever runs a poll, because a push sensor is never polled: the core's
//! ingest endpoint turns each request into the sensor's result and the engine treats it as a
//! poll result (see `Input::Pushed` in the engine and `docs/sensors/http-push.md`). The engine
//! reads `grace_secs` and `stale_is_failure`; the expected reporting interval is the sensor's
//! ordinary interval setting.

use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::FailureKind;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The kind name, shared with the server, which treats this kind specially.
pub const KIND: &str = "http_push";

/// Longest grace period: a day.
pub const MAX_GRACE_SECS: u32 = 86_400;

/// Parameters of the `http_push` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpPushParams {
    /// How long after the expected interval a report may still arrive, in seconds. The
    /// expected interval is the sensor's interval setting. A sender that is silent for the
    /// interval plus this grace is stale.
    #[serde(default = "default_grace")]
    pub grace_secs: u32,
    /// Count every silent interval as a failed poll, so that the failure count can open an
    /// incident when the sender stops reporting. When off, a silent sensor only turns
    /// Unknown (stale) and nobody is paged.
    #[serde(default)]
    pub stale_is_failure: bool,
}

fn default_grace() -> u32 {
    60
}

pub struct HttpPush;

impl KindSpec for HttpPush {
    const KIND: &'static str = KIND;
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::None;
    type Params = HttpPushParams;

    fn validate(p: &HttpPushParams) -> Result<(), ParamError> {
        if p.grace_secs > MAX_GRACE_SECS {
            return Err(ParamError::field(
                "grace_secs",
                format!("must be at most {MAX_GRACE_SECS} (one day)"),
            ));
        }
        Ok(())
    }

    fn identity(_: &HttpPushParams) -> String {
        // A push sensor monitors nothing that discovery could find twice.
        KIND.to_owned()
    }

    fn build(_: HttpPushParams) -> Box<dyn Sensor> {
        Box::new(NeverPolled)
    }
}

struct NeverPolled;

#[async_trait]
impl Sensor for NeverPolled {
    async fn poll(&self, _: &PollContext, previous: Option<Value>) -> PollOutput {
        // The engine never starts a poll of a push sensor; this guards a runtime that does.
        PollOutput::failed(
            FailureKind::Config,
            "a push sensor is not polled; its sender reports to the push URL",
            previous,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameters_have_defaults_and_limits() {
        let p: HttpPushParams = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!((p.grace_secs, p.stale_is_failure), (60, false));
        assert!(HttpPush::validate(&p).is_ok());
        let too_long = HttpPushParams {
            grace_secs: MAX_GRACE_SECS + 1,
            stale_is_failure: false,
        };
        assert_eq!(
            HttpPush::validate(&too_long).unwrap_err().field.as_deref(),
            Some("grace_secs")
        );
        assert!(
            serde_json::from_value::<HttpPushParams>(serde_json::json!({"interval": 5})).is_err(),
            "unknown parameters are refused"
        );
    }
}
