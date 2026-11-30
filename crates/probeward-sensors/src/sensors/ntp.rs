use crate::proto::ntp::NtpQuery;
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, step_timeout};
use async_trait::async_trait;
use probeward_model::{ChannelValue, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

fn default_port() -> u16 {
    123
}

/// Parameters of the `ntp` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NtpParams {
    /// UDP port of the NTP server.
    #[serde(default = "default_port")]
    pub port: u16,
}

pub struct Ntp;

impl KindSpec for Ntp {
    const KIND: &'static str = "ntp";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::None;
    type Params = NtpParams;

    fn validate(p: &NtpParams) -> Result<(), ParamError> {
        if p.port == 0 {
            return Err(ParamError::field("port", "must be between 1 and 65535"));
        }
        Ok(())
    }

    fn identity(p: &NtpParams) -> String {
        format!("ntp:{}", p.port)
    }

    fn build(p: NtpParams) -> Box<dyn Sensor> {
        Box::new(NtpSensor(p))
    }
}

struct NtpSensor(NtpParams);

#[async_trait]
impl Sensor for NtpSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let server = ctx.socket(self.0.port);
        let q = NtpQuery {
            server,
            timeout: step_timeout(ctx),
        };
        let r = match ctx.clients.ntp.query(&q).await {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let channels = vec![
            ChannelValue::new("offset_ms", r.offset_s * 1000.0),
            ChannelValue::new("delay_ms", r.delay_s * 1000.0),
            ChannelValue::new("stratum", f64::from(r.stratum)),
            ChannelValue::new("leap", f64::from(r.leap)),
        ];
        // A server that says its own clock is not set is not a time source, whatever it
        // reports for the rest; its offset is shown but means nothing.
        if r.leap == 3 || r.stratum >= 16 {
            return PollOutput::ok(
                channels,
                Some(Health::Down),
                Some(format!(
                    "{server} is not synchronised to any time source (stratum {}, leap indicator {}); \
                     its time is {:+.1} ms from this probe's but should not be used",
                    r.stratum,
                    r.leap,
                    r.offset_s * 1000.0
                )),
                previous,
            );
        }
        let leap_note = match r.leap {
            1 => "; a leap second will be added at the end of the day",
            2 => "; a leap second will be removed at the end of the day",
            _ => "",
        };
        // The reference of a primary server names its source (`GPS`); above that it is the
        // address of the server's own source, or a hash of it, and says nothing worth showing.
        let source = if r.stratum == 1 && !r.reference.is_empty() {
            format!(" ({})", r.reference)
        } else {
            String::new()
        };
        PollOutput::ok(
            channels,
            None,
            Some(format!(
                "stratum {}{source}, {:+.1} ms from this probe's clock, round trip {:.1} ms{leap_note}",
                r.stratum,
                r.offset_s * 1000.0,
                r.delay_s * 1000.0
            )),
            previous,
        )
    }
}
