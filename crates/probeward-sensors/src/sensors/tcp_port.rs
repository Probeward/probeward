use crate::proto::tcp::BannerRead;
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use probeward_model::{ChannelValue, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

/// Parameters of the `tcp_port` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TcpPortParams {
    /// TCP port to connect to (1 to 65535).
    pub port: u16,
    /// If set, read the server's greeting and require it to contain this text. A greeting
    /// that does not contain it makes the sensor Down. Use it for protocols where the
    /// server speaks first, such as SSH (`SSH-2.0`) or SMTP (`220`).
    #[serde(default)]
    pub expect_banner: Option<String>,
    /// How long to wait for the greeting, in milliseconds.
    #[serde(default = "default_banner_wait")]
    pub banner_wait_ms: u64,
}

fn default_banner_wait() -> u64 {
    2000
}

pub struct TcpPort;

impl KindSpec for TcpPort {
    const KIND: &'static str = "tcp_port";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::None;
    type Params = TcpPortParams;

    fn validate(p: &TcpPortParams) -> Result<(), ParamError> {
        if p.port == 0 {
            return Err(ParamError::field("port", "must be between 1 and 65535"));
        }
        if p.expect_banner.as_deref() == Some("") {
            return Err(ParamError::field(
                "expect_banner",
                "must not be empty; leave it out to skip the banner check",
            ));
        }
        if !(50..=30_000).contains(&p.banner_wait_ms) {
            return Err(ParamError::field(
                "banner_wait_ms",
                "must be between 50 and 30000",
            ));
        }
        Ok(())
    }

    fn identity(p: &TcpPortParams) -> String {
        format!("tcp_port:{}", p.port)
    }

    fn build(p: TcpPortParams) -> Box<dyn Sensor> {
        Box::new(TcpPortSensor(p))
    }
}

struct TcpPortSensor(TcpPortParams);

#[async_trait]
impl Sensor for TcpPortSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let step = step_timeout(ctx);
        let banner = p.expect_banner.as_ref().map(|_| BannerRead {
            wait: Duration::from_millis(p.banner_wait_ms).min(step / 2),
            max_bytes: 512,
        });
        let addr = ctx.socket(p.port);
        let conn = match ctx.clients.tcp.connect(addr, step, banner).await {
            Ok(c) => c,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let channels = vec![ChannelValue::new("connect_ms", ms(conn.connect_time))];
        if let Some(want) = &p.expect_banner {
            let got = String::from_utf8_lossy(conn.banner.as_deref().unwrap_or_default())
                .trim()
                .to_owned();
            if !got.contains(want.as_str()) {
                let shown: String = got.chars().take(60).collect();
                let msg = if got.is_empty() {
                    format!(
                        "port {} is open but sent no greeting; expected one containing {want:?}",
                        p.port
                    )
                } else {
                    format!(
                        "port {} greeting {shown:?} does not contain {want:?}",
                        p.port
                    )
                };
                return PollOutput::ok(channels, Some(Health::Down), Some(msg), previous);
            }
        }
        PollOutput::ok(
            channels,
            None,
            Some(format!("port {} open", p.port)),
            previous,
        )
    }
}
