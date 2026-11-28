use super::win_common::{self as common, Conn};
use crate::proto::winrm::WqlQuery;
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Parameters of the `win_uptime` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WinUptimeParams {
    /// TCP port of the WinRM listener. Defaults to 5985, or 5986 with `https`.
    #[serde(default)]
    pub port: Option<u16>,
    /// Use the HTTPS listener instead of HTTP with message encryption.
    #[serde(default)]
    pub https: bool,
    /// Accept a certificate that cannot be verified (self-signed) on the HTTPS listener.
    #[serde(default)]
    pub accept_self_signed: bool,
}

pub struct WinUptime;

impl KindSpec for WinUptime {
    const KIND: &'static str = "win_uptime";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Windows;
    type Params = WinUptimeParams;

    fn validate(p: &WinUptimeParams) -> Result<(), ParamError> {
        common::validate_conn(p.port)
    }

    fn identity(_: &WinUptimeParams) -> String {
        "win_uptime".into()
    }

    fn build(p: WinUptimeParams) -> Box<dyn Sensor> {
        Box::new(UptimeSensor(p))
    }
}

struct UptimeSensor(WinUptimeParams);

const WQL: &str = "SELECT LastBootUpTime,LocalDateTime FROM Win32_OperatingSystem";

#[async_trait]
impl Sensor for UptimeSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let conn = Conn {
            port: self.0.port,
            https: self.0.https,
            accept_self_signed: self.0.accept_self_signed,
        };
        let results = match common::run(ctx, &conn, &[WqlQuery::cimv2(WQL)], &previous).await {
            Ok(r) => r,
            Err(out) => return out,
        };
        let os = match common::one(&results[0], "operating system object", &previous) {
            Ok(o) => o,
            Err(out) => return out,
        };
        let Some(boot) = os.text("LastBootUpTime").and_then(common::parse_datetime) else {
            return PollOutput::failed(
                FailureKind::Protocol,
                "Win32_OperatingSystem has no readable LastBootUpTime",
                previous,
            );
        };
        // Both times from the target's own clock, so a skewed clock on either side does not
        // shift the uptime. Our clock only stands in when the target sends no time.
        let now = os
            .text("LocalDateTime")
            .and_then(common::parse_datetime)
            .unwrap_or(ctx.now);
        let secs = (now - boot).num_seconds().max(0);
        let boot_unix = boot.timestamp();
        let prev_boot = previous.as_ref().and_then(|p| p["boot"].as_i64());
        // Boot times read at different polls can differ by a second or so of rounding.
        let restarted = prev_boot.is_some_and(|p| (boot_unix - p).abs() > 60);
        let message = if restarted {
            format!(
                "restarted at {}; up for {}",
                boot.format("%Y-%m-%d %H:%M:%S UTC"),
                common::duration_text(secs as f64)
            )
        } else {
            format!(
                "up for {}, last boot {}",
                common::duration_text(secs as f64),
                boot.format("%Y-%m-%d %H:%M:%S UTC")
            )
        };
        PollOutput::ok(
            vec![
                ChannelValue::new("uptime_s", secs as f64),
                ChannelValue::new("last_boot", boot_unix as f64),
                ChannelValue::new("restarted", if restarted { 1.0 } else { 0.0 }),
            ],
            None,
            Some(message),
            Some(json!({ "boot": boot_unix })),
        )
    }
}
