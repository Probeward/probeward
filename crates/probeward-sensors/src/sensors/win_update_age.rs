//! What WQL can honestly say about Windows updates: when the newest installed update went
//! in. It cannot list updates that are available but not installed (that needs the Windows
//! Update Agent's COM API, which is not reachable through WS-Management enumeration), and
//! the pending-restart flags live in the registry, which WQL can only read by calling a
//! method. Both gaps are stated in the message rather than papered over.

use super::win_common::{self as common, Conn};
use crate::proto::winrm::WqlQuery;
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Parameters of the `win_update_age` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WinUpdateAgeParams {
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

pub struct WinUpdateAge;

impl KindSpec for WinUpdateAge {
    const KIND: &'static str = "win_update_age";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Windows;
    type Params = WinUpdateAgeParams;

    fn validate(p: &WinUpdateAgeParams) -> Result<(), ParamError> {
        common::validate_conn(p.port)
    }

    fn identity(_: &WinUpdateAgeParams) -> String {
        "win_update_age".into()
    }

    fn build(p: WinUpdateAgeParams) -> Box<dyn Sensor> {
        Box::new(UpdateAgeSensor(p))
    }
}

struct UpdateAgeSensor(WinUpdateAgeParams);

const WQL: &str = "SELECT HotFixID,InstalledOn FROM Win32_QuickFixEngineering";

#[async_trait]
impl Sensor for UpdateAgeSensor {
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
        let fixes = &results[0];
        let newest = fixes
            .iter()
            .filter_map(|o| {
                let date = o.text("InstalledOn").and_then(common::parse_install_date)?;
                Some((date, o.text("HotFixID").unwrap_or("an update")))
            })
            .max_by_key(|(d, _)| *d);
        let Some((date, id)) = newest else {
            return PollOutput::failed(
                FailureKind::Protocol,
                if fixes.is_empty() {
                    "Win32_QuickFixEngineering lists no installed updates".to_owned()
                } else {
                    format!(
                        "none of the {} installed updates has a readable installation date",
                        fixes.len()
                    )
                },
                previous,
            );
        };
        let days = (ctx.now.date_naive() - date).num_days().max(0);
        let message = format!(
            "newest installed update {id} on {date}, {days} day(s) ago; {} updates listed. \
             Updates that are available but not installed, and a pending restart, cannot be \
             seen through WQL",
            fixes.len()
        );
        PollOutput::ok(
            vec![
                ChannelValue::new("days_since_update", days as f64),
                ChannelValue::new("installed_updates", fixes.len() as f64),
            ],
            None,
            Some(message),
            previous,
        )
    }
}
