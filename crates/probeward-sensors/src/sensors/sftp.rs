//! The SFTP sensor: sign in over SSH with the credential the other SSH sensors use, start the
//! SFTP subsystem, and optionally look at one file or one folder. The server's host key is
//! recorded on the first poll and a different one fails the poll before any credential is sent,
//! as for the other SSH sensors.

use super::file_common::{Item, read, target, validate_item};
use super::ssh_common::{default_port, recorded_host_key, ssh_credential, validate_port};
use crate::proto::remote::RemoteTarget;
use crate::proto::sftp::SftpRequest;
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Parameters of the `sftp` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SftpParams {
    /// TCP port of the SSH server.
    #[serde(default = "default_port")]
    pub port: u16,
    /// Whether `path` is a file or a folder. Without `item` and `path` the sensor only signs in
    /// and starts SFTP.
    #[serde(default)]
    pub item: Option<Item>,
    /// The file or folder to look at, relative to where the login starts (the root of a
    /// chrooted account) or absolute.
    #[serde(default)]
    pub path: Option<String>,
    /// For a folder: count only the files whose name matches, with `*` for any run of
    /// characters and `?` for one, without regard to case (`*.bak`).
    #[serde(default)]
    pub filter: Option<String>,
}

pub struct Sftp;

impl KindSpec for Sftp {
    const KIND: &'static str = "sftp";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Ssh;
    type Params = SftpParams;

    fn validate(p: &SftpParams) -> Result<(), ParamError> {
        validate_port(p.port)?;
        validate_item(p.item, &p.path, &p.filter)
    }

    fn identity(p: &SftpParams) -> String {
        format!(
            "sftp:{}:{:?}:{}:{}",
            p.port,
            p.item,
            p.path.as_deref().unwrap_or(""),
            p.filter.as_deref().unwrap_or("").to_lowercase()
        )
    }

    fn build(p: SftpParams) -> Box<dyn Sensor> {
        Box::new(SftpSensor(p))
    }
}

struct SftpSensor(SftpParams);

#[async_trait]
impl Sensor for SftpSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let credential = match ssh_credential(ctx, &previous) {
            Ok(c) => c,
            Err(out) => return out,
        };
        let target = target(p.item, &p.path);
        let expected = recorded_host_key(previous.as_ref());
        let req = SftpRequest {
            addr: ctx.socket(p.port),
            credential,
            expected_host_key: expected.clone(),
            target: target.clone(),
            timeout: step_timeout(ctx),
        };
        let out = match ctx.clients.sftp.run(&req).await {
            Ok(o) => o,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        // A faulty client could return another key than it was told to expect.
        if let Some(exp) = &expected
            && *exp != out.host_key
        {
            return PollOutput::failed(
                FailureKind::Protocol,
                format!(
                    "{}: expected {exp}, got {}",
                    crate::proto::ssh::HOST_KEY_CHANGED,
                    out.host_key
                ),
                previous,
            );
        }
        let state = Some(json!({ "host_key": out.host_key }));
        let mut channels = vec![
            ChannelValue::new("connect_ms", ms(out.connect)),
            ChannelValue::new("login_ms", ms(out.login)),
            ChannelValue::new("response_ms", ms(out.total)),
        ];
        let mut message = format!("SFTP signed in after {:.0} ms", ms(out.login));
        match read(&target, &out.item, p.filter.as_deref(), ctx.now.timestamp()) {
            Ok(r) => {
                channels.extend(r.channels);
                if !matches!(target, RemoteTarget::Nothing) {
                    message.push_str(&format!("; {}", r.message));
                }
            }
            Err(w) => return PollOutput::failed(FailureKind::Config, w.0, state),
        }
        PollOutput::ok(channels, None, Some(message), state)
    }
}
