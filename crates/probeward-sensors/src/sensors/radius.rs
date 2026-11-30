use crate::proto::radius::{RadiusAuth, RadiusCode, RadiusRequest};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use probeward_model::{ChannelValue, Credential, FailureKind, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// How the password is sent.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Method {
    /// The password, hidden with the shared secret as RFC 2865 describes.
    Pap,
    /// A challenge and a digest of the password; the password is never sent in any form.
    Chap,
}

/// What the sensor expects the server to answer.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Expected {
    Accept,
    /// For a login that is meant to be refused, such as a deliberately wrong password: the
    /// server answering with a reject is the healthy result.
    Reject,
    /// The server asks for more (a token, a second factor).
    Challenge,
}

impl Expected {
    fn code(self) -> RadiusCode {
        match self {
            Expected::Accept => RadiusCode::Accept,
            Expected::Reject => RadiusCode::Reject,
            Expected::Challenge => RadiusCode::Challenge,
        }
    }
}

fn default_port() -> u16 {
    1812
}
fn default_method() -> Method {
    Method::Pap
}
fn default_expected() -> Expected {
    Expected::Accept
}
fn default_nas() -> String {
    "probeward".into()
}

/// Parameters of the `radius` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RadiusParams {
    /// UDP port of the authentication service.
    #[serde(default = "default_port")]
    pub port: u16,
    /// How the password is sent: `pap` or `chap`.
    #[serde(default = "default_method")]
    pub method: Method,
    /// The answer that counts as healthy: `accept`, `reject` or `challenge`. Any other answer
    /// makes the sensor Down. With `reject`, set the credential's password to a wrong one.
    #[serde(default = "default_expected")]
    pub expected: Expected,
    /// The NAS-Identifier to present, which some servers use to pick a policy. Many servers
    /// also want the probe's address to be a configured client.
    #[serde(default = "default_nas")]
    pub nas_identifier: String,
}

pub struct Radius;

impl KindSpec for Radius {
    const KIND: &'static str = "radius";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Radius;
    type Params = RadiusParams;

    fn validate(p: &RadiusParams) -> Result<(), ParamError> {
        if p.port == 0 {
            return Err(ParamError::field("port", "must be between 1 and 65535"));
        }
        let n = &p.nas_identifier;
        if n.is_empty() || n.len() > 100 || n.chars().any(|c| c.is_control()) {
            return Err(ParamError::field(
                "nas_identifier",
                "must be 1 to 100 characters without control characters",
            ));
        }
        Ok(())
    }

    fn identity(p: &RadiusParams) -> String {
        format!("radius:{}", p.port)
    }

    fn build(p: RadiusParams) -> Box<dyn Sensor> {
        Box::new(RadiusSensor(p))
    }
}

struct RadiusSensor(RadiusParams);

fn result_value(c: RadiusCode) -> f64 {
    match c {
        RadiusCode::Reject => 0.0,
        RadiusCode::Accept => 1.0,
        RadiusCode::Challenge => 2.0,
    }
}

#[async_trait]
impl Sensor for RadiusSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let Some(Credential::Radius {
            shared_secret,
            username,
            password,
        }) = &ctx.credential
        else {
            return PollOutput::failed(
                FailureKind::Config,
                "the RADIUS sensor needs a radius credential: the shared secret, the account and its password",
                previous,
            );
        };
        let req = RadiusRequest {
            server: ctx.socket(p.port),
            secret: shared_secret.clone(),
            username: username.clone(),
            password: password.clone(),
            auth: match p.method {
                Method::Pap => RadiusAuth::Pap,
                Method::Chap => RadiusAuth::Chap,
            },
            nas_identifier: p.nas_identifier.clone(),
            timeout: step_timeout(ctx),
        };
        let reply = match ctx.clients.radius.authenticate(&req).await {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let channels = vec![
            ChannelValue::new("response_ms", ms(reply.elapsed)),
            ChannelValue::new("result", result_value(reply.code)),
        ];
        let detail = reply
            .message
            .as_deref()
            .map(|m| format!(" (server says: {m})"))
            .unwrap_or_default();
        if reply.code == p.expected.code() {
            return PollOutput::ok(
                channels,
                None,
                Some(format!(
                    "{} in {:.0} ms, as expected{detail}",
                    reply.code.name(),
                    ms(reply.elapsed)
                )),
                previous,
            );
        }
        let hint = match (p.expected, reply.code) {
            (Expected::Accept, RadiusCode::Reject) => {
                ": the account or its password is wrong, or the server's policy refuses it"
            }
            (Expected::Reject, RadiusCode::Accept) => {
                ": the login that should be refused was accepted; check the password in the credential"
            }
            _ => "",
        };
        PollOutput::ok(
            channels,
            Some(Health::Down),
            Some(format!(
                "{} where {} was expected{hint}{detail}",
                reply.code.name(),
                p.expected.code().name()
            )),
            previous,
        )
    }
}
