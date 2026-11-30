//! The MQTT sensors. `mqtt_broker` connects and, if asked, measures the round trip of a message
//! published to the broker and received back. `mqtt_topic` subscribes to a topic and reads what
//! arrives: whether anything did, how old it is, and the number in it.

use super::mail_common::{
    Security, certificate, default_true, login_of, policy, tls_text, validate_login_use,
    validate_port, validate_tls, worst,
};
use super::rest_json::{Step, parse_path, resolve, to_number};
use crate::proto::mqtt::{MqttAction, MqttMessage, MqttReply, MqttRequest};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use probeward_model::{ChannelDescriptor, ChannelValue, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

/// How the connection is protected: `none` is a plain connection (port 1883 by convention),
/// `tls` encrypts from the first byte (port 8883). MQTT has no STARTTLS. (No comments on the
/// variants, so that the form shows a choice.)
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum MqttSecurity {
    #[default]
    None,
    Tls,
}

impl MqttSecurity {
    fn common(self) -> Security {
        match self {
            MqttSecurity::None => Security::None,
            MqttSecurity::Tls => Security::Tls,
        }
    }
}

fn port_of(port: Option<u16>, security: MqttSecurity) -> u16 {
    port.unwrap_or(match security {
        MqttSecurity::None => 1883,
        MqttSecurity::Tls => 8883,
    })
}

fn default_wait() -> u64 {
    3000
}
fn default_scale() -> f64 {
    1.0
}

/// The connection settings both kinds share, applied to a poll.
struct Connection<'a> {
    security: MqttSecurity,
    port: Option<u16>,
    authenticate: bool,
    verify_tls: bool,
    tls_fingerprint: &'a Option<String>,
    server_name: &'a Option<String>,
}

impl Connection<'_> {
    fn request(
        &self,
        ctx: &PollContext,
        previous: &Option<Value>,
        action: MqttAction,
        wait: Duration,
    ) -> Result<MqttRequest, PollOutput> {
        let login = if self.authenticate {
            Some(login_of(ctx, previous)?)
        } else {
            None
        };
        Ok(MqttRequest {
            addr: ctx.socket(port_of(self.port, self.security)),
            tls: (self.security == MqttSecurity::Tls)
                .then(|| policy(ctx, self.verify_tls, self.tls_fingerprint, self.server_name)),
            login,
            action,
            wait,
            timeout: step_timeout(ctx),
        })
    }
}

// ------------------------------------------------------------------ mqtt_broker

/// Parameters of the `mqtt_broker` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MqttBrokerParams {
    /// TCP port. Defaults to 1883, or 8883 with `security` `tls`.
    #[serde(default)]
    pub port: Option<u16>,
    /// `none` or `tls`.
    #[serde(default)]
    pub security: MqttSecurity,
    /// Sign in with the login credential. Without it the connection is anonymous.
    #[serde(default)]
    pub authenticate: bool,
    /// Allow `authenticate` without `tls`, which sends the password in the clear.
    #[serde(default)]
    pub allow_plaintext_login: bool,
    /// Also measure the round trip: subscribe to `round_trip_topic`, publish a message of a few
    /// bytes to it and time how long the broker takes to hand it back. Needs an account that may
    /// publish and subscribe there. The message is not retained.
    #[serde(default)]
    pub round_trip: bool,
    /// The topic for the round trip.
    #[serde(default = "default_round_trip_topic")]
    pub round_trip_topic: String,
    /// How long to wait for the round trip, in milliseconds.
    #[serde(default = "default_wait")]
    pub wait_ms: u64,
    /// Verify the server certificate against the system trust store. Turn off only for
    /// internal certificate authorities that the probe host does not trust.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// Trust exactly the one certificate with this SHA-256 fingerprint, whatever its chain,
    /// dates or name say; then `verify_tls` is not needed.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
    /// The name to send (SNI) and to check the certificate against. Defaults to the device's
    /// host name, or its address when it has none.
    #[serde(default)]
    pub server_name: Option<String>,
    /// With TLS, also report how many days the server's certificate, and the earliest
    /// certificate in the chain it sent, remain valid.
    #[serde(default = "default_true")]
    pub check_certificate: bool,
}

fn default_round_trip_topic() -> String {
    "probeward/roundtrip".into()
}

pub struct MqttBroker;

fn validate_wait(wait_ms: u64) -> Result<(), ParamError> {
    if !(100..=60_000).contains(&wait_ms) {
        return Err(ParamError::field(
            "wait_ms",
            "must be between 100 and 60000",
        ));
    }
    Ok(())
}

/// A topic name or filter the protocol allows: not empty, no NUL, and wildcards only where they
/// mean something. A topic to publish to takes no wildcards at all.
fn validate_topic(field: &str, topic: &str, wildcards: bool) -> Result<(), ParamError> {
    let bad = |m: &str| Err(ParamError::field(field, m.to_owned()));
    if topic.is_empty() || topic.len() > 65_535 || topic.contains('\0') {
        return bad("must be 1 to 65535 bytes without NUL characters");
    }
    let levels: Vec<&str> = topic.split('/').collect();
    for (i, l) in levels.iter().enumerate() {
        let has = l.contains(['+', '#']);
        if has && !wildcards {
            return bad("must not contain the wildcards + or #");
        }
        if has && *l != "+" && !(*l == "#" && i + 1 == levels.len()) {
            return bad(
                "a wildcard takes a whole level: + for one level, # as the last level for the rest",
            );
        }
    }
    Ok(())
}

impl KindSpec for MqttBroker {
    const KIND: &'static str = "mqtt_broker";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::OptionalLogin;
    type Params = MqttBrokerParams;

    fn validate(p: &MqttBrokerParams) -> Result<(), ParamError> {
        validate_port(p.port)?;
        validate_tls(p.security.common(), &p.tls_fingerprint, &p.server_name)?;
        validate_login_use(p.authenticate, p.security.common(), p.allow_plaintext_login)?;
        validate_wait(p.wait_ms)?;
        validate_topic("round_trip_topic", &p.round_trip_topic, false)
    }

    fn identity(p: &MqttBrokerParams) -> String {
        format!("mqtt_broker:{}", port_of(p.port, p.security))
    }

    fn build(p: MqttBrokerParams) -> Box<dyn Sensor> {
        Box::new(BrokerSensor(p))
    }
}

struct BrokerSensor(MqttBrokerParams);

/// Words for a certificate and protocol found on the connection, and the channels.
fn tls_reading(
    reply: &MqttReply,
    check: bool,
    now: i64,
) -> (Vec<ChannelValue>, Option<Health>, Option<String>) {
    let cert = certificate(&reply.peer_chain, check, now);
    let mut text = tls_text(&reply.protocol);
    if let (Some(c), Some(_)) = (&cert.message, cert.verdict) {
        text = Some(match text {
            Some(t) => format!("{t}, {c}"),
            None => c.clone(),
        });
    }
    (cert.channels, cert.verdict, text)
}

#[async_trait]
impl Sensor for BrokerSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let conn = Connection {
            security: p.security,
            port: p.port,
            authenticate: p.authenticate,
            verify_tls: p.verify_tls,
            tls_fingerprint: &p.tls_fingerprint,
            server_name: &p.server_name,
        };
        let nonce = match crate::proto::winrm::random_bytes::<8>() {
            Ok(n) => n.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let action = if p.round_trip {
            MqttAction::RoundTrip {
                topic: p.round_trip_topic.clone(),
                payload: format!("probeward {nonce}").into_bytes(),
            }
        } else {
            MqttAction::Connect
        };
        let req = match conn.request(ctx, &previous, action, Duration::from_millis(p.wait_ms)) {
            Ok(r) => r,
            Err(out) => return out,
        };
        let reply = match ctx.clients.mqtt.run(&req).await {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let mut channels = vec![ChannelValue::new(
            "connect_ms",
            ms(reply.connect + reply.session),
        )];
        let mut message = format!("connected in {:.0} ms", ms(reply.connect + reply.session));
        let mut verdict = None;
        if p.round_trip {
            match &reply.message {
                Some((_, took)) => {
                    channels.push(ChannelValue::new("round_trip_ms", ms(*took)));
                    message.push_str(&format!("; round trip {:.0} ms", ms(*took)));
                }
                None => {
                    channels.push(ChannelValue::unknown("round_trip_ms"));
                    verdict = Some(Health::Down);
                    message.push_str(&format!(
                        "; the message published to {:?} did not come back within {} ms; the \
                         account may not be allowed to publish or subscribe there",
                        p.round_trip_topic, p.wait_ms
                    ));
                }
            }
        }
        let (cert_channels, cert_verdict, tls) =
            tls_reading(&reply, p.check_certificate, ctx.now.timestamp());
        channels.extend(cert_channels);
        if let Some(t) = tls {
            message.push_str(&format!("; {t}"));
        }
        PollOutput::ok(
            channels,
            worst(verdict, cert_verdict),
            Some(message),
            previous,
        )
    }
}

// ------------------------------------------------------------------ mqtt_topic

/// Parameters of the `mqtt_topic` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MqttTopicParams {
    /// The topic or topic filter to subscribe to; `+` stands for one level and a final `#` for
    /// the rest. The first message to arrive is the one read.
    pub topic: String,
    /// TCP port. Defaults to 1883, or 8883 with `security` `tls`.
    #[serde(default)]
    pub port: Option<u16>,
    /// `none` or `tls`.
    #[serde(default)]
    pub security: MqttSecurity,
    /// Sign in with the login credential. Without it the connection is anonymous.
    #[serde(default)]
    pub authenticate: bool,
    /// Allow `authenticate` without `tls`, which sends the password in the clear.
    #[serde(default)]
    pub allow_plaintext_login: bool,
    /// How long to wait for a message after subscribing, in milliseconds. No message in that
    /// time makes the sensor Down. A broker keeps and delivers retained messages at once; a
    /// topic that is published to now and then needs a longer wait or `skip_retained` off.
    #[serde(default = "default_wait")]
    pub wait_ms: u64,
    /// Do not count a message the broker kept (retained) and delivered on subscribing; wait
    /// for one that is published afterwards. Without it a stale retained message makes a dead
    /// publisher look alive.
    #[serde(default)]
    pub skip_retained: bool,
    /// Where the number is, when the payload is JSON: a JSON Pointer (`/sensor/temp`) or a simple
    /// path (`sensor.temp`, `readings[0]`). Without it the payload itself is read as a number
    /// (`21.5`), and the value is left unknown when it is not one.
    #[serde(default)]
    pub value_path: Option<String>,
    /// Multiply the number by this.
    #[serde(default = "default_scale")]
    pub scale: f64,
    /// The name shown for the value channel. Defaults to `Value`.
    #[serde(default)]
    pub value_name: Option<String>,
    /// The unit of the value, for example `degC`, `%`, `W`.
    #[serde(default)]
    pub value_unit: Option<String>,
    /// Where the time the message was made is, when the payload is JSON, as a path like
    /// `value_path`. A number is Unix time in seconds or, from 100 billion on, in milliseconds;
    /// text is read as RFC 3339 (`2026-11-30T10:15:00Z`). The age is reported in seconds.
    #[serde(default)]
    pub age_path: Option<String>,
    /// The payload itself is the time, in the formats of `age_path`.
    #[serde(default)]
    pub age_from_payload: bool,
    /// Verify the server certificate against the system trust store. Turn off only for
    /// internal certificate authorities that the probe host does not trust.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// Trust exactly the one certificate with this SHA-256 fingerprint, whatever its chain,
    /// dates or name say; then `verify_tls` is not needed.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
    /// The name to send (SNI) and to check the certificate against. Defaults to the device's
    /// host name, or its address when it has none.
    #[serde(default)]
    pub server_name: Option<String>,
    /// With TLS, also report how many days the server's certificate, and the earliest
    /// certificate in the chain it sent, remain valid.
    #[serde(default = "default_true")]
    pub check_certificate: bool,
}

pub struct MqttTopic;

impl KindSpec for MqttTopic {
    const KIND: &'static str = "mqtt_topic";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::OptionalLogin;
    type Params = MqttTopicParams;
    const DECLARES_CHANNELS: bool = true;

    fn declared_channels(p: &MqttTopicParams) -> Vec<ChannelDescriptor> {
        vec![ChannelDescriptor::new(
            "value",
            p.value_name.as_deref().unwrap_or("Value"),
            p.value_unit.as_deref().unwrap_or_default(),
        )]
    }

    fn validate(p: &MqttTopicParams) -> Result<(), ParamError> {
        validate_port(p.port)?;
        validate_tls(p.security.common(), &p.tls_fingerprint, &p.server_name)?;
        validate_login_use(p.authenticate, p.security.common(), p.allow_plaintext_login)?;
        validate_wait(p.wait_ms)?;
        validate_topic("topic", &p.topic, true)?;
        for (field, path) in [("value_path", &p.value_path), ("age_path", &p.age_path)] {
            if let Some(path) = path {
                parse_path(path).map_err(|m| ParamError::field(field, format!("path {m}")))?;
            }
        }
        if p.age_path.is_some() && p.age_from_payload {
            return Err(ParamError::field(
                "age_from_payload",
                "cannot be used together with age_path: the time is in one place",
            ));
        }
        if !p.scale.is_finite() || p.scale == 0.0 {
            return Err(ParamError::field("scale", "must be a non-zero number"));
        }
        if p.value_name
            .as_deref()
            .is_some_and(|n| n.chars().count() > 80)
        {
            return Err(ParamError::field("value_name", "at most 80 characters"));
        }
        Ok(())
    }

    fn identity(p: &MqttTopicParams) -> String {
        format!("mqtt_topic:{}:{}", port_of(p.port, p.security), p.topic)
    }

    fn build(p: MqttTopicParams) -> Box<dyn Sensor> {
        Box::new(TopicSensor(p))
    }
}

struct TopicSensor(MqttTopicParams);

/// A point in time written the way a device writes one: Unix seconds or milliseconds, or text in
/// RFC 3339. Returns milliseconds since the epoch.
pub(crate) fn time_ms(v: &Value) -> Option<i64> {
    let from_number = |n: f64| {
        if !n.is_finite() || n <= 0.0 {
            return None;
        }
        Some(if n >= 1e11 {
            n as i64
        } else {
            (n * 1000.0) as i64
        })
    };
    match v {
        Value::Number(n) => from_number(n.as_f64()?),
        Value::String(s) => {
            let s = s.trim();
            s.parse::<f64>().ok().and_then(from_number).or_else(|| {
                chrono::DateTime::parse_from_rfc3339(s)
                    .ok()
                    .map(|t| t.timestamp_millis())
            })
        }
        _ => None,
    }
}

/// The text of a payload, for finding a number or a time in it.
fn text_of(m: &MqttMessage) -> String {
    String::from_utf8_lossy(&m.payload).trim().to_owned()
}

/// What a payload yields at a path, or why it does not.
fn at_path(doc: &Result<Value, String>, steps: &[Step], path: &str) -> Result<Value, String> {
    let doc = doc.as_ref().map_err(Clone::clone)?;
    resolve(doc, steps)
        .cloned()
        .ok_or_else(|| format!("{path} is not in the payload"))
}

#[async_trait]
impl Sensor for TopicSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let conn = Connection {
            security: p.security,
            port: p.port,
            authenticate: p.authenticate,
            verify_tls: p.verify_tls,
            tls_fingerprint: &p.tls_fingerprint,
            server_name: &p.server_name,
        };
        let action = MqttAction::Subscribe {
            filter: p.topic.clone(),
            skip_retained: p.skip_retained,
        };
        let req = match conn.request(ctx, &previous, action, Duration::from_millis(p.wait_ms)) {
            Ok(r) => r,
            Err(out) => return out,
        };
        let reply = match ctx.clients.mqtt.run(&req).await {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let connect_ms = ms(reply.connect + reply.session);
        let mut channels = vec![ChannelValue::new("connect_ms", connect_ms)];
        let (cert_channels, cert_verdict, tls) =
            tls_reading(&reply, p.check_certificate, ctx.now.timestamp());
        let mut out_message;
        let mut verdict = None;
        match &reply.message {
            None => {
                channels.push(ChannelValue::new("message_received", 0.0));
                for key in ["message_wait_ms", "age_s", "retained", "value"] {
                    channels.push(ChannelValue::unknown(key));
                }
                verdict = Some(Health::Down);
                out_message = format!("no message on {:?} within {} ms", p.topic, p.wait_ms);
                if p.skip_retained {
                    out_message.push_str(" (retained messages are skipped)");
                }
            }
            Some((m, waited)) => {
                channels.push(ChannelValue::new("message_received", 1.0));
                channels.push(ChannelValue::new("message_wait_ms", ms(*waited)));
                channels.push(ChannelValue::new(
                    "retained",
                    f64::from(u8::from(m.retained)),
                ));
                let mut problems = Vec::new();
                let text = text_of(m);
                let doc: Result<Value, String> =
                    serde_json::from_str(&text).map_err(|_| "the payload is not JSON".to_owned());
                // The value.
                let value = match &p.value_path {
                    Some(path) => {
                        let steps = parse_path(path).unwrap_or_default();
                        at_path(&doc, &steps, path).and_then(|v| {
                            to_number(&v).ok_or_else(|| format!("{path} is not a number"))
                        })
                    }
                    None => text
                        .parse::<f64>()
                        .ok()
                        .filter(|v| v.is_finite())
                        .ok_or_else(|| "the payload is not a number".to_owned()),
                };
                match value {
                    Ok(v) => channels.push(ChannelValue::new("value", v * p.scale)),
                    Err(why) => {
                        channels.push(ChannelValue::unknown("value"));
                        // Without a path the payload may simply not be a number: a presence check.
                        if p.value_path.is_some() {
                            problems.push(why);
                        }
                    }
                }
                // The age.
                let stamp =
                    if let Some(path) = &p.age_path {
                        let steps = parse_path(path).unwrap_or_default();
                        Some(at_path(&doc, &steps, path).and_then(|v| {
                            time_ms(&v).ok_or_else(|| format!("{path} is not a time"))
                        }))
                    } else if p.age_from_payload {
                        Some(
                            time_ms(&Value::String(text.clone()))
                                .ok_or_else(|| "the payload is not a time".to_owned()),
                        )
                    } else {
                        None
                    };
                match stamp {
                    Some(Ok(t)) => channels.push(ChannelValue::new(
                        "age_s",
                        (ctx.now.timestamp_millis() - t) as f64 / 1000.0,
                    )),
                    Some(Err(why)) => {
                        channels.push(ChannelValue::unknown("age_s"));
                        problems.push(why);
                    }
                    None => channels.push(ChannelValue::unknown("age_s")),
                }
                out_message = format!(
                    "message on {:?} after {:.0} ms{}",
                    m.topic,
                    ms(*waited),
                    if m.retained { " (retained)" } else { "" }
                );
                if !problems.is_empty() {
                    verdict = Some(Health::Down);
                    out_message.push_str(&format!("; {}", problems.join("; ")));
                }
            }
        }
        channels.extend(cert_channels);
        if let Some(t) = tls {
            out_message.push_str(&format!("; {t}"));
        }
        PollOutput::ok(
            channels,
            worst(verdict, cert_verdict),
            Some(out_message),
            previous,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn times_in_the_formats_devices_use() {
        assert_eq!(time_ms(&json!(1_700_000_000)), Some(1_700_000_000_000));
        assert_eq!(
            time_ms(&json!(1_700_000_000_123i64)),
            Some(1_700_000_000_123)
        );
        assert_eq!(time_ms(&json!("1700000000.5")), Some(1_700_000_000_500));
        assert_eq!(
            time_ms(&json!("2023-11-14T22:13:20Z")),
            Some(1_700_000_000_000)
        );
        assert_eq!(time_ms(&json!("yesterday")), None);
        assert_eq!(time_ms(&json!(0)), None);
        assert_eq!(time_ms(&json!(true)), None);
    }

    #[test]
    fn topics_and_filters() {
        assert!(validate_topic("t", "a/+/c", true).is_ok());
        assert!(validate_topic("t", "a/#", true).is_ok());
        assert!(validate_topic("t", "#", true).is_ok());
        assert!(validate_topic("t", "a/#/c", true).is_err());
        assert!(validate_topic("t", "a+/c", true).is_err());
        assert!(validate_topic("t", "", true).is_err());
        assert!(validate_topic("t", "a/+", false).is_err());
        assert!(validate_topic("t", "a/b", false).is_ok());
    }
}
