use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use uuid::Uuid;

macro_rules! id_type {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub Uuid);

        impl $name {
            /// A new time-ordered (UUIDv7) identifier.
            pub fn new() -> Self {
                Self(Uuid::now_v7())
            }
        }
        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), self.0)
            }
        }
        impl FromStr for $name {
            type Err = uuid::Error;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Uuid::parse_str(s).map(Self)
            }
        }
        impl schemars::JsonSchema for $name {
            fn schema_name() -> std::borrow::Cow<'static, str> {
                stringify!($name).into()
            }
            fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
                schemars::json_schema!({ "type": "string", "format": "uuid" })
            }
        }
        impl From<Uuid> for $name {
            fn from(u: Uuid) -> Self {
                Self(u)
            }
        }
    };
}

id_type!(ProbeId);
id_type!(GroupId);
id_type!(DeviceId);
id_type!(SensorId);
id_type!(IncidentId);
id_type!(UserId);
id_type!(CredentialId);
id_type!(
    /// A notification destination (an email address list, a webhook, a Discord, Telegram, Slack
    /// or Teams preset).
    DestinationId
);
id_type!(
    /// Identifies one notification event. Delivery retries reuse it so receivers can deduplicate.
    EventId
);

id_type!(
    /// A named, reusable weekly schedule (monitoring or notification hours).
    ScheduleId
);
id_type!(
    /// A one-off or recurring maintenance window attached to a tree node.
    MaintenanceWindowId
);
id_type!(
    /// A registered Warden: the process next to a probe that investigates and repairs.
    WardenId
);
id_type!(
    /// A playbook: what a service consists of and what a Warden may do to it.
    PlaybookId
);
id_type!(
    /// One maintenance session: a Warden working on one incident.
    SessionId
);

/// Stable identifier of a channel within a sensor, e.g. `rtt_ms` or `in_bps`.
///
/// History is keyed by this, never by position or display name, so a template update can
/// rename or reorder channels without relabelling stored data.
#[derive(
    Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Debug, schemars::JsonSchema,
)]
#[serde(transparent)]
pub struct ChannelKey(pub String);

impl ChannelKey {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl fmt::Display for ChannelKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl From<&str> for ChannelKey {
    fn from(s: &str) -> Self {
        Self(s.to_owned())
    }
}
