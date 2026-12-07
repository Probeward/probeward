use crate::{
    CredentialId, DestinationId, ScheduleChoice, ScheduleId, Timestamp, UserId, WardenPolicy,
};
use serde::{Deserialize, Serialize};

/// Settings that can be set on any tree node (probe, group, device, sensor) and are inherited
/// down the tree. `None` means "not set here, inherit from the parent".
///
/// Resolution: for each field independently, the nearest node on the path from the sensor up to
/// the probe that sets it wins; if none does, the built-in default applies. Clearing an override
/// (setting the field back to `None`) restores the inherited value.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
pub struct NodeSettings {
    /// Scan interval in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_secs: Option<u32>,
    /// Poll timeout in seconds. Always clamped below the effective interval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u32>,
    /// Consecutive failing polls before an incident opens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_count: Option<u32>,
    /// Seconds between repeat notifications while an incident is unacknowledged. 0 disables repeats.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat_interval_secs: Option<u32>,
    /// Concurrent polls allowed against one device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_polls: Option<u32>,
    /// Seconds a device settles after its master check or something it depends on recovers, or
    /// one of its sensors reports a restart. While it settles its sensors other than the master
    /// check do not open new incidents. 0 turns settling off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settle_secs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snmp_credential: Option<CredentialId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_credential: Option<CredentialId>,
    /// A `windows` credential for the WinRM sensors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_credential: Option<CredentialId>,
    /// A `login` credential (user name and password) for the mail and FTP sensors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_credential: Option<CredentialId>,
    /// A `radius` credential for the RADIUS sensor: the shared secret, and the account to log in as.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radius_credential: Option<CredentialId>,
    /// A `vsphere` credential for the VMware sensors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vsphere_credential: Option<CredentialId>,
    /// A `tls_client` credential (client certificate) for the Docker sensor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_credential: Option<CredentialId>,
    /// An `aws` credential for the CloudWatch sensors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_credential: Option<CredentialId>,
    /// A `kubernetes` credential (service account token) for the Kubernetes sensors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubernetes_credential: Option<CredentialId>,
    /// Notification rules. A node that sets this replaces the inherited list as a whole;
    /// `Some(vec![])` means "notify nobody below here".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify: Option<Vec<NotifyRule>>,
    /// Pause is inherited differently from the rest: a sensor is paused when it or any
    /// ancestor has an active pause.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause: Option<Pause>,
    /// A generic `secret` credential (API token, `user:password`) for the sensors that
    /// reach a web API: Proxmox, Redfish, REST and Prometheus sensors, HTTP content checks and
    /// scripts that are handed a secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_credential: Option<CredentialId>,
    /// When the sensors below are polled at all. Outside the schedule nothing is polled and
    /// no incident opens or repeats.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monitoring_schedule: Option<ScheduleChoice>,
    /// What a Warden may do about an incident below. A node that sets it replaces the inherited
    /// policy as a whole; without one anywhere on the path no session is created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warden: Option<WardenPolicy>,
}

impl NodeSettings {
    pub const DEFAULT_INTERVAL_SECS: u32 = 60;
    pub const DEFAULT_TIMEOUT_SECS: u32 = 10;
    pub const DEFAULT_FAILURE_COUNT: u32 = 2;
    pub const DEFAULT_REPEAT_INTERVAL_SECS: u32 = 3600;
    pub const DEFAULT_MAX_CONCURRENT_POLLS: u32 = 4;
    pub const DEFAULT_SETTLE_SECS: u32 = 0;
    /// The largest settling time the API accepts.
    pub const MAX_SETTLE_SECS: u32 = 3600;
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct NotifyRule {
    pub destination: DestinationId,
    /// Page on `Warning` as well as on `Down` and collection failure. Off by default.
    #[serde(default)]
    pub on_warning: bool,
    /// Notify this destination only while the schedule is open. An incident that opens
    /// outside it is delivered, once and marked as delayed, when the schedule opens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<ScheduleId>,
}

/// A pause suspends polling and notifications for its scope. With `until` it is the one-off
/// maintenance window; when it expires the sensor is polled again before health is decided.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Pause {
    /// `None` pauses until resumed by hand.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<UserId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}
