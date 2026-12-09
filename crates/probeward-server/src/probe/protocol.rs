//! The probe protocol: messages between a remote probe and the core, as JSON text frames on a
//! WebSocket over mutually authenticated TLS. `docs/probe-protocol.md` is the reference; this
//! module is the implementation, and the two must agree.
//!
//! Binary frames carry only update file chunks.

use probeward_engine::{PollId, PollReason};
use probeward_model::{
    Credential, CredentialId, CredentialReference, DeviceId, PollOutcome, SensorId, Timestamp,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::IpAddr;
use uuid::Uuid;

/// The protocol version this build speaks natively.
pub const PROTOCOL_VERSION: u32 = 1;
/// The oldest protocol version this build still accepts from the other side.
pub const MIN_PROTOCOL_VERSION: u32 = 1;

/// A feature a probe announces in its hello: it reads credentials kept in an external store
/// itself, with its own identity, so the core sends it references instead of values. A probe
/// announces it only when it has a store configured.
pub const FEATURE_EXTERNAL_CREDENTIALS: &str = "external_credentials";

pub const PAIR_PATH: &str = "/probe/v1/pair";
pub const SESSION_PATH: &str = "/probe/v1/session";

/// The highest version both ranges contain.
pub fn negotiate(ours: (u32, u32), theirs: (u32, u32)) -> Option<u32> {
    let lo = ours.0.max(theirs.0);
    let hi = ours.1.min(theirs.1);
    (lo <= hi).then_some(hi)
}

/// The release target a probe runs, as named in the update manifest.
///
/// Linux probes report the static musl target whatever they were built with, because that is the
/// file a release ships for them; the core also uses this to tell Windows probes apart.
pub fn this_target() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => "x86_64-pc-windows-gnu",
        ("windows", _) => "windows",
        (_, "x86_64") => "x86_64-unknown-linux-musl",
        (_, "aarch64") => "aarch64-unknown-linux-musl",
        (_, other) => other,
    }
}

// Pairing ----------------------------------------------------------------------------------------

/// Sent by a probe without a certificate on [`PAIR_PATH`].
#[derive(Serialize, Deserialize)]
pub struct PairRequest {
    /// The whole token as the operator pasted it. Only its hash is looked up.
    pub token: String,
    /// PKCS#10 request, DER, base64.
    pub csr: String,
    pub version: String,
    pub target: String,
}

impl std::fmt::Debug for PairRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairRequest")
            .field("version", &self.version)
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PairResponse {
    Paired {
        probe_id: Uuid,
        probe_name: String,
        /// The issued client certificate, DER, base64.
        certificate: String,
        /// The probe CA, DER, base64: the probe pins it from now on.
        ca: String,
        /// The core's clock, for the probe's first clock offset estimate.
        now: Timestamp,
    },
    Refused {
        reason: String,
    },
}

// Session ----------------------------------------------------------------------------------------

/// Refusal codes, so a probe can act on them without parsing the reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalCode {
    IncompatibleVersion,
    Revoked,
    Unknown,
    Replaced,
    Protocol,
}

/// One poll result. `id` and `started` are fixed when the probe polls and never change, however
/// often the sample is sent again.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Sample {
    /// Buffer sequence number on the probe; acknowledgements refer to it.
    pub seq: u64,
    pub id: Uuid,
    pub sensor: SensorId,
    /// The core's poll id when the core asked for this poll; `None` for a poll the probe
    /// scheduled itself while it had no session.
    pub poll: Option<PollId>,
    /// Core time (see the clock rule), whole milliseconds.
    pub started: Timestamp,
    pub finished: Timestamp,
    pub outcome: PollOutcome,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BufferReport {
    pub samples: u64,
    pub bytes: u64,
    pub cap_bytes: u64,
    /// Samples dropped because the buffer was full, since the probe's state was created.
    pub lost: u64,
    pub lost_from: Option<Timestamp>,
    pub lost_until: Option<Timestamp>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProbeMessage {
    Hello {
        min_protocol: u32,
        max_protocol: u32,
        version: String,
        target: String,
        buffer: BufferReport,
        /// The probe's wall clock when it sent this.
        now: Timestamp,
        /// What this probe can do beyond the protocol version, such as
        /// [`FEATURE_EXTERNAL_CREDENTIALS`]. Absent from older probes; unknown names are ignored.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        features: Vec<String>,
    },
    /// The result of a poll the core asked for.
    Result { sample: Sample },
    /// Buffered samples, oldest first. Acknowledged with [`CoreMessage::Ack`].
    Replay { samples: Vec<Sample> },
    Status {
        buffer: BufferReport,
        /// Probe clock minus core clock, as the probe estimates it.
        clock_offset_ms: i64,
        /// Polls skipped because the probe restarted without the core and had no credentials.
        skipped_polls: u64,
    },
    Pong {
        nonce: u64,
        /// The probe's wall clock when it answered.
        now: Timestamp,
    },
    /// The probe wants the update offered.
    UpdateFetch { version: String },
    /// What became of an update attempt. A failure leaves the old binary running.
    UpdateResult {
        version: String,
        ok: bool,
        message: String,
    },
}

/// A sensor assigned to the probe, with everything needed to poll it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AssignedSensor {
    pub id: SensorId,
    pub device: DeviceId,
    pub kind: String,
    pub params: Value,
    pub address: IpAddr,
    pub hostname: Option<String>,
    pub interval_ms: u64,
    pub timeout_ms: u64,
    /// The sensor's fixed offset within its interval, as the core schedules it.
    pub offset_ms: u64,
    /// A pause is in force: do not poll while disconnected.
    pub paused: bool,
    pub snmp_credential: Option<CredentialId>,
    pub ssh_credential: Option<CredentialId>,
    /// This and `secret_credential` are absent from probes and cores that predate them.
    #[serde(default)]
    pub windows_credential: Option<CredentialId>,
    #[serde(default)]
    pub secret_credential: Option<CredentialId>,
    /// Absent from probes and cores that predate the mail and FTP sensors.
    #[serde(default)]
    pub login_credential: Option<CredentialId>,
    /// Absent from probes and cores that predate the RADIUS sensor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub radius_credential: Option<CredentialId>,
    /// Absent from probes and cores that predate the VMware sensors.
    #[serde(default)]
    pub vsphere_credential: Option<CredentialId>,
    /// Absent from probes and cores that predate the Docker sensor.
    #[serde(default)]
    pub tls_client_credential: Option<CredentialId>,
    /// Absent from probes and cores that predate the CloudWatch sensor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_credential: Option<CredentialId>,
    /// Absent from probes and cores that predate the Kubernetes sensors.
    #[serde(default)]
    pub kubernetes_credential: Option<CredentialId>,
    /// How the Windows sensors reach the device. Absent from older cores, which only had WinRM.
    #[serde(default)]
    pub windows_transport: probeward_model::WindowsTransport,
    /// Spans in which the sensor is outside its monitoring schedule or in a window that stops
    /// polling: not polled while disconnected. Sorted, not overlapping. Older probes ignore it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub halted: Vec<HaltSpan>,
}

/// A span `[from, until)` in which a sensor is not polled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaltSpan {
    pub from: Timestamp,
    pub until: Timestamp,
}

/// A credential a sensor of this probe needs. Sent only over the authenticated session, kept
/// only in memory on the probe.
#[derive(Clone, Serialize, Deserialize)]
pub struct AssignedCredential {
    pub id: CredentialId,
    pub credential: Credential,
}

impl std::fmt::Debug for AssignedCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AssignedCredential({}, {:?})", self.id, self.credential)
    }
}

/// A credential kept in an external store, for a probe that reads it itself. Only where to find
/// it: no value. Kept on the probe's disk with the assignment, so a probe that restarts without
/// the core can still poll.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AssignedReference {
    pub id: CredentialId,
    pub reference: CredentialReference,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Assignment {
    pub revision: i64,
    pub sensors: Vec<AssignedSensor>,
    /// Concurrent polls the probe may run at once.
    pub concurrency: u32,
    #[serde(default)]
    pub credentials: Vec<AssignedCredential>,
    /// Sent only to a probe that announced [`FEATURE_EXTERNAL_CREDENTIALS`]; older cores never
    /// send it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<AssignedReference>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CoreMessage {
    Welcome {
        protocol: u32,
        core_version: String,
        probe_id: Uuid,
        probe_name: String,
        /// The core's clock when it sent this.
        now: Timestamp,
    },
    Refused {
        code: RefusalCode,
        reason: String,
        /// Offered even to a probe refused for its version, so it can update itself.
        update: Option<UpdateOffer>,
    },
    /// The full assignment; replaces the previous one.
    Assignment(Assignment),
    /// Poll now. The probe answers with [`ProbeMessage::Result`].
    Poll {
        poll: PollId,
        sensor: SensorId,
        reason: PollReason,
        /// Core time.
        started: Timestamp,
        deadline: Timestamp,
    },
    Cancel {
        sensor: SensorId,
        poll: PollId,
    },
    /// These sequence numbers are safely stored (or deliberately rejected); the probe may
    /// forget them.
    Ack {
        seqs: Vec<SeqRange>,
    },
    Ping {
        nonce: u64,
        now: Timestamp,
    },
    Update(UpdateOffer),
    /// The update file follows in binary frames, then this.
    UpdateEnd {
        version: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeqRange {
    pub from: u64,
    pub to: u64,
}

/// Compress a sorted list of sequence numbers into inclusive ranges.
pub fn ranges(seqs: &mut Vec<u64>) -> Vec<SeqRange> {
    seqs.sort_unstable();
    seqs.dedup();
    let mut out: Vec<SeqRange> = Vec::new();
    for &s in seqs.iter() {
        match out.last_mut() {
            Some(r) if r.to + 1 == s => r.to = s,
            _ => out.push(SeqRange { from: s, to: s }),
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UpdateOffer {
    pub version: String,
    pub target: String,
    /// SHA-256 of the file, lower-case hex. Delivered over the authenticated session, so it is
    /// as trustworthy as the core itself.
    pub sha256: String,
    pub size: u64,
}

/// Whole milliseconds, so a timestamp survives the database's microsecond precision and every
/// JSON round trip unchanged; sample identity depends on it.
pub fn millis(t: Timestamp) -> Timestamp {
    chrono::DateTime::from_timestamp_millis(t.timestamp_millis()).unwrap_or(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_negotiate_to_the_highest_common_one() {
        assert_eq!(negotiate((1, 1), (1, 1)), Some(1));
        assert_eq!(negotiate((1, 3), (1, 2)), Some(2));
        assert_eq!(negotiate((2, 3), (1, 1)), None);
        assert_eq!(negotiate((1, 1), (2, 2)), None);
    }

    /// The core decides from this whether a probe can use native WMI.
    #[test]
    fn the_target_names_the_platform() {
        let t = this_target();
        assert_eq!(cfg!(windows), t.contains("windows"), "{t}");
        #[cfg(all(windows, target_arch = "x86_64"))]
        assert_eq!(t, "x86_64-pc-windows-gnu");
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        assert_eq!(t, "x86_64-unknown-linux-musl");
    }

    #[test]
    fn sequence_numbers_compress_to_ranges() {
        let mut v = vec![5, 1, 2, 3, 9, 8, 3];
        assert_eq!(
            ranges(&mut v),
            vec![
                SeqRange { from: 1, to: 3 },
                SeqRange { from: 5, to: 5 },
                SeqRange { from: 8, to: 9 }
            ]
        );
    }

    #[test]
    fn credentials_do_not_show_in_debug_output() {
        let c = AssignedCredential {
            id: CredentialId::new(),
            credential: Credential::SnmpV2c {
                community: "Sup3rSecret".into(),
            },
        };
        assert!(!format!("{c:?}").contains("Sup3rSecret"));
        let p = PairRequest {
            token: "PWP1-SECRET".into(),
            csr: String::new(),
            version: "1".into(),
            target: "x".into(),
        };
        assert!(!format!("{p:?}").contains("SECRET"));
    }
}
