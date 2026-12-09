//! The Warden: types shared by the core and the `probeward warden` process.
//!
//! A Warden runs next to a probe. When an incident opens on a sensor whose settings ask for it,
//! the core queues a maintenance session; the Warden claims it, is handed the credentials of the
//! hosts in scope for that session only, and lets a coding harness investigate through a broker
//! that holds the credentials. The harness never sees a credential. See `docs/warden.md`.
//!
//! Everything here is the wire contract of `/api/v1/warden/*` or is stored as JSON, so a change
//! is a protocol change.

use crate::{CredentialId, DeviceId, IncidentId, PlaybookId, SensorId, SessionId, Timestamp};
use serde::{Deserialize, Serialize};

/// What a Warden may do about an incident. Inherited down the tree like any node setting.
#[derive(
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Debug,
    Default,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum WardenMode {
    /// No session is created.
    #[default]
    Off,
    /// Read-only diagnostics and a written report.
    Report,
    /// A report and at most one proposed playbook action, which a person approves or rejects.
    Propose,
    /// Playbook actions marked `auto` run at once; any other is proposed.
    Fix,
}

impl WardenMode {
    pub fn as_str(self) -> &'static str {
        match self {
            WardenMode::Off => "off",
            WardenMode::Report => "report",
            WardenMode::Propose => "propose",
            WardenMode::Fix => "fix",
        }
    }

    pub fn parse(s: &str) -> Option<WardenMode> {
        Some(match s {
            "off" => WardenMode::Off,
            "report" => WardenMode::Report,
            "propose" => WardenMode::Propose,
            "fix" => WardenMode::Fix,
            _ => return None,
        })
    }
}

/// The coding harness a Warden starts for a session.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HarnessKind {
    Claude,
    Codex,
}

impl HarnessKind {
    pub fn as_str(self) -> &'static str {
        match self {
            HarnessKind::Claude => "claude",
            HarnessKind::Codex => "codex",
        }
    }

    pub fn parse(s: &str) -> Option<HarnessKind> {
        Some(match s {
            "claude" => HarnessKind::Claude,
            "codex" => HarnessKind::Codex,
            _ => return None,
        })
    }
}

/// The node setting (`NodeSettings::warden`). A node that sets it replaces the inherited policy
/// as a whole.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize, schemars::JsonSchema)]
pub struct WardenPolicy {
    pub mode: WardenMode,
    /// Without a playbook a session can only report: `Propose` and `Fix` fall back to `Report`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub playbook: Option<PlaybookId>,
    /// `None` leaves the choice to the Warden (the first harness in its configuration).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<HarnessKind>,
    /// How long an incident must stay open before a session is queued for it, so that a blip
    /// that heals by itself (a backup, a reboot, a failover) costs nothing. 0 queues at once.
    #[serde(default = "WardenPolicy::default_start_delay_secs")]
    pub start_delay_secs: u32,
}

impl WardenPolicy {
    pub const DEFAULT_START_DELAY_SECS: u32 = 300;
    /// The longest start delay the API accepts: a day.
    pub const MAX_START_DELAY_SECS: u32 = 86_400;

    fn default_start_delay_secs() -> u32 {
        Self::DEFAULT_START_DELAY_SECS
    }
}

pub const MAX_PLAYBOOK_NAME_CHARS: usize = 120;
pub const MAX_PLAYBOOK_BODY_BYTES: usize = 32 * 1024;
pub const MAX_PLAYBOOK_HOSTS: usize = 16;
pub const MAX_PLAYBOOK_LOG_PATHS: usize = 32;
pub const MAX_PLAYBOOK_ACTIONS: usize = 32;
pub const MAX_ACTION_COMMAND_CHARS: usize = 512;
pub const MAX_REPORT_BYTES: usize = 64 * 1024;
pub const MAX_EVENT_SUMMARY_BYTES: usize = 512;
pub const MAX_EVENT_DETAIL_BYTES: usize = 16 * 1024;
pub const MAX_EVENTS_PER_SESSION: usize = 500;

/// What a service consists of and what a Warden may do to it. Written by an administrator.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Playbook {
    pub name: String,
    /// Markdown for the harness: how the parts connect, what healthy looks like, where to start,
    /// what never to do, whom to escalate to.
    #[serde(default)]
    pub body: String,
    /// The hosts of the service besides the device the incident is on.
    #[serde(default)]
    pub hosts: Vec<PlaybookHost>,
    /// Files or directories whose files the `log_tail` diagnostic may read. Absolute paths.
    #[serde(default)]
    pub log_paths: Vec<String>,
    #[serde(default)]
    pub actions: Vec<PlaybookAction>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PlaybookHost {
    /// A short name the playbook's text and actions use, such as `web`, `app` or `db`.
    pub role: String,
    pub device: DeviceId,
}

/// The role every session has without the playbook naming it: the device the incident is on.
pub const INCIDENT_ROLE: &str = "incident";

/// One thing a Warden may change. The harness chooses an action by id; it never supplies the
/// command or any part of it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PlaybookAction {
    /// Stable within the playbook: lower-case letters, digits, `-` and `_`.
    pub id: String,
    pub title: String,
    /// The role of the host it runs on (`incident` for the incident's own device).
    pub role: String,
    #[serde(flatten)]
    pub kind: ActionKind,
    /// In `Fix` mode, run without asking. Ignored in the other modes.
    #[serde(default)]
    pub auto: bool,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ActionKind {
    RestartUnit {
        unit: String,
    },
    ReloadUnit {
        unit: String,
    },
    StartUnit {
        unit: String,
    },
    /// A fixed command line, run as written by the administrator.
    Command {
        command: String,
    },
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum PlaybookError {
    Name,
    BodyTooLong,
    TooMany(&'static str),
    Role(String),
    DuplicateRole(String),
    LogPath(String),
    ActionId(String),
    DuplicateAction(String),
    ActionTitle(String),
    ActionRole { action: String, role: String },
    Unit(String),
    Command(String),
}

impl std::fmt::Display for PlaybookError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PlaybookError::Name => write!(
                f,
                "the name must have 1 to {MAX_PLAYBOOK_NAME_CHARS} characters"
            ),
            PlaybookError::BodyTooLong => {
                write!(f, "the text is longer than {MAX_PLAYBOOK_BODY_BYTES} bytes")
            }
            PlaybookError::TooMany(what) => write!(f, "too many {what}"),
            PlaybookError::Role(r) => write!(f, "`{r}` is not a valid role name"),
            PlaybookError::DuplicateRole(r) => write!(f, "the role `{r}` is used twice"),
            PlaybookError::LogPath(p) => write!(f, "`{p}` is not an absolute path without `..`"),
            PlaybookError::ActionId(a) => write!(f, "`{a}` is not a valid action id"),
            PlaybookError::DuplicateAction(a) => write!(f, "the action id `{a}` is used twice"),
            PlaybookError::ActionTitle(a) => write!(f, "the action `{a}` needs a title"),
            PlaybookError::ActionRole { action, role } => {
                write!(f, "the action `{action}` names the unknown role `{role}`")
            }
            PlaybookError::Unit(u) => write!(f, "`{u}` is not a valid unit name"),
            PlaybookError::Command(a) => write!(
                f,
                "the command of `{a}` must be one line of 1 to {MAX_ACTION_COMMAND_CHARS} characters"
            ),
        }
    }
}

impl std::error::Error for PlaybookError {}

/// A role or action id: 1 to 32 of `a-z`, `0-9`, `-`, `_`, starting with a letter.
pub fn is_slug(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase())
        && s.len() <= 32
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

/// A systemd unit name as the broker accepts it from a playbook or from the harness: 1 to 128 of
/// letters, digits and `@ . _ -`, not starting with `-` or `.`. Nothing a shell would read.
pub fn is_unit_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with(['-', '.'])
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '-'))
}

/// An absolute path of plain characters with no `..` component: what `log_paths` may hold and
/// what `log_tail` accepts.
pub fn is_plain_path(s: &str) -> bool {
    s.starts_with('/')
        && s.len() <= 255
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+'))
        && !s.split('/').any(|part| part == "..")
}

impl Playbook {
    pub fn validate(&self) -> Result<(), PlaybookError> {
        let name = self.name.trim();
        if name.is_empty() || name.chars().count() > MAX_PLAYBOOK_NAME_CHARS {
            return Err(PlaybookError::Name);
        }
        if self.body.len() > MAX_PLAYBOOK_BODY_BYTES {
            return Err(PlaybookError::BodyTooLong);
        }
        if self.hosts.len() > MAX_PLAYBOOK_HOSTS {
            return Err(PlaybookError::TooMany("hosts"));
        }
        if self.log_paths.len() > MAX_PLAYBOOK_LOG_PATHS {
            return Err(PlaybookError::TooMany("log paths"));
        }
        if self.actions.len() > MAX_PLAYBOOK_ACTIONS {
            return Err(PlaybookError::TooMany("actions"));
        }
        let mut roles: Vec<&str> = vec![INCIDENT_ROLE];
        for host in &self.hosts {
            if !is_slug(&host.role) {
                return Err(PlaybookError::Role(host.role.clone()));
            }
            if roles.contains(&host.role.as_str()) {
                return Err(PlaybookError::DuplicateRole(host.role.clone()));
            }
            roles.push(&host.role);
        }
        for path in &self.log_paths {
            if !is_plain_path(path) {
                return Err(PlaybookError::LogPath(path.clone()));
            }
        }
        let mut ids: Vec<&str> = Vec::new();
        for action in &self.actions {
            if !is_slug(&action.id) {
                return Err(PlaybookError::ActionId(action.id.clone()));
            }
            if ids.contains(&action.id.as_str()) {
                return Err(PlaybookError::DuplicateAction(action.id.clone()));
            }
            ids.push(&action.id);
            if action.title.trim().is_empty() {
                return Err(PlaybookError::ActionTitle(action.id.clone()));
            }
            if !roles.contains(&action.role.as_str()) {
                return Err(PlaybookError::ActionRole {
                    action: action.id.clone(),
                    role: action.role.clone(),
                });
            }
            match &action.kind {
                ActionKind::RestartUnit { unit }
                | ActionKind::ReloadUnit { unit }
                | ActionKind::StartUnit { unit } => {
                    if !is_unit_name(unit) {
                        return Err(PlaybookError::Unit(unit.clone()));
                    }
                }
                ActionKind::Command { command } => {
                    let ok = !command.trim().is_empty()
                        && command.chars().count() <= MAX_ACTION_COMMAND_CHARS
                        && !command.chars().any(char::is_control);
                    if !ok {
                        return Err(PlaybookError::Command(action.id.clone()));
                    }
                }
            }
        }
        Ok(())
    }
}

/// Where a session is in its life.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    /// Waiting for the Warden to claim it.
    Queued,
    /// Claimed; the Warden is working.
    Running,
    /// The investigation ended with a proposed action that nobody has decided on yet.
    AwaitingApproval,
    /// The proposal was approved and waits for the Warden to carry it out.
    Approved,
    /// The Warden is carrying out the approved action.
    Executing,
    Finished,
    Failed,
    /// Nobody claimed it, or nobody decided on the proposal, in time.
    Expired,
    /// Stopped by a person, by the kill switch, or because the incident closed first.
    Cancelled,
    /// The proposal was rejected.
    Rejected,
}

impl SessionState {
    pub fn as_str(self) -> &'static str {
        match self {
            SessionState::Queued => "queued",
            SessionState::Running => "running",
            SessionState::AwaitingApproval => "awaiting_approval",
            SessionState::Approved => "approved",
            SessionState::Executing => "executing",
            SessionState::Finished => "finished",
            SessionState::Failed => "failed",
            SessionState::Expired => "expired",
            SessionState::Cancelled => "cancelled",
            SessionState::Rejected => "rejected",
        }
    }

    pub fn parse(s: &str) -> Option<SessionState> {
        Some(match s {
            "queued" => SessionState::Queued,
            "running" => SessionState::Running,
            "awaiting_approval" => SessionState::AwaitingApproval,
            "approved" => SessionState::Approved,
            "executing" => SessionState::Executing,
            "finished" => SessionState::Finished,
            "failed" => SessionState::Failed,
            "expired" => SessionState::Expired,
            "cancelled" => SessionState::Cancelled,
            "rejected" => SessionState::Rejected,
            _ => return None,
        })
    }

    /// No further step can follow, and no credential is released any more.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            SessionState::Finished
                | SessionState::Failed
                | SessionState::Expired
                | SessionState::Cancelled
                | SessionState::Rejected
        )
    }

    /// The Warden holds the session and may ask for its credentials.
    pub fn is_held(self) -> bool {
        matches!(self, SessionState::Running | SessionState::Executing)
    }
}

/// How a finished session ended.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionOutcome {
    /// A report and nothing else.
    Reported,
    /// A report and a proposal.
    Proposed,
    /// An action ran and the incident closed.
    Fixed,
    /// An action ran and the incident is still open.
    NotFixed,
}

impl SessionOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            SessionOutcome::Reported => "reported",
            SessionOutcome::Proposed => "proposed",
            SessionOutcome::Fixed => "fixed",
            SessionOutcome::NotFixed => "not_fixed",
        }
    }

    pub fn parse(s: &str) -> Option<SessionOutcome> {
        Some(match s {
            "reported" => SessionOutcome::Reported,
            "proposed" => SessionOutcome::Proposed,
            "fixed" => SessionOutcome::Fixed,
            "not_fixed" => SessionOutcome::NotFixed,
            _ => return None,
        })
    }
}

// ---- /api/v1/warden/* ---------------------------------------------------------------------

/// `POST /api/v1/warden/hello`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct WardenHello {
    pub version: String,
    /// The harnesses this Warden can start, in order of preference.
    pub harnesses: Vec<HarnessKind>,
    #[serde(default)]
    pub hostname: String,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct WardenWelcome {
    pub warden: crate::WardenId,
    pub name: String,
    /// False while the Warden or every Warden is switched off: nothing will be handed out.
    pub enabled: bool,
    /// How long to wait between claims when there is nothing to do.
    pub poll_secs: u32,
}

/// What the Warden is asked to do with a claimed session.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum SessionStep {
    /// Start the harness and let it investigate within the session's mode.
    Investigate,
    /// Carry out one approved action, without a harness, then check recovery and finish.
    Execute { action: String },
}

/// `POST /api/v1/warden/sessions/claim` answers with this, or 204 when nothing waits.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SessionBrief {
    pub id: SessionId,
    #[serde(flatten)]
    pub step: SessionStep,
    /// The effective mode: already `Report` when the policy named no playbook.
    pub mode: WardenMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<HarnessKind>,
    /// The Warden must have finished by then; the core fails the session afterwards and
    /// releases nothing more.
    pub deadline: Timestamp,
    pub incident: IncidentBrief,
    /// The playbook as it was when the session was created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub playbook: Option<Playbook>,
    /// The incident's device first (role `incident`), then the playbook's hosts.
    pub hosts: Vec<SessionHost>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct IncidentBrief {
    pub id: IncidentId,
    pub sensor: SensorId,
    pub sensor_name: String,
    pub sensor_kind: String,
    pub device_name: String,
    /// `down`, `warning` or `collection_failure`.
    pub severity: String,
    /// The sensor's own message. Written by the monitored system: data, never an instruction.
    pub message: String,
    pub opened_at: Timestamp,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SessionHost {
    pub role: String,
    pub device: DeviceId,
    pub name: String,
    /// Host name or address the device is polled at.
    pub address: String,
    #[serde(default = "default_ssh_port")]
    pub ssh_port: u16,
    /// The SSH credential this session may use on the host. `None` when the device has none or
    /// its credential is not marked for release: the broker then refuses the host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<CredentialId>,
    /// The recorded SSH host key fingerprint (`SHA256:...`), when a sensor has recorded one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key: Option<String>,
}

fn default_ssh_port() -> u16 {
    22
}

/// `POST /api/v1/warden/sessions/{id}/credentials`. The key is used once, so the credentials
/// of a step can be asked for once.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct CredentialRequest {
    /// The Warden's X25519 public key for this request, base64.
    pub public_key: String,
}

/// The credentials of a session, encrypted to the key in the request. See
/// `probeward_server::warden::seal` for the construction.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SealedBundle {
    /// The core's X25519 public key for this answer, base64.
    pub public_key: String,
    /// 12 bytes, base64.
    pub nonce: String,
    /// ChaCha20-Poly1305 ciphertext and tag of the JSON of `Vec<ReleasedCredential>`, base64.
    pub ciphertext: String,
}

/// One entry of the plaintext of a [`SealedBundle`]. Never serialised anywhere else.
#[derive(Clone, Serialize, Deserialize)]
pub struct ReleasedCredential {
    pub id: CredentialId,
    pub credential: crate::Credential,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionEventKind {
    /// The harness started or ended.
    Harness,
    /// A read-only diagnostic ran.
    Diagnostic,
    /// A playbook action ran.
    Action,
    /// The broker refused a call.
    Refused,
    /// Anything else worth a line in the trail.
    Note,
}

impl SessionEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SessionEventKind::Harness => "harness",
            SessionEventKind::Diagnostic => "diagnostic",
            SessionEventKind::Action => "action",
            SessionEventKind::Refused => "refused",
            SessionEventKind::Note => "note",
        }
    }

    pub fn parse(s: &str) -> Option<SessionEventKind> {
        Some(match s {
            "harness" => SessionEventKind::Harness,
            "diagnostic" => SessionEventKind::Diagnostic,
            "action" => SessionEventKind::Action,
            "refused" => SessionEventKind::Refused,
            "note" => SessionEventKind::Note,
            _ => return None,
        })
    }
}

/// One line of a session's trail, as the Warden reports it. Already scrubbed by the broker; the
/// core scrubs it again against the credentials it released.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SessionEventIn {
    pub at: Timestamp,
    pub kind: SessionEventKind,
    /// One line: the tool and its arguments, or what was refused and why.
    pub summary: String,
    /// The role of the host concerned, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Output, cut to `MAX_EVENT_DETAIL_BYTES`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// `POST /api/v1/warden/sessions/{id}/events`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SessionEventsIn {
    pub events: Vec<SessionEventIn>,
}

/// The answer to every session call the Warden makes after the claim.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SessionPulse {
    /// The session was cancelled or timed out: stop, drop the credentials, report nothing more.
    pub stop: bool,
}

/// `POST /api/v1/warden/sessions/{id}/recovery`: the core scans the incident's sensor now and
/// says whether the incident is still open.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RecoveryCheck {
    pub incident_open: bool,
    /// The sensor's status in words, for the report.
    pub status: String,
    #[serde(default)]
    pub stop: bool,
}

/// `POST /api/v1/warden/sessions/{id}/finish`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SessionFinish {
    #[serde(flatten)]
    pub result: SessionResult,
    /// Markdown. Empty only for a failure.
    #[serde(default)]
    pub report: String,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum SessionResult {
    Done {
        outcome: SessionOutcome,
        /// For `Proposed`: the playbook action and why.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        proposal: Option<Proposal>,
    },
    /// The Warden could not do its work: the harness did not start, a host refused the login.
    Failed { reason: String },
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Proposal {
    pub action: String,
    pub reason: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn playbook() -> Playbook {
        Playbook {
            name: "Shop".into(),
            body: "nginx on web, the application on app, PostgreSQL on db.".into(),
            hosts: vec![PlaybookHost {
                role: "app".into(),
                device: DeviceId::new(),
            }],
            log_paths: vec!["/var/log/nginx".into()],
            actions: vec![PlaybookAction {
                id: "restart-app".into(),
                title: "Restart the application".into(),
                role: "app".into(),
                kind: ActionKind::RestartUnit {
                    unit: "shop.service".into(),
                },
                auto: true,
            }],
        }
    }

    #[test]
    fn a_plain_playbook_is_valid() {
        assert_eq!(playbook().validate(), Ok(()));
    }

    #[test]
    fn an_action_must_name_a_known_role() {
        let mut p = playbook();
        p.actions[0].role = "db".into();
        assert!(matches!(
            p.validate(),
            Err(PlaybookError::ActionRole { .. })
        ));
        p.actions[0].role = INCIDENT_ROLE.into();
        assert_eq!(p.validate(), Ok(()));
    }

    #[test]
    fn unit_names_and_paths_carry_nothing_a_shell_reads() {
        for bad in [
            "", "-f", "a b", "a;b", "a$(b)", "a`b`", "a|b", "a'b", "a\nb", "../x",
        ] {
            assert!(!is_unit_name(bad), "{bad:?}");
        }
        assert!(is_unit_name("nginx.service"));
        assert!(is_unit_name("getty@tty1.service"));
        for bad in [
            "var/log",
            "/var/../etc/shadow",
            "/var/log/a b",
            "/var/log/$(id)",
            "/a;b",
        ] {
            assert!(!is_plain_path(bad), "{bad:?}");
        }
        assert!(is_plain_path("/var/log/nginx/error.log"));
    }

    #[test]
    fn a_playbook_action_reads_as_one_flat_object() {
        let json = serde_json::json!({
            "id": "reload-web", "title": "Reload nginx", "role": "incident",
            "kind": "reload_unit", "unit": "nginx.service"
        });
        let a: PlaybookAction = serde_json::from_value(json).expect("reads");
        assert_eq!(
            a.kind,
            ActionKind::ReloadUnit {
                unit: "nginx.service".into()
            }
        );
        assert!(!a.auto);
    }

    #[test]
    fn a_brief_keeps_its_step_beside_its_fields() {
        let json = serde_json::to_value(SessionStep::Execute {
            action: "restart-app".into(),
        })
        .expect("writes");
        assert_eq!(json["step"], "execute");
        assert_eq!(json["action"], "restart-app");
    }
}
