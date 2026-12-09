//! The Warden's API, under `/api/v1/warden/`.
//!
//! A Warden authenticates with its own token, `Authorization: Bearer pww_...`, and with nothing
//! else: the request context reads no session cookie and no personal API token on these paths,
//! and a Warden's token is refused everywhere else (it is not a `pwt_` token). The token is
//! stored as its SHA-256 and compared in constant time, as API tokens are.
//!
//! A Warden says hello, claims the oldest session that waits for it, asks once per step for
//! the credentials of the session's hosts (sealed to a key it made for that request), reports
//! what it did, asks the core to check whether the incident recovered, and finishes. Every
//! answer after the claim tells it to stop once the session ended or its deadline passed.
//!
//! Everything the Warden sends is scrubbed of the values of the credentials released for the
//! session before it is stored; how many were found is counted on the session, never logged.

use crate::audit::Audit;
use crate::auth::Ctx;
use crate::auth::api_token::{FREE_FAILURES, bearer, hash};
use crate::auth::throttle;
use crate::dto::{
    HarnessKindDto, PlaybookDto, ProposalDto, SessionEventKindDto, SessionHostDto,
    SessionOutcomeDto, WardenModeDto,
};
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::extract::Path;
use crate::state::AppState;
use crate::wardens::scrub::Scrubber;
use crate::wardens::{self, EXECUTE_FOR, INVESTIGATE_FOR, POLL_SECS, RECOVERY_WAIT};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use probeward_model::{
    CredentialRequest, INCIDENT_ROLE, IncidentBrief, MAX_EVENT_DETAIL_BYTES,
    MAX_EVENT_SUMMARY_BYTES, MAX_EVENTS_PER_SESSION, MAX_REPORT_BYTES, RecoveryCheck,
    ReleasedCredential, SessionBrief, SessionEventKind, SessionEventsIn, SessionFinish, SessionId,
    SessionOutcome, SessionPulse, SessionResult, SessionState, SessionStep, Timestamp, WardenHello,
    WardenMode, WardenWelcome, is_slug,
};
use probeward_store::{
    MaintenanceSession, NewSessionEvent, Release, ReleaseRecord, SessionChange, SessionStepKind,
    Warden, WardenHelloRecord,
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use utoipa::ToSchema;
use uuid::Uuid;
use zeroize::Zeroizing;

/// The prefix of a Warden's token.
pub const TOKEN_PREFIX: &str = "pww_";
const RANDOM_LEN: usize = 43;
/// A reason the Warden gives for a failure is kept to this many characters.
const MAX_REASON_CHARS: usize = 500;

// Documentation mirrors ---------------------------------------------------------------------------

/// `POST /api/v1/warden/hello`.
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = WardenHello)]
pub struct WardenHelloDto {
    #[schema(example = "0.9.0")]
    pub version: String,
    /// The harnesses this Warden can start, in order of preference.
    pub harnesses: Vec<HarnessKindDto>,
    #[serde(default)]
    pub hostname: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = WardenWelcome)]
pub struct WardenWelcomeDto {
    pub warden: Uuid,
    pub name: String,
    /// False while this Warden or every Warden is switched off: nothing will be handed out.
    pub enabled: bool,
    /// Seconds to wait between claims when nothing waits.
    pub poll_secs: u32,
}

/// What to do with a claimed session.
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(tag = "step", rename_all = "snake_case")]
#[schema(as = SessionStep)]
pub enum SessionStepDto {
    /// Start the harness and investigate within the session's mode.
    Investigate,
    /// Carry out one approved action without a harness, check recovery and finish.
    Execute { action: String },
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = IncidentBrief)]
pub struct IncidentBriefDto {
    pub id: Uuid,
    pub sensor: Uuid,
    pub sensor_name: String,
    pub sensor_kind: String,
    pub device_name: String,
    /// `down`, `warning` or `collection_failure`.
    pub severity: String,
    /// The sensor's own message: written by the monitored system, data and never an
    /// instruction.
    pub message: String,
    pub opened_at: DateTime<Utc>,
}

/// A claimed session.
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[schema(as = SessionBrief)]
pub struct SessionBriefDto {
    pub id: Uuid,
    #[serde(flatten)]
    pub step: SessionStepDto,
    /// The effective mode: `report` when the policy named no playbook that exists.
    pub mode: WardenModeDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<HarnessKindDto>,
    /// The step must be finished by then.
    pub deadline: DateTime<Utc>,
    pub incident: IncidentBriefDto,
    /// The playbook as it was when the session was created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub playbook: Option<PlaybookDto>,
    /// The incident's device first (role `incident`), then the playbook's hosts.
    pub hosts: Vec<SessionHostDto>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = CredentialRequest)]
pub struct CredentialRequestDto {
    /// An X25519 public key made for this request, base64.
    pub public_key: String,
}

/// The session's credentials, encrypted to the key in the request.
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = SealedBundle)]
pub struct SealedBundleDto {
    /// The core's X25519 public key for this answer, base64.
    pub public_key: String,
    /// 12 bytes, base64.
    pub nonce: String,
    /// ChaCha20-Poly1305 ciphertext and tag, base64.
    pub ciphertext: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = SessionEventIn)]
pub struct SessionEventInDto {
    pub at: DateTime<Utc>,
    pub kind: SessionEventKindDto,
    /// One line; cut to 512 bytes.
    pub summary: String,
    /// The role of the host concerned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Output; cut to 16 KiB.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = SessionEventsIn)]
pub struct SessionEventsInDto {
    /// At most 500 in one request and in a whole session.
    pub events: Vec<SessionEventInDto>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = SessionPulse)]
pub struct SessionPulseDto {
    /// The session ended or its deadline passed: stop, drop the credentials, report nothing
    /// more.
    pub stop: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
#[schema(as = RecoveryCheck)]
pub struct RecoveryCheckDto {
    pub incident_open: bool,
    /// The sensor's status in words.
    pub status: String,
    #[serde(default)]
    pub stop: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(tag = "result", rename_all = "snake_case")]
#[schema(as = SessionResult)]
pub enum SessionResultDto {
    Done {
        outcome: SessionOutcomeDto,
        /// For `proposed`: the playbook action and why.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        proposal: Option<ProposalDto>,
    },
    /// The Warden could not do its work.
    Failed { reason: String },
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[schema(as = SessionFinish)]
pub struct SessionFinishDto {
    #[serde(flatten)]
    pub result: SessionResultDto,
    /// Markdown; cut to 64 KiB.
    #[serde(default)]
    pub report: String,
}

// Authentication ----------------------------------------------------------------------------------

/// A new Warden token: the secret to show once, its hash and the prefix to store.
pub struct NewToken {
    pub secret: Zeroizing<String>,
    pub hash: [u8; 32],
    pub prefix: String,
}

pub fn new_token() -> ApiResult<NewToken> {
    let mut b = Zeroizing::new([0u8; 32]);
    getrandom::fill(b.as_mut()).map_err(|_| ApiError::internal("no system randomness"))?;
    let random = Zeroizing::new(data_encoding::BASE64URL_NOPAD.encode(b.as_ref()));
    let secret = Zeroizing::new(format!("{TOKEN_PREFIX}{}", random.as_str()));
    Ok(NewToken {
        hash: hash(&secret),
        prefix: random.chars().take(6).collect(),
        secret,
    })
}

fn well_formed(secret: &str) -> bool {
    secret.len() == TOKEN_PREFIX.len() + RANDOM_LEN
        && secret.starts_with(TOKEN_PREFIX)
        && secret[TOKEN_PREFIX.len()..]
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

fn rejected() -> ApiError {
    let mut e = ApiError::unauthenticated("the Warden token is not valid");
    e.detail.code = "invalid_token".into();
    e
}

/// The Warden the request comes from. Failures from one address are throttled, apart from
/// logins and API tokens.
async fn authenticate(state: &AppState, ctx: &Ctx, headers: &HeaderMap) -> ApiResult<Warden> {
    let who = ctx
        .ip
        .map_or_else(|| "unknown".to_owned(), |i| i.to_string());
    let keys = vec![(format!("warden:{who}"), FREE_FAILURES)];
    throttle::check(state, &keys).await?;
    let secret = bearer(headers).map(Zeroizing::new);
    let found = match &secret {
        Some(s) if well_formed(s) => {
            let digest = hash(s);
            match state.store.wardens().find_by_hash(&digest).await? {
                Some((w, stored)) if bool::from(stored.ct_eq(&digest)) => Some(w),
                _ => None,
            }
        }
        _ => None,
    };
    match found {
        Some(w) => {
            state
                .store
                .wardens()
                .touch(w.id, state.now(), ctx.ip)
                .await?;
            Ok(w)
        }
        None => {
            throttle::record_failure(state, &keys).await?;
            Err(rejected())
        }
    }
}

/// The request body, read only once the Warden is known: whoever has no Warden token learns
/// nothing from how a body is judged.
fn body_of<T: serde::de::DeserializeOwned>(raw: &[u8]) -> ApiResult<T> {
    if raw.len() > crate::extract::MAX_BODY {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "body_too_large",
            "the request body is too large",
        ));
    }
    crate::extract::parse(raw)
}

/// Whether the Warden may work at all now.
async fn may_work(state: &AppState, w: &Warden) -> ApiResult<bool> {
    Ok(w.enabled && state.store.settings().wardens_enabled().await?)
}

/// The session `id` if it is this Warden's; 404 otherwise, so a Warden learns nothing about
/// another's sessions.
async fn own_session(state: &AppState, w: &Warden, id: Uuid) -> ApiResult<MaintenanceSession> {
    match state
        .store
        .maintenance_sessions()
        .find(SessionId(id))
        .await?
    {
        Some(s) if s.warden_id == Some(w.id) => Ok(s),
        _ => Err(crate::authz::not_found_entity("maintenance session", id)),
    }
}

/// Whether the Warden must stop: the session ended, its deadline passed, it is not being
/// worked on, or Wardens were switched off.
async fn must_stop(
    state: &AppState,
    w: &Warden,
    s: &MaintenanceSession,
    now: Timestamp,
) -> ApiResult<bool> {
    Ok(wardens::must_stop(s, now) || !s.state.is_held() || !may_work(state, w).await?)
}

fn stop() -> axum::Json<SessionPulse> {
    axum::Json(SessionPulse { stop: true })
}

/// The scrubber for a session: the values of every credential released to it, read again.
async fn scrubber(state: &AppState, s: &MaintenanceSession) -> ApiResult<Scrubber> {
    let mut creds = Vec::new();
    for id in s.released_ids() {
        match crate::extstore::credential(&state.vault, &state.secrets, id, state.now()).await {
            Ok(c) => creds.push(c),
            // A credential deleted since was released with its value: that value can no longer
            // be read back, so it cannot be looked for. The same goes for one kept in an external
            // store that cannot be read now, or was rotated since. The Warden's own scrubbing
            // still ran.
            Err(crate::extstore::CredentialError::Store(probeward_store::Error::NotFound {
                ..
            }))
            | Err(crate::extstore::CredentialError::Unavailable(_)) => {}
            Err(crate::extstore::CredentialError::Store(e)) => return Err(e.into()),
        }
    }
    Ok(Scrubber::new(creds.iter()))
}

/// Cut `s` to at most `max` bytes on a character boundary.
fn cut(s: &mut String, max: usize) {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
}

fn cut_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

// Handlers ----------------------------------------------------------------------------------------

#[utoipa::path(post, path = "/api/v1/warden/hello", tag = "warden", request_body = WardenHelloDto,
    responses((status = 200, body = WardenWelcomeDto), (status = 429, body = ErrorBody)))]
pub async fn hello(
    State(state): State<AppState>,
    ctx: Ctx,
    headers: HeaderMap,
    raw: Bytes,
) -> ApiResult<axum::Json<WardenWelcome>> {
    let w = authenticate(&state, &ctx, &headers).await?;
    let body: WardenHello = body_of(&raw)?;
    let w = state
        .store
        .wardens()
        .record_hello(
            w.id,
            &WardenHelloRecord {
                at: state.now(),
                ip: ctx.ip,
                version: cut_chars(body.version.trim(), 64),
                hostname: cut_chars(body.hostname.trim(), 255),
                harnesses: body
                    .harnesses
                    .iter()
                    .map(|h| h.as_str().to_owned())
                    .collect(),
            },
        )
        .await?;
    let enabled = may_work(&state, &w).await?;
    Ok(axum::Json(WardenWelcome {
        warden: w.id,
        name: w.name,
        enabled,
        poll_secs: POLL_SECS,
    }))
}

async fn brief(state: &AppState, s: &MaintenanceSession) -> ApiResult<SessionBrief> {
    let inc = state.store.incidents().get(s.incident_id).await?;
    let sensor = state.store.tree().sensor(s.sensor_id).await?;
    let device = state.store.tree().device(s.device_id).await?;
    let message = state
        .store
        .sensor_statuses()
        .get(s.sensor_id)
        .await?
        .and_then(|st| st.message)
        .unwrap_or_else(|| inc.summary.clone());
    let step = match (s.step, &s.proposal) {
        (Some(SessionStepKind::Execute), Some(p)) => SessionStep::Execute {
            action: p.action.clone(),
        },
        _ => SessionStep::Investigate,
    };
    Ok(SessionBrief {
        id: s.id,
        step,
        mode: s.mode,
        harness: s.harness,
        deadline: s.deadline_at,
        incident: IncidentBrief {
            id: inc.id,
            sensor: s.sensor_id,
            sensor_name: sensor.name,
            sensor_kind: sensor.kind,
            device_name: device.name,
            severity: inc.severity,
            message,
            opened_at: inc.opened_at,
        },
        playbook: s.playbook.clone(),
        hosts: s.hosts.clone(),
    })
}

#[utoipa::path(post, path = "/api/v1/warden/sessions/claim", tag = "warden",
    responses((status = 200, description = "A session to work on", body = SessionBriefDto),
              (status = 204, description = "Nothing waits, or this Warden or every Warden is switched off")))]
pub async fn claim(
    State(state): State<AppState>,
    ctx: Ctx,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let w = authenticate(&state, &ctx, &headers).await?;
    if !may_work(&state, &w).await? {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let now = state.now();
    let Some(s) = state
        .store
        .maintenance_sessions()
        .claim(w.id, now, now + INVESTIGATE_FOR, now + EXECUTE_FOR)
        .await?
    else {
        return Ok(StatusCode::NO_CONTENT.into_response());
    };
    wardens::moved(&state.store, &state.events, &s, now).await?;
    Ok(axum::Json(brief(&state, &s).await?).into_response())
}

fn valid_public_key(k: &str) -> bool {
    data_encoding::BASE64
        .decode(k.as_bytes())
        .is_ok_and(|b| b.len() == 32)
}

#[utoipa::path(post, path = "/api/v1/warden/sessions/{id}/credentials", tag = "warden",
    request_body = CredentialRequestDto,
    params(("id" = Uuid, Path, description = "Session id")),
    responses((status = 200, body = SealedBundleDto), (status = 400, body = ErrorBody),
              (status = 404, body = ErrorBody),
              (status = 409, description = "Already released in this step, not being worked on, or over: stop", body = ErrorBody)))]
pub async fn credentials(
    State(state): State<AppState>,
    ctx: Ctx,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    raw: Bytes,
) -> ApiResult<axum::Json<probeward_model::SealedBundle>> {
    let w = authenticate(&state, &ctx, &headers).await?;
    let body: CredentialRequest = body_of(&raw)?;
    if !valid_public_key(&body.public_key) {
        return Err(ApiError::field(
            "public_key",
            "must be a base64 X25519 public key",
        ));
    }
    let session_id = SessionId(id);
    if !may_work(&state, &w).await? {
        own_session(&state, &w, id).await?;
        return Err(ApiError::conflict(
            "session_over",
            "Wardens are switched off: stop",
        ));
    }
    let now = state.now();
    let audit = |action: &str, after: serde_json::Value| {
        Audit::new(
            &state,
            &ctx,
            action,
            "maintenance_session",
            Some(id.to_string()),
        )
        .after(after)
    };
    match state
        .store
        .maintenance_sessions()
        .begin_release(session_id, w.id, now)
        .await?
    {
        Release::NotFound => Err(crate::authz::not_found_entity("maintenance session", id)),
        Release::Over(_) => Err(ApiError::conflict(
            "session_over",
            "the session ended or its deadline passed: stop",
        )),
        Release::NotHeld(_) => Err(ApiError::conflict(
            "session_not_held",
            "the session is not being worked on: claim it first",
        )),
        Release::AlreadyReleased(s) => {
            audit(
                "warden.credentials_refused",
                serde_json::json!({
                    "warden_id": w.id,
                    "warden": w.name,
                    "step": s.step.map(SessionStepKind::as_str),
                    "reason": "already released in this step",
                }),
            )
            .write(&state, &ctx)
            .await?;
            Err(ApiError::conflict(
                "already_released",
                "the credentials of this step were already handed out",
            ))
        }
        Release::Granted {
            session,
            step,
            credentials,
        } => {
            let mut released = Vec::with_capacity(credentials.len());
            for c in &credentials {
                let credential = match crate::extstore::credential(
                    &state.vault,
                    &state.secrets,
                    *c,
                    state.now(),
                )
                .await
                {
                    Ok(v) => v,
                    Err(crate::extstore::CredentialError::Store(e)) => return Err(e.into()),
                    Err(e @ crate::extstore::CredentialError::Unavailable(_)) => {
                        // Nothing was handed out, so the Warden may ask again in this step.
                        let record = ReleaseRecord {
                            step,
                            at: now,
                            credentials: credentials.clone(),
                        };
                        state
                            .store
                            .maintenance_sessions()
                            .withdraw_release(session.id, &record)
                            .await?;
                        return Err(ApiError::unavailable(e.to_string()));
                    }
                };
                released.push(ReleasedCredential { id: *c, credential });
            }
            let mut plain = Zeroizing::new(Vec::with_capacity(4096));
            serde_json::to_writer(&mut *plain, &released)
                .map_err(|_| ApiError::internal("the credentials could not be prepared"))?;
            drop(released);
            let bundle = crate::warden::seal::seal(&body.public_key, session.id, &plain)
                .map_err(|_| ApiError::internal("the credentials could not be sealed"))?;
            audit(
                "warden.credentials_release",
                serde_json::json!({
                    "warden_id": w.id,
                    "warden": w.name,
                    "step": step.as_str(),
                    "credential_ids": credentials,
                }),
            )
            .write(&state, &ctx)
            .await?;
            Ok(axum::Json(bundle))
        }
    }
}

#[utoipa::path(post, path = "/api/v1/warden/sessions/{id}/events", tag = "warden",
    request_body = SessionEventsInDto,
    params(("id" = Uuid, Path, description = "Session id")),
    responses((status = 200, body = SessionPulseDto), (status = 400, body = ErrorBody),
              (status = 404, body = ErrorBody)))]
pub async fn events(
    State(state): State<AppState>,
    ctx: Ctx,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    raw: Bytes,
) -> ApiResult<axum::Json<SessionPulse>> {
    let w = authenticate(&state, &ctx, &headers).await?;
    let body: SessionEventsIn = body_of(&raw)?;
    if body.events.len() > MAX_EVENTS_PER_SESSION {
        return Err(ApiError::field(
            "events",
            format!("at most {MAX_EVENTS_PER_SESSION} events at once"),
        ));
    }
    let s = own_session(&state, &w, id).await?;
    let now = state.now();
    if must_stop(&state, &w, &s, now).await? {
        return Ok(stop());
    }
    let sc = scrubber(&state, &s).await?;
    let mut found = 0;
    let events: Vec<NewSessionEvent> = body
        .events
        .into_iter()
        .map(|e| {
            let mut summary = e.summary.replace(['\r', '\n'], " ");
            let mut detail = e.detail;
            sc.scrub_into(&mut summary, &mut found);
            sc.scrub_into(&mut detail, &mut found);
            cut(&mut summary, MAX_EVENT_SUMMARY_BYTES);
            cut(&mut detail, MAX_EVENT_DETAIL_BYTES);
            NewSessionEvent {
                at: e.at,
                kind: e.kind,
                summary,
                role: e.role.filter(|r| is_slug(r)),
                detail,
            }
        })
        .collect();
    let sessions = state.store.maintenance_sessions();
    sessions.append_events(s.id, &events).await?;
    sessions
        .add_redactions(s.id, i32::try_from(found).unwrap_or(i32::MAX))
        .await?;
    Ok(axum::Json(SessionPulse { stop: false }))
}

/// The sensor's status in words, for the Warden's report.
fn status_words(st: Option<&probeward_store::SensorStatus>, open: bool) -> String {
    let health = st
        .and_then(|s| s.health)
        .map_or("unknown".to_owned(), |h| format!("{h:?}").to_lowercase());
    let message = st.and_then(|s| s.message.clone()).unwrap_or_default();
    let incident = if open {
        "the incident is still open"
    } else {
        "the incident is closed"
    };
    if message.is_empty() {
        format!("{health}; {incident}")
    } else {
        format!("{health}: {message}; {incident}")
    }
}

#[utoipa::path(post, path = "/api/v1/warden/sessions/{id}/recovery", tag = "warden",
    params(("id" = Uuid, Path, description = "Session id")),
    responses((status = 200, description = "Scans the incident's sensor now, waits up to 30 seconds for the result and says whether the incident is still open", body = RecoveryCheckDto),
              (status = 404, body = ErrorBody)))]
pub async fn recovery(
    State(state): State<AppState>,
    ctx: Ctx,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> ApiResult<axum::Json<RecoveryCheck>> {
    let w = authenticate(&state, &ctx, &headers).await?;
    let s = own_session(&state, &w, id).await?;
    let started = state.now();
    if must_stop(&state, &w, &s, started).await? {
        return Ok(axum::Json(RecoveryCheck {
            incident_open: true,
            status: "the session is over".into(),
            stop: true,
        }));
    }
    // Without a runtime in this process there is nothing to scan; the stored state answers.
    let scanned = state.control.scan_now(s.sensor_id, None).await.is_ok();
    let mut live = None;
    if scanned {
        let until = tokio::time::Instant::now() + RECOVERY_WAIT;
        loop {
            live = state.control.live_status(s.sensor_id);
            let polled = live
                .as_ref()
                .and_then(|l| l.last_poll_at)
                .is_some_and(|t| t >= started);
            if polled || tokio::time::Instant::now() >= until {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
    }
    let stored_open = state.store.incidents().get(s.incident_id).await?.is_open();
    let open = match &live {
        Some(l) => l.open_incident_id == Some(s.incident_id),
        None => stored_open,
    };
    let status = match &live {
        Some(l) => status_words(Some(l), open),
        None => status_words(
            state
                .store
                .sensor_statuses()
                .get(s.sensor_id)
                .await?
                .as_ref(),
            open,
        ),
    };
    state
        .store
        .maintenance_sessions()
        .append_events(
            s.id,
            &[NewSessionEvent {
                at: state.now(),
                kind: SessionEventKind::Note,
                summary: format!("Recovery check: {status}"),
                role: Some(INCIDENT_ROLE.into()),
                detail: String::new(),
            }],
        )
        .await?;
    let s = own_session(&state, &w, id).await?;
    let stop = must_stop(&state, &w, &s, state.now()).await?;
    Ok(axum::Json(RecoveryCheck {
        incident_open: open,
        status,
        stop,
    }))
}

/// Whether the playbook copied into the session has the action.
fn has_action(s: &MaintenanceSession, action: &str) -> bool {
    s.playbook
        .as_ref()
        .is_some_and(|p| p.actions.iter().any(|a| a.id == action))
}

/// What a finish turns into: the new state and outcome, and a refusal to record when the
/// Warden asked for something its mode or step does not allow.
fn judge(
    s: &MaintenanceSession,
    result: &SessionResult,
) -> (SessionState, Option<SessionOutcome>, Option<String>) {
    let step = s.step.unwrap_or(SessionStepKind::Investigate);
    match result {
        SessionResult::Failed { .. } => (SessionState::Failed, None, None),
        SessionResult::Done { outcome, proposal } => match (step, outcome) {
            (SessionStepKind::Investigate, SessionOutcome::Reported) => {
                (SessionState::Finished, Some(SessionOutcome::Reported), None)
            }
            (SessionStepKind::Investigate, SessionOutcome::Proposed) => {
                let refusal = if !matches!(s.mode, WardenMode::Propose | WardenMode::Fix) {
                    Some(format!(
                        "a proposal is not allowed in {} mode",
                        s.mode.as_str()
                    ))
                } else {
                    match proposal {
                        None => Some("the proposal names no action".to_owned()),
                        Some(p) if !has_action(s, &p.action) => Some(format!(
                            "the playbook has no action `{}`",
                            cut_chars(&p.action, 64)
                        )),
                        Some(_) => None,
                    }
                };
                match refusal {
                    None => (
                        SessionState::AwaitingApproval,
                        Some(SessionOutcome::Proposed),
                        None,
                    ),
                    Some(r) => (
                        SessionState::Finished,
                        Some(SessionOutcome::Reported),
                        Some(format!("Proposal refused: {r}; finished as a report")),
                    ),
                }
            }
            (
                SessionStepKind::Investigate,
                o @ (SessionOutcome::Fixed | SessionOutcome::NotFixed),
            ) => {
                if s.mode == WardenMode::Fix {
                    (SessionState::Finished, Some(*o), None)
                } else {
                    (
                        SessionState::Finished,
                        Some(SessionOutcome::Reported),
                        Some(format!(
                            "Outcome `{}` refused: nothing may be changed in {} mode; finished as a report",
                            o.as_str(),
                            s.mode.as_str()
                        )),
                    )
                }
            }
            (SessionStepKind::Execute, o @ (SessionOutcome::Fixed | SessionOutcome::NotFixed)) => {
                (SessionState::Finished, Some(*o), None)
            }
            (SessionStepKind::Execute, o) => (
                SessionState::Finished,
                Some(SessionOutcome::NotFixed),
                Some(format!(
                    "Outcome `{}` refused: an approved action ends fixed or not fixed; finished as not fixed",
                    o.as_str()
                )),
            ),
        },
    }
}

#[utoipa::path(post, path = "/api/v1/warden/sessions/{id}/finish", tag = "warden",
    request_body = SessionFinishDto,
    params(("id" = Uuid, Path, description = "Session id")),
    responses((status = 200, body = SessionPulseDto), (status = 404, body = ErrorBody)))]
pub async fn finish(
    State(state): State<AppState>,
    ctx: Ctx,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    raw: Bytes,
) -> ApiResult<axum::Json<SessionPulse>> {
    let w = authenticate(&state, &ctx, &headers).await?;
    let body: SessionFinish = body_of(&raw)?;
    let s = own_session(&state, &w, id).await?;
    let now = state.now();
    if must_stop(&state, &w, &s, now).await? {
        return Ok(stop());
    }
    let sc = scrubber(&state, &s).await?;
    let mut found = 0;
    let mut report = body.report;
    sc.scrub_into(&mut report, &mut found);
    cut(&mut report, MAX_REPORT_BYTES);
    let mut result = body.result;
    match &mut result {
        SessionResult::Failed { reason } => {
            sc.scrub_into(reason, &mut found);
            *reason = cut_chars(reason, MAX_REASON_CHARS);
        }
        SessionResult::Done {
            proposal: Some(p), ..
        } => {
            sc.scrub_into(&mut p.reason, &mut found);
            sc.scrub_into(&mut p.action, &mut found);
            cut(&mut p.reason, MAX_EVENT_DETAIL_BYTES);
        }
        SessionResult::Done { .. } => {}
    }
    let (state_to, outcome, refusal) = judge(&s, &result);
    // The investigation's report stays; the action's is added under it.
    let full_report = match s.step {
        Some(SessionStepKind::Execute) if !s.report.is_empty() => {
            let mut r = format!("{}\n\n{report}", s.report);
            cut(&mut r, MAX_REPORT_BYTES);
            r
        }
        _ => report,
    };
    if let Some(r) = &refusal {
        state
            .store
            .maintenance_sessions()
            .append_events(
                s.id,
                &[NewSessionEvent {
                    at: now,
                    kind: SessionEventKind::Refused,
                    summary: cut_chars(r, MAX_EVENT_SUMMARY_BYTES),
                    role: None,
                    detail: String::new(),
                }],
            )
            .await?;
    }
    let mut ch = SessionChange {
        state: Some(state_to),
        outcome,
        report: Some(full_report),
        add_redactions: i32::try_from(found).unwrap_or(i32::MAX),
        ..Default::default()
    };
    match (&result, state_to) {
        (SessionResult::Failed { reason }, _) => {
            ch.finished_at = Some(now);
            ch.reason = Some(reason.clone());
        }
        (SessionResult::Done { proposal, .. }, SessionState::AwaitingApproval) => {
            ch.proposal = proposal.clone();
            ch.proposed_at = Some(now);
            ch.deadline_at = Some(now + wardens::DECIDE_WITHIN);
        }
        _ => ch.finished_at = Some(now),
    }
    let moved =
        wardens::transition(&state.store, &state.events, s.id, &[s.state], &ch, now).await?;
    if let Some(m) = &moved {
        let public = wardens::public_url(&state).await;
        wardens::notify::send(&state.store, m, &public, now).await;
    }
    // Moved by someone else meanwhile (cancelled, swept): the Warden stops.
    Ok(axum::Json(SessionPulse {
        stop: moved.is_none(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dto::tests::same_shape;

    #[test]
    fn tokens_are_well_formed_and_differ() {
        let a = new_token().unwrap();
        let b = new_token().unwrap();
        assert!(well_formed(&a.secret));
        assert_ne!(a.secret.as_str(), b.secret.as_str());
        assert_eq!(a.hash, hash(&a.secret));
        assert!(!well_formed(&a.secret.replace("pww_", "pwt_")));
    }

    #[test]
    fn wire_mirrors_have_the_model_shape() {
        use probeward_model as m;
        same_shape::<_, WardenHelloDto>(&m::WardenHello {
            version: "1".into(),
            harnesses: vec![m::HarnessKind::Codex, m::HarnessKind::Claude],
            hostname: "warden-1".into(),
        });
        same_shape::<_, WardenWelcomeDto>(&m::WardenWelcome {
            warden: m::WardenId(Uuid::from_u128(1)),
            name: "w".into(),
            enabled: true,
            poll_secs: 15,
        });
        for step in [
            m::SessionStep::Investigate,
            m::SessionStep::Execute {
                action: "restart-app".into(),
            },
        ] {
            same_shape::<_, SessionBriefDto>(&m::SessionBrief {
                id: SessionId(Uuid::from_u128(2)),
                step,
                mode: WardenMode::Fix,
                harness: Some(m::HarnessKind::Claude),
                deadline: Utc::now(),
                incident: IncidentBrief {
                    id: m::IncidentId(Uuid::from_u128(3)),
                    sensor: m::SensorId(Uuid::from_u128(4)),
                    sensor_name: "HTTP".into(),
                    sensor_kind: "http_status".into(),
                    device_name: "web-1".into(),
                    severity: "down".into(),
                    message: "502".into(),
                    opened_at: Utc::now(),
                },
                playbook: Some(crate::dto::tests::sample_playbook()),
                hosts: vec![],
            });
        }
        same_shape::<_, CredentialRequestDto>(&CredentialRequest {
            public_key: "k".into(),
        });
        same_shape::<_, SealedBundleDto>(&m::SealedBundle {
            public_key: "a".into(),
            nonce: "b".into(),
            ciphertext: "c".into(),
        });
        same_shape::<_, SessionEventsInDto>(&SessionEventsIn {
            events: vec![m::SessionEventIn {
                at: Utc::now(),
                kind: SessionEventKind::Diagnostic,
                summary: "uptime".into(),
                role: Some("app".into()),
                detail: "up 3 days".into(),
            }],
        });
        same_shape::<_, SessionPulseDto>(&SessionPulse { stop: true });
        same_shape::<_, RecoveryCheckDto>(&RecoveryCheck {
            incident_open: false,
            status: "up".into(),
            stop: false,
        });
        for result in [
            SessionResult::Done {
                outcome: SessionOutcome::Proposed,
                proposal: Some(m::Proposal {
                    action: "restart-app".into(),
                    reason: "hung".into(),
                }),
            },
            SessionResult::Done {
                outcome: SessionOutcome::Reported,
                proposal: None,
            },
            SessionResult::Failed {
                reason: "no login".into(),
            },
        ] {
            same_shape::<_, SessionFinishDto>(&SessionFinish {
                result,
                report: "# Report".into(),
            });
        }
    }
}
