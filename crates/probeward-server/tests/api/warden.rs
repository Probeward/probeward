//! The Warden's API and the administrator's side of it, end to end against real PostgreSQL:
//! queueing, claiming, the sealed credentials, scrubbing, approval, deadlines, the switch, and
//! that no credential value ever reaches an answer or a stored text.

use crate::common::{App, Client, R, Resp, fixture};
use crate::expect;
use axum::http::{Method, StatusCode};
use chrono::{SubsecRound, TimeDelta};
use probeward_model::{
    Credential, IncidentId, ReleasedCredential, SealedBundle, SensorId, SessionId, SessionState,
};
use probeward_server::warden::seal::SealKey;
use probeward_server::wardens;
use probeward_store::{Incident, IncidentSubject, MaintenanceSession, NewIncident};
use serde_json::{Value, json};

const CANARY_PASSWORD: &str = "CANARY-pw-7f3a9c1e5b2d";
const CANARY_PASSPHRASE: &str = "CANARY-passphrase-41d8";
const CANARY_KEY_LINE_1: &str = "CANARYKEYLINEONE0123456789abcdefABCDEF";
const CANARY_KEY_LINE_2: &str = "CANARYKEYLINETWO0123456789abcdefABCDEF";

fn canary_key() -> String {
    format!(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{CANARY_KEY_LINE_1}\n{CANARY_KEY_LINE_2}\n\
         -----END OPENSSH PRIVATE KEY-----\n"
    )
}

/// Every text that must never be stored or answered.
fn canaries() -> Vec<String> {
    vec![
        CANARY_PASSWORD.into(),
        CANARY_PASSPHRASE.into(),
        CANARY_KEY_LINE_1.into(),
        CANARY_KEY_LINE_2.into(),
        "CANARY".into(),
    ]
}

fn ver(v: &Value) -> Value {
    if v["version"].is_i64() {
        return v["version"].clone();
    }
    v.as_object()
        .and_then(|o| o.values().find(|x| x["version"].is_i64()))
        .map(|x| x["version"].clone())
        .unwrap_or(Value::Null)
}

fn id(v: &Value) -> String {
    v["id"].as_str().unwrap_or_default().to_owned()
}

struct Lab {
    app: App,
    admin: Client,
    group: String,
    device: String,
    db: String,
    ping: String,
    pw_cred: String,
    key_cred: String,
    playbook: String,
    warden: String,
    token: String,
    /// Every answer the tests read, to search for the canaries at the end.
    seen: Vec<String>,
}

impl Lab {
    fn warden_client(&self) -> Client {
        let mut c = self.app.client();
        c.bearer = Some(self.token.clone());
        c.csrf = false;
        c
    }

    async fn w(&mut self, method: Method, path: &str, body: Option<Value>) -> Resp {
        let mut c = self.warden_client();
        let r = c.request(method, path, body).await;
        self.seen.push(r.text.clone());
        r
    }

    async fn a(&mut self, method: Method, path: &str, body: Option<Value>) -> Resp {
        let r = self.admin.request(method, path, body).await;
        self.seen.push(r.text.clone());
        r
    }

    async fn settings(&mut self, kind: &str, node: &str, settings: Value) -> Resp {
        let plural = format!("{kind}s");
        let cur = self.admin.get(&format!("/api/v1/{plural}/{node}")).await;
        self.a(
            Method::PATCH,
            &format!("/api/v1/nodes/{kind}/{node}/settings"),
            Some(json!({"version": ver(&cur.json), "settings": settings})),
        )
        .await
    }

    /// Open an incident on `sensor` and let the core decide on a session, as the journal does.
    async fn incident_on(&self, sensor: &str) -> (Incident, Option<MaintenanceSession>) {
        self.incident_paging(sensor, &[]).await
    }

    /// [`Lab::incident_on`], with the engine's facts of an incident that paged `destinations`.
    async fn incident_paging(
        &self,
        sensor: &str,
        destinations: &[String],
    ) -> (Incident, Option<MaintenanceSession>) {
        let store = &self.app.state.store;
        let sensor_id = SensorId(sensor.parse().unwrap_or_default());
        let device = store
            .tree()
            .device(
                store
                    .tree()
                    .sensor(sensor_id)
                    .await
                    .expect("sensor")
                    .device_id,
            )
            .await
            .expect("device");
        let id = IncidentId::new();
        let now = self.app.state.now();
        let facts = probeward_engine::Incident {
            id,
            subject: probeward_engine::IncidentSubject::Sensor {
                sensor: sensor_id,
                device: device.id,
                probe: device.probe_id,
            },
            severity: probeward_engine::Severity::Down,
            opened_at: now,
            trigger: probeward_engine::Trigger::Verdict {
                health: probeward_model::Health::Down,
                message: Some("no answer".into()),
            },
            simulated: false,
            destinations: destinations
                .iter()
                .map(|d| probeward_model::DestinationId(d.parse().unwrap_or_default()))
                .collect(),
            acknowledged: None,
            repeats_sent: 0,
            next_repeat: None,
        };
        let inc = store
            .incidents()
            .open(&NewIncident {
                id,
                subject: IncidentSubject::Sensor(sensor_id),
                severity: "down".into(),
                summary: "Ping failed".into(),
                opened_at: now,
                simulated: false,
                facts: serde_json::to_value(&facts).expect("facts"),
            })
            .await
            .expect("incident");
        let s = wardens::incident_opened(store, &self.app.state.events, &inc, self.app.state.now())
            .await
            .expect("queue");
        (inc, s)
    }

    async fn session(&self, id: SessionId) -> MaintenanceSession {
        self.app
            .state
            .store
            .maintenance_sessions()
            .get(id)
            .await
            .expect("session")
    }

    async fn claim(&mut self) -> Resp {
        self.w(Method::POST, "/api/v1/warden/sessions/claim", None)
            .await
    }

    /// Ask for the credentials and open them as the Warden would.
    async fn release(&mut self, session: &str) -> (Resp, Option<Vec<ReleasedCredential>>) {
        let key = SealKey::generate().expect("key");
        let r = self
            .w(
                Method::POST,
                &format!("/api/v1/warden/sessions/{session}/credentials"),
                Some(json!({"public_key": key.public_key()})),
            )
            .await;
        if r.status != StatusCode::OK {
            return (r, None);
        }
        let bundle: SealedBundle = serde_json::from_value(r.json.clone()).expect("bundle");
        let plain = key
            .open(SessionId(session.parse().expect("id")), &bundle)
            .expect("opens");
        let creds: Vec<ReleasedCredential> = serde_json::from_slice(&plain).expect("plaintext");
        (r, Some(creds))
    }

    async fn finish(&mut self, session: &str, body: Value) -> Resp {
        self.w(
            Method::POST,
            &format!("/api/v1/warden/sessions/{session}/finish"),
            Some(body),
        )
        .await
    }

    async fn events(&mut self, session: &str, events: Value) -> Resp {
        self.w(
            Method::POST,
            &format!("/api/v1/warden/sessions/{session}/events"),
            Some(json!({"events": events})),
        )
        .await
    }

    /// No canary in any answer read, nor in any text the database keeps about sessions, the
    /// audit trail or the timeline.
    async fn assert_no_canary(&self) {
        for text in &self.seen {
            for c in canaries() {
                assert!(!text.contains(&c), "an answer contains {c}: {text}");
            }
        }
        let texts: Vec<String> = sqlx::query_scalar(
            "SELECT concat_ws(' ', report, reason, proposal::text, hosts::text, playbook::text,
                              releases::text) FROM maintenance_sessions
             UNION ALL SELECT concat_ws(' ', summary, role, detail) FROM maintenance_session_events
             UNION ALL SELECT concat_ws(' ', action, actor_name, object_type, object_id,
                                        before::text, after::text) FROM audit_log
             UNION ALL SELECT concat_ws(' ', summary, detail::text) FROM timeline
             UNION ALL SELECT payload::text FROM notification_events",
        )
        .fetch_all(self.app.db.pool())
        .await
        .expect("texts");
        assert!(!texts.is_empty());
        for t in texts {
            for c in canaries() {
                assert!(!t.contains(&c), "a stored text contains {c}: {t}");
            }
        }
    }
}

/// A local probe with a Warden; a group with the web device (password credential) and a db
/// device (key credential), both marked for release; a playbook naming the db host with one
/// action; and the group's Warden policy in `mode`.
async fn lab(mode: &str) -> Lab {
    let app = App::new().await;
    let mut admin = app.admin().await;
    let f = fixture(&app, &mut admin).await;
    let mut lab = Lab {
        app,
        admin,
        group: f.group.clone(),
        device: f.device.clone(),
        db: String::new(),
        ping: f.ping.clone(),
        pw_cred: String::new(),
        key_cred: String::new(),
        playbook: String::new(),
        warden: String::new(),
        token: String::new(),
        seen: Vec::new(),
    };
    let r = lab
        .a(
            Method::POST,
            "/api/v1/credentials",
            Some(
                json!({"name": "web ssh", "warden_release": true, "credential":
                {"kind": "ssh_password", "username": "ops", "password": CANARY_PASSWORD}}),
            ),
        )
        .await;
    let r = expect!(r, StatusCode::CREATED);
    assert_eq!(r.json["warden_release"], true);
    lab.pw_cred = id(&r.json);
    let r = lab
        .a(
            Method::POST,
            "/api/v1/credentials",
            Some(
                json!({"name": "db ssh", "warden_release": true, "credential":
                {"kind": "ssh_key", "username": "ops", "private_key": canary_key(),
                 "passphrase": CANARY_PASSPHRASE}}),
            ),
        )
        .await;
    lab.key_cred = id(&expect!(r, StatusCode::CREATED).json);
    let r = lab
        .a(
            Method::POST,
            "/api/v1/devices",
            Some(
                json!({"parent": {"type": "group", "id": lab.group}, "name": "db-1",
                        "address": "192.0.2.20"}),
            ),
        )
        .await;
    lab.db = id(&expect!(r, StatusCode::CREATED).json);
    let (device, db, pw, key) = (
        lab.device.clone(),
        lab.db.clone(),
        lab.pw_cred.clone(),
        lab.key_cred.clone(),
    );
    expect!(
        lab.settings("device", &device, json!({"ssh_credential": pw}))
            .await,
        StatusCode::OK
    );
    expect!(
        lab.settings("device", &db, json!({"ssh_credential": key}))
            .await,
        StatusCode::OK
    );
    let r = lab
        .a(
            Method::POST,
            "/api/v1/playbooks",
            Some(
                json!({"name": "Shop", "body": "nginx on web, PostgreSQL on db.",
                "hosts": [{"role": "db", "device": db}],
                "log_paths": ["/var/log/nginx"],
                "actions": [{"id": "restart-web", "title": "Restart nginx", "role": "incident",
                             "kind": "restart_unit", "unit": "nginx.service", "auto": true}]}),
            ),
        )
        .await;
    lab.playbook = id(&expect!(r, StatusCode::CREATED).json);
    let (group, playbook) = (lab.group.clone(), lab.playbook.clone());
    expect!(
        lab.settings(
            "group",
            &group,
            json!({"warden": {"mode": mode, "playbook": playbook, "start_delay_secs": 0}})
        )
        .await,
        StatusCode::OK
    );
    let probe = lab.app.local_probe().await;
    let r = lab
        .a(
            Method::POST,
            "/api/v1/wardens",
            Some(json!({"probe_id": probe["id"]})),
        )
        .await;
    let r = expect!(r, StatusCode::CREATED);
    lab.warden = r.json["warden"]["id"].as_str().unwrap_or_default().into();
    lab.token = r.json["token"].as_str().unwrap_or_default().into();
    assert!(lab.token.starts_with("pww_"));
    lab
}

fn report_with_canaries() -> String {
    format!(
        "# What I found\n\nThe login worked with {CANARY_PASSWORD}; the key line \
         {CANARY_KEY_LINE_2} was in a file.\n"
    )
}

#[tokio::test]
async fn report_mode_investigates_reports_and_seals_exactly_the_hosts_credentials() -> R {
    let mut lab = lab("report").await;
    let r = lab
        .w(
            Method::POST,
            "/api/v1/warden/hello",
            Some(json!({"version": "0.9.0", "harnesses": ["codex", "claude"], "hostname": "w1"})),
        )
        .await;
    let r = expect!(r, StatusCode::OK);
    assert_eq!(r.json["enabled"], true);
    assert_eq!(r.json["warden"], lab.warden.as_str());
    let ping = lab.ping.clone();
    let (inc, s) = lab.incident_on(&ping).await;
    let s = s.ok_or("no session queued")?;
    assert_eq!(s.state, SessionState::Queued);
    let r = expect!(lab.claim().await, StatusCode::OK);
    let sid = id(&r.json);
    assert_eq!(sid, s.id.to_string());
    assert_eq!(r.json["step"], "investigate");
    assert_eq!(r.json["mode"], "report");
    assert_eq!(r.json["incident"]["id"], inc.id.to_string());
    assert_eq!(r.json["playbook"]["name"], "Shop");
    let hosts = r.json["hosts"].as_array().ok_or("hosts")?;
    assert_eq!(hosts.len(), 2);
    assert_eq!(hosts[0]["role"], "incident");
    assert_eq!(hosts[0]["address"], "192.0.2.10");
    assert_eq!(hosts[0]["credential"], lab.pw_cred.as_str());
    assert_eq!(hosts[1]["role"], "db");
    assert_eq!(hosts[1]["credential"], lab.key_cred.as_str());
    // Nothing else waits.
    expect!(lab.claim().await, StatusCode::NO_CONTENT);

    let (_, creds) = lab.release(&sid).await;
    let creds = creds.ok_or("no bundle")?;
    let mut ids: Vec<String> = creds.iter().map(|c| c.id.to_string()).collect();
    ids.sort();
    let mut want = vec![lab.pw_cred.clone(), lab.key_cred.clone()];
    want.sort();
    assert_eq!(ids, want);
    for c in &creds {
        match &c.credential {
            Credential::SshPassword { username, password } => {
                assert_eq!(
                    (username.as_str(), password.as_str()),
                    ("ops", CANARY_PASSWORD)
                );
            }
            Credential::SshKey {
                private_key,
                passphrase,
                ..
            } => {
                assert_eq!(private_key, &canary_key());
                assert_eq!(passphrase.as_deref(), Some(CANARY_PASSPHRASE));
            }
            _ => return Err("an unexpected kind was released".into()),
        }
    }

    let now = lab.app.state.now();
    let r = lab
        .events(
            &sid,
            json!([{"at": now, "kind": "diagnostic", "summary": format!("ssh ops:{CANARY_PASSWORD}@web"),
                    "role": "incident", "detail": format!("{}\nmore", canary_key())},
                   {"at": now, "kind": "note", "summary": "plain line", "detail": CANARY_PASSPHRASE}]),
        )
        .await;
    assert_eq!(expect!(r, StatusCode::OK).json["stop"], false);
    let r = lab
        .finish(
            &sid,
            json!({"result": "done", "outcome": "reported", "report": report_with_canaries()}),
        )
        .await;
    assert_eq!(expect!(r, StatusCode::OK).json["stop"], false);

    let done = lab.session(s.id).await;
    assert_eq!(done.state, SessionState::Finished);
    assert_eq!(done.outcome.map(|o| o.as_str()), Some("reported"));
    assert!(done.report.contains("[redacted]"));
    assert!(done.redactions >= 5, "{}", done.redactions);
    assert_eq!(done.releases.len(), 1);
    let r = lab
        .a(
            Method::GET,
            &format!("/api/v1/maintenance-sessions/{sid}"),
            None,
        )
        .await;
    let r = expect!(r, StatusCode::OK);
    assert_eq!(r.json["events"].as_array().map(Vec::len), Some(2));
    // After the finish nothing more is handed out.
    let (r, _) = lab.release(&sid).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    let r = lab.events(&sid, json!([])).await;
    assert_eq!(r.json["stop"], true);

    let timeline: Vec<String> =
        sqlx::query_scalar("SELECT summary FROM timeline WHERE kind = 'warden' ORDER BY id")
            .fetch_all(lab.app.db.pool())
            .await?;
    assert_eq!(
        timeline,
        vec![
            "Warden started investigating (report)".to_owned(),
            "Warden finished: a report".to_owned()
        ]
    );
    let audit = lab.app.audit_actions().await;
    assert!(audit.contains(&"warden.credentials_release".to_owned()));
    lab.assert_no_canary().await;
    Ok(())
}

#[tokio::test]
async fn propose_mode_waits_for_approval_then_executes_the_action() -> R {
    let mut lab = lab("propose").await;
    let ping = lab.ping.clone();
    let (_, s) = lab.incident_on(&ping).await;
    let s = s.ok_or("no session")?;
    let sid = s.id.to_string();
    expect!(lab.claim().await, StatusCode::OK);
    let (_, creds) = lab.release(&sid).await;
    assert_eq!(creds.map(|c| c.len()), Some(2));
    let r = lab
        .finish(
            &sid,
            json!({"result": "done", "outcome": "proposed", "report": "nginx hangs",
                   "proposal": {"action": "restart-web",
                                "reason": format!("it hangs; tried {CANARY_PASSWORD}")}}),
        )
        .await;
    expect!(r, StatusCode::OK);
    let waiting = lab.session(s.id).await;
    assert_eq!(waiting.state, SessionState::AwaitingApproval);
    let proposal = waiting.proposal.clone().ok_or("proposal")?;
    assert_eq!(proposal.action, "restart-web");
    assert!(!proposal.reason.contains(CANARY_PASSWORD));
    // Nothing is handed out while a person decides.
    expect!(lab.claim().await, StatusCode::NO_CONTENT);

    // An operator may read it but not approve it.
    let mut admin = lab.app.client();
    std::mem::swap(&mut admin, &mut lab.admin);
    let mut op = lab.app.user(&mut admin, "olga", "operator").await;
    std::mem::swap(&mut admin, &mut lab.admin);
    expect!(
        op.get(&format!("/api/v1/maintenance-sessions/{sid}")).await,
        StatusCode::OK
    );
    expect!(
        op.request(
            Method::POST,
            &format!("/api/v1/maintenance-sessions/{sid}/approve"),
            None
        )
        .await,
        StatusCode::FORBIDDEN
    );
    let r = lab
        .a(
            Method::POST,
            &format!("/api/v1/maintenance-sessions/{sid}/approve"),
            None,
        )
        .await;
    let r = expect!(r, StatusCode::OK);
    assert_eq!(r.json["session"]["state"], "approved");
    assert_eq!(r.json["session"]["decided_by_name"], "admin");
    // A second approval is refused.
    let r = lab
        .a(
            Method::POST,
            &format!("/api/v1/maintenance-sessions/{sid}/approve"),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);

    let r = expect!(lab.claim().await, StatusCode::OK);
    assert_eq!(r.json["step"], "execute");
    assert_eq!(r.json["action"], "restart-web");
    // A new step has its own release.
    let (_, creds) = lab.release(&sid).await;
    assert!(creds.is_some());
    let (r, _) = lab.release(&sid).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.code(), "already_released");
    let r = lab
        .w(
            Method::POST,
            &format!("/api/v1/warden/sessions/{sid}/recovery"),
            None,
        )
        .await;
    let r = expect!(r, StatusCode::OK);
    assert_eq!(r.json["incident_open"], true);
    assert_eq!(r.json["stop"], false);
    let r = lab
        .finish(
            &sid,
            json!({"result": "done", "outcome": "fixed", "report": "restarted nginx"}),
        )
        .await;
    expect!(r, StatusCode::OK);
    let done = lab.session(s.id).await;
    assert_eq!(done.state, SessionState::Finished);
    assert_eq!(done.outcome.map(|o| o.as_str()), Some("fixed"));
    assert!(done.report.contains("nginx hangs") && done.report.contains("restarted nginx"));
    assert_eq!(done.releases.len(), 2);
    let audit = lab.app.audit_actions().await;
    assert!(audit.contains(&"maintenance_session.approve".to_owned()));
    assert!(audit.contains(&"warden.credentials_refused".to_owned()));
    let timeline: Vec<String> =
        sqlx::query_scalar("SELECT summary FROM timeline WHERE kind = 'warden' ORDER BY id")
            .fetch_all(lab.app.db.pool())
            .await?;
    assert_eq!(timeline.len(), 4, "{timeline:?}");
    assert!(timeline[1].contains("proposes the action `restart-web`"));
    assert!(timeline[2].contains("started the approved action `restart-web`"));
    lab.assert_no_canary().await;
    Ok(())
}

#[tokio::test]
async fn fix_mode_may_fix_while_investigating_and_other_modes_may_not() -> R {
    let mut lab = lab("fix").await;
    let ping = lab.ping.clone();
    let (_, s) = lab.incident_on(&ping).await;
    let s = s.ok_or("no session")?;
    let r = expect!(lab.claim().await, StatusCode::OK);
    assert_eq!(r.json["mode"], "fix");
    let r = lab
        .finish(
            &s.id.to_string(),
            json!({"result": "done", "outcome": "fixed", "report": "restarted"}),
        )
        .await;
    expect!(r, StatusCode::OK);
    assert_eq!(
        lab.session(s.id).await.outcome.map(|o| o.as_str()),
        Some("fixed")
    );

    // In report mode a fix and a proposal are refused, recorded, and the session reports.
    let (group, playbook) = (lab.group.clone(), lab.playbook.clone());
    expect!(
        lab.settings(
            "group",
            &group,
            json!({"warden": {"mode": "report", "playbook": playbook, "start_delay_secs": 0}})
        )
        .await,
        StatusCode::OK
    );
    for (n, finish) in [
        json!({"result": "done", "outcome": "fixed", "report": "x"}),
        json!({"result": "done", "outcome": "proposed", "report": "x",
               "proposal": {"action": "restart-web", "reason": "y"}}),
    ]
    .into_iter()
    .enumerate()
    {
        let sensor = lab
            .a(
                Method::POST,
                "/api/v1/sensors",
                Some(json!({"device_id": lab.db, "kind": "ping", "name": format!("db ping {n}")})),
            )
            .await;
        let sensor = id(&expect!(sensor, StatusCode::CREATED).json);
        let (_, s) = lab.incident_on(&sensor).await;
        let s = s.ok_or("no session")?;
        expect!(lab.claim().await, StatusCode::OK);
        expect!(lab.finish(&s.id.to_string(), finish).await, StatusCode::OK);
        let done = lab.session(s.id).await;
        assert_eq!(done.state, SessionState::Finished);
        assert_eq!(done.outcome.map(|o| o.as_str()), Some("reported"));
        let refused: Vec<String> = sqlx::query_scalar(
            "SELECT summary FROM maintenance_session_events WHERE session_id = $1 AND kind = 'refused'",
        )
        .bind(s.id.0)
        .fetch_all(lab.app.db.pool())
        .await?;
        assert_eq!(refused.len(), 1, "{refused:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_proposal_for_an_action_not_in_the_playbook_is_refused() -> R {
    let mut lab = lab("propose").await;
    let ping = lab.ping.clone();
    let (_, s) = lab.incident_on(&ping).await;
    let s = s.ok_or("no session")?;
    expect!(lab.claim().await, StatusCode::OK);
    let r = lab
        .finish(
            &s.id.to_string(),
            json!({"result": "done", "outcome": "proposed", "report": "x",
                   "proposal": {"action": "rm-rf", "reason": "y"}}),
        )
        .await;
    expect!(r, StatusCode::OK);
    let done = lab.session(s.id).await;
    assert_eq!(done.state, SessionState::Finished);
    assert_eq!(done.outcome.map(|o| o.as_str()), Some("reported"));
    assert!(done.proposal.is_none());
    Ok(())
}

#[tokio::test]
async fn canaries_sent_back_in_events_reports_and_failures_are_never_stored() -> R {
    let mut lab = lab("report").await;
    let ping = lab.ping.clone();
    let (_, s) = lab.incident_on(&ping).await;
    let sid = s.ok_or("no session")?.id.to_string();
    expect!(lab.claim().await, StatusCode::OK);
    lab.release(&sid).await;
    let now = lab.app.state.now();
    let line = format!("{CANARY_KEY_LINE_1} {CANARY_PASSPHRASE} {CANARY_PASSWORD}");
    lab.events(
        &sid,
        json!([{"at": now, "kind": "harness", "summary": line, "detail": canary_key()},
               {"at": now, "kind": "refused", "summary": "x", "role": "not a role!",
                "detail": report_with_canaries()}]),
    )
    .await;
    let r = lab
        .finish(
            &sid,
            json!({"result": "failed", "reason": format!("login as ops/{CANARY_PASSWORD} failed"),
                   "report": report_with_canaries()}),
        )
        .await;
    expect!(r, StatusCode::OK);
    let done = lab.session(SessionId(sid.parse()?)).await;
    assert_eq!(done.state, SessionState::Failed);
    assert!(
        done.reason
            .as_deref()
            .is_some_and(|r| r.contains("[redacted]"))
    );
    // Every answer touched, read again as the administrator would.
    for path in [
        format!("/api/v1/maintenance-sessions/{sid}"),
        "/api/v1/maintenance-sessions".to_owned(),
        "/api/v1/timeline".to_owned(),
        "/api/v1/audit".to_owned(),
        "/api/v1/credentials".to_owned(),
        "/api/v1/wardens".to_owned(),
        "/api/v1/playbooks".to_owned(),
    ] {
        let r = lab.a(Method::GET, &path, None).await;
        assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.text);
    }
    lab.assert_no_canary().await;
    Ok(())
}

#[tokio::test]
async fn credentials_are_released_only_when_allowed() -> R {
    let mut lab = lab("report").await;
    // The db device's credential loses its flag after the session is made: it is checked again
    // at release time.
    let ping = lab.ping.clone();
    let (_, s) = lab.incident_on(&ping).await;
    let s = s.ok_or("no session")?;
    let sid = s.id.to_string();
    let key_cred = lab.key_cred.clone();
    expect!(
        lab.a(
            Method::PATCH,
            &format!("/api/v1/credentials/{key_cred}"),
            Some(json!({"warden_release": false})),
        )
        .await,
        StatusCode::OK
    );
    assert!(
        lab.app
            .audit_actions()
            .await
            .contains(&"credential.update".to_owned())
    );
    // Not before the claim.
    let (r, _) = lab.release(&sid).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    expect!(lab.claim().await, StatusCode::OK);

    // Another Warden's token learns nothing.
    let other = lab
        .a(
            Method::POST,
            "/api/v1/probes",
            Some(json!({"name": "remote"})),
        )
        .await;
    let other_probe = expect!(other, StatusCode::CREATED).json["probe"]["id"].clone();
    let other = lab
        .a(
            Method::POST,
            "/api/v1/wardens",
            Some(json!({"probe_id": other_probe})),
        )
        .await;
    let other_token = expect!(other, StatusCode::CREATED).json["token"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let mine = std::mem::replace(&mut lab.token, other_token);
    let (r, _) = lab.release(&sid).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    lab.token = mine;

    let (_, creds) = lab.release(&sid).await;
    let creds = creds.ok_or("no bundle")?;
    assert_eq!(
        creds.iter().map(|c| c.id.to_string()).collect::<Vec<_>>(),
        vec![lab.pw_cred.clone()]
    );
    let (r, _) = lab.release(&sid).await;
    assert_eq!(r.code(), "already_released");

    // A session for a credential that is not marked has no credential for the host at all.
    let pw = lab.pw_cred.clone();
    lab.a(
        Method::PATCH,
        &format!("/api/v1/credentials/{pw}"),
        Some(json!({"warden_release": false})),
    )
    .await;
    lab.finish(
        &sid,
        json!({"result": "done", "outcome": "reported", "report": ""}),
    )
    .await;
    let device = lab.device.clone();
    let sensor = lab
        .a(
            Method::POST,
            "/api/v1/sensors",
            Some(json!({"device_id": device, "kind": "ping", "name": "Ping 2"})),
        )
        .await;
    let sensor = id(&expect!(sensor, StatusCode::CREATED).json);
    let (_, s2) = lab.incident_on(&sensor).await;
    let s2 = s2.ok_or("no second session")?;
    assert!(s2.hosts.iter().all(|h| h.credential.is_none()));
    expect!(lab.claim().await, StatusCode::OK);
    let (_, creds) = lab.release(&s2.id.to_string()).await;
    assert_eq!(creds.map(|c| c.len()), Some(0));

    // Past the deadline the Warden is told to stop.
    lab.app
        .clock
        .advance(wardens::INVESTIGATE_FOR + TimeDelta::seconds(1));
    let r = lab.events(&s2.id.to_string(), json!([])).await;
    assert_eq!(r.json["stop"], true);
    Ok(())
}

#[tokio::test]
async fn no_release_after_the_deadline_or_a_cancel() -> R {
    let mut lab = lab("report").await;
    let ping = lab.ping.clone();
    let (_, s) = lab.incident_on(&ping).await;
    let sid = s.ok_or("no session")?.id.to_string();
    expect!(lab.claim().await, StatusCode::OK);
    lab.app
        .clock
        .advance(wardens::INVESTIGATE_FOR + TimeDelta::seconds(1));
    let (r, _) = lab.release(&sid).await;
    assert_eq!(r.code(), "session_over");

    // A fresh session, cancelled by an administrator while held.
    let port = lab
        .a(
            Method::POST,
            "/api/v1/sensors",
            Some(json!({"device_id": lab.db, "kind": "ping", "name": "db ping"})),
        )
        .await;
    let port = id(&expect!(port, StatusCode::CREATED).json);
    let (_, s) = lab.incident_on(&port).await;
    let sid = s.ok_or("no session")?.id.to_string();
    expect!(lab.claim().await, StatusCode::OK);
    let r = lab
        .a(
            Method::POST,
            &format!("/api/v1/maintenance-sessions/{sid}/cancel"),
            Some(json!({"reason": "not now"})),
        )
        .await;
    assert_eq!(
        expect!(r, StatusCode::OK).json["session"]["state"],
        "cancelled"
    );
    let (r, _) = lab.release(&sid).await;
    assert_eq!(r.code(), "session_over");
    let r = lab.events(&sid, json!([])).await;
    assert_eq!(r.json["stop"], true);
    let r = lab
        .finish(
            &sid,
            json!({"result": "done", "outcome": "reported", "report": ""}),
        )
        .await;
    assert_eq!(r.json["stop"], true);
    Ok(())
}

#[tokio::test]
async fn a_warden_token_is_accepted_only_on_the_warden_api_and_nothing_else_there() -> R {
    let mut lab = lab("report").await;
    let mut w = lab.warden_client();
    for (m, p) in [
        (Method::GET, "/api/v1/tree"),
        (Method::GET, "/api/v1/credentials"),
        (Method::GET, "/api/v1/maintenance-sessions"),
        (Method::POST, "/api/v1/maintenance-sessions"),
    ] {
        let r = w.request(m.clone(), p, Some(json!({}))).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{m} {p}: {}", r.text);
    }
    // The administrator's session is not a Warden.
    let r = lab
        .a(Method::POST, "/api/v1/warden/sessions/claim", None)
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // Nor is a personal API token, even an administrator's.
    let t = lab
        .a(
            Method::POST,
            "/api/v1/tokens",
            Some(json!({"name": "script", "role": "admin"})),
        )
        .await;
    let secret = expect!(t, StatusCode::CREATED).json["secret"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let mut p = lab.app.client();
    p.bearer = Some(secret);
    p.csrf = false;
    for path in ["/api/v1/warden/sessions/claim", "/api/v1/warden/hello"] {
        let r = p
            .request(
                Method::POST,
                path,
                Some(json!({"version": "1", "harnesses": []})),
            )
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{path}: {}", r.text);
    }
    // A rotated token stops at once.
    let warden = lab.warden.clone();
    let r = lab
        .a(
            Method::POST,
            &format!("/api/v1/wardens/{warden}/token"),
            None,
        )
        .await;
    let fresh = expect!(r, StatusCode::OK).json["token"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let r = w
        .request(Method::POST, "/api/v1/warden/sessions/claim", None)
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    lab.token = fresh;
    expect!(lab.claim().await, StatusCode::NO_CONTENT);
    // The token itself is never in a list or the audit trail.
    let list = lab.a(Method::GET, "/api/v1/wardens", None).await;
    assert!(!list.text.contains(&lab.token));
    let audit: Vec<String> =
        sqlx::query_scalar("SELECT concat(before::text, after::text) FROM audit_log")
            .fetch_all(lab.app.db.pool())
            .await?;
    assert!(audit.iter().all(|a| !a.contains(&lab.token)));
    Ok(())
}

#[tokio::test]
async fn the_policy_is_inherited_admin_only_and_falls_back_to_report() -> R {
    let mut lab = lab("fix").await;
    let device = lab.device.clone();
    let r = lab
        .a(Method::GET, &format!("/api/v1/sensors/{}", lab.ping), None)
        .await;
    let eff = &expect!(r, StatusCode::OK).json["effective"]["warden"];
    assert_eq!(eff["value"]["mode"], "fix");
    assert_eq!(eff["source"]["node_name"], "Servers");

    // An operator may not set it; a playbook that does not exist is refused.
    let mut admin = lab.app.client();
    std::mem::swap(&mut admin, &mut lab.admin);
    let mut op = lab.app.user(&mut admin, "olga", "operator").await;
    std::mem::swap(&mut admin, &mut lab.admin);
    let cur = op.get(&format!("/api/v1/devices/{device}")).await;
    let r = op
        .patch(
            &format!("/api/v1/nodes/device/{device}/settings"),
            json!({"version": ver(&cur.json), "settings": {"warden": {"mode": "off"}}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    assert_eq!(r.code(), "warden_admin_only");
    let r = lab
        .settings(
            "device",
            &device,
            json!({"warden": {"mode": "fix", "playbook": uuid::Uuid::now_v7()}}),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);

    // The device's own policy replaces the group's as a whole: fix without a playbook reports.
    expect!(
        lab.settings(
            "device",
            &device,
            json!({"warden": {"mode": "fix", "start_delay_secs": 0}})
        )
        .await,
        StatusCode::OK
    );
    let ping = lab.ping.clone();
    let (_, s) = lab.incident_on(&ping).await;
    let s = s.ok_or("no session")?;
    assert_eq!(s.mode.as_str(), "report");
    assert!(s.playbook.is_none());
    assert_eq!(s.hosts.len(), 1);
    lab.app
        .state
        .store
        .incidents()
        .close(s.incident_id, lab.app.state.now())
        .await?;
    wardens::incident_closed(
        &lab.app.state.store,
        &lab.app.state.events,
        s.incident_id,
        lab.app.state.now(),
    )
    .await?;

    // Off below means no session; and a playbook gone from under the policy means report.
    expect!(
        lab.settings("device", &device, json!({"warden": {"mode": "off"}}))
            .await,
        StatusCode::OK
    );
    let (inc, s) = lab.incident_on(&ping).await;
    assert!(s.is_none());
    lab.app
        .state
        .store
        .incidents()
        .close(inc.id, lab.app.state.now())
        .await?;
    expect!(
        lab.settings("device", &device, json!({"warden": null}))
            .await,
        StatusCode::OK
    );
    // A playbook still named is not deleted.
    let pb = lab.playbook.clone();
    let cur = lab
        .a(Method::GET, &format!("/api/v1/playbooks/{pb}"), None)
        .await;
    let r = lab
        .a(
            Method::DELETE,
            &format!("/api/v1/playbooks/{pb}?version={}", cur.json["version"]),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(r.code(), "in_use");
    sqlx::query("DELETE FROM warden_playbooks WHERE id = $1::uuid")
        .bind(&pb)
        .execute(lab.app.db.pool())
        .await?;
    // The device inherits the group's fix policy again, but its playbook is gone.
    let (_, s) = lab.incident_on(&ping).await;
    let s = s.ok_or("no session")?;
    assert_eq!(s.mode.as_str(), "report");
    Ok(())
}

/// A queued session on `sensor`'s device made directly, then moved to `state`.
async fn stored_session(lab: &Lab, sensor: &str, state: Option<SessionState>) -> SessionId {
    let store = &lab.app.state.store;
    let sensor = store
        .tree()
        .sensor(SensorId(sensor.parse().unwrap_or_default()))
        .await
        .expect("sensor");
    let device = store.tree().device(sensor.device_id).await.expect("device");
    let inc = store
        .incidents()
        .open(&NewIncident {
            id: IncidentId::new(),
            subject: IncidentSubject::Sensor(sensor.id),
            severity: "down".into(),
            summary: "x".into(),
            opened_at: lab.app.state.now(),
            simulated: false,
            facts: json!({}),
        })
        .await
        .expect("incident");
    let s = store
        .maintenance_sessions()
        .create(&probeward_store::NewMaintenanceSession {
            id: SessionId::new(),
            incident_id: inc.id,
            sensor_id: sensor.id,
            device_id: device.id,
            probe_id: device.probe_id,
            warden_id: probeward_model::WardenId(lab.warden.parse().unwrap_or_default()),
            mode: probeward_model::WardenMode::Report,
            harness: None,
            playbook_id: None,
            playbook: None,
            hosts: vec![],
            created_at: lab.app.state.now(),
            deadline_at: lab.app.state.now() + wardens::CLAIM_WITHIN,
        })
        .await
        .expect("session");
    if let Some(state) = state {
        store
            .maintenance_sessions()
            .transition(
                s.id,
                &[SessionState::Queued],
                &probeward_store::SessionChange {
                    state: Some(state),
                    finished_at: state.is_terminal().then(|| lab.app.state.now()),
                    ..Default::default()
                },
            )
            .await
            .expect("transition");
    }
    s.id
}

async fn new_sensor(lab: &mut Lab, device: &str, name: &str) -> String {
    let r = lab
        .a(
            Method::POST,
            "/api/v1/sensors",
            Some(json!({"device_id": device, "kind": "ping", "name": name})),
        )
        .await;
    id(&expect!(r, StatusCode::CREATED).json)
}

async fn skipped(lab: &Lab) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT summary FROM timeline WHERE kind = 'warden' AND summary LIKE 'No Warden session%'
         ORDER BY id",
    )
    .fetch_all(lab.app.db.pool())
    .await
    .expect("timeline")
}

#[tokio::test]
async fn a_busy_device_the_hourly_limit_and_a_full_queue_each_skip_and_say_why() -> R {
    let mut lab = lab("report").await;
    let (device, db) = (lab.device.clone(), lab.db.clone());
    // Busy: a session for the device is queued.
    let first = new_sensor(&mut lab, &device, "first").await;
    stored_session(&lab, &first, None).await;
    let ping = lab.ping.clone();
    let (_, s) = lab.incident_on(&ping).await;
    assert!(s.is_none());
    assert_eq!(skipped(&lab).await.len(), 1);
    assert!(skipped(&lab).await[0].contains("already under way"));

    // The hourly limit: three sessions for the db device, all ended.
    for n in 0..3 {
        let s = new_sensor(&mut lab, &db, &format!("db {n}")).await;
        stored_session(&lab, &s, Some(SessionState::Cancelled)).await;
    }
    let fourth = new_sensor(&mut lab, &db, "db 3").await;
    let (_, s) = lab.incident_on(&fourth).await;
    assert!(s.is_none());
    assert!(skipped(&lab).await[1].contains("in the last hour"));
    // An hour later the device may have one again.
    lab.app.clock.advance(TimeDelta::minutes(61));
    let fifth = new_sensor(&mut lab, &db, "db 4").await;
    let (_, s) = lab.incident_on(&fifth).await;
    assert!(s.is_some());

    // A full queue: ten sessions wait for the Warden (the busy one and the db one among them).
    let probe = lab.app.local_probe().await;
    let mut waiting = 2;
    let mut n = 0;
    while waiting < wardens::MAX_WAITING_PER_WARDEN {
        let d = lab
            .a(
                Method::POST,
                "/api/v1/devices",
                Some(json!({"parent": probe, "name": format!("host {n}"),
                            "address": format!("192.0.2.{}", 100 + n)})),
            )
            .await;
        let d = id(&expect!(d, StatusCode::CREATED).json);
        let s = new_sensor(&mut lab, &d, "ping").await;
        stored_session(&lab, &s, None).await;
        waiting += 1;
        n += 1;
    }
    let d = lab
        .a(
            Method::POST,
            "/api/v1/devices",
            Some(json!({"parent": probe, "name": "one more", "address": "192.0.2.200"})),
        )
        .await;
    let d = id(&expect!(d, StatusCode::CREATED).json);
    let s = new_sensor(&mut lab, &d, "ping").await;
    // The group's policy does not reach a device under the probe: give the probe one.
    let p = probe["id"].as_str().unwrap_or_default().to_owned();
    expect!(
        lab.settings(
            "probe",
            &p,
            json!({"warden": {"mode": "report", "start_delay_secs": 0}})
        )
        .await,
        StatusCode::OK
    );
    let (_, made) = lab.incident_on(&s).await;
    assert!(made.is_none());
    let all = skipped(&lab).await;
    assert!(
        all.last()
            .is_some_and(|l| l.contains("wait for the probe's Warden")),
        "{all:?}"
    );
    Ok(())
}

#[tokio::test]
async fn every_deadline_expires_with_a_simulated_now() -> R {
    let mut lab = lab("propose").await;
    let (device, db) = (lab.device.clone(), lab.db.clone());
    let store = lab.app.state.store.clone();
    let events = lab.app.state.events.clone();
    let t0 = lab.app.state.now();
    let s1 = new_sensor(&mut lab, &device, "a").await;
    let queued = stored_session(&lab, &s1, None).await;
    let s2 = new_sensor(&mut lab, &db, "b").await;
    let awaiting = stored_session(&lab, &s2, None).await;
    store
        .maintenance_sessions()
        .transition(
            awaiting,
            &[SessionState::Queued],
            &probeward_store::SessionChange {
                state: Some(SessionState::AwaitingApproval),
                deadline_at: Some(t0 + wardens::DECIDE_WITHIN),
                ..Default::default()
            },
        )
        .await?;
    // Nothing is due a moment before.
    assert_eq!(
        wardens::sweep(
            &store,
            &events,
            t0 + wardens::CLAIM_WITHIN - TimeDelta::seconds(1)
        )
        .await?,
        0
    );
    assert_eq!(
        wardens::sweep(&store, &events, t0 + wardens::CLAIM_WITHIN).await?,
        1
    );
    let q = lab.session(queued).await;
    assert_eq!(q.state, SessionState::Expired);
    assert!(
        q.reason
            .as_deref()
            .is_some_and(|r| r.contains("10 minutes"))
    );
    assert_eq!(
        wardens::sweep(&store, &events, t0 + wardens::DECIDE_WITHIN).await?,
        1
    );
    assert_eq!(lab.session(awaiting).await.state, SessionState::Expired);

    // A running investigation: 15 minutes after its claim.
    let s3 = new_sensor(&mut lab, &db, "c").await;
    let running = stored_session(&lab, &s3, None).await;
    let t1 = lab.app.state.now();
    expect!(lab.claim().await, StatusCode::OK);
    assert_eq!(
        wardens::sweep(
            &store,
            &events,
            t1 + wardens::INVESTIGATE_FOR - TimeDelta::seconds(1)
        )
        .await?,
        0
    );
    wardens::sweep(&store, &events, t1 + wardens::INVESTIGATE_FOR).await?;
    assert_eq!(lab.session(running).await.state, SessionState::Failed);

    // An approved action: claimed within 10 minutes, finished within 5 after its claim.
    let s4 = new_sensor(&mut lab, &db, "d").await;
    let approved = stored_session(&lab, &s4, Some(SessionState::Approved)).await;
    store
        .maintenance_sessions()
        .transition(
            approved,
            &[SessionState::Approved],
            &probeward_store::SessionChange {
                deadline_at: Some(t1 + wardens::EXECUTE_CLAIM_WITHIN),
                ..Default::default()
            },
        )
        .await?;
    wardens::sweep(&store, &events, t1 + wardens::EXECUTE_CLAIM_WITHIN).await?;
    assert_eq!(lab.session(approved).await.state, SessionState::Expired);
    let s5 = new_sensor(&mut lab, &db, "e").await;
    let executing = stored_session(&lab, &s5, Some(SessionState::Approved)).await;
    store
        .maintenance_sessions()
        .transition(
            executing,
            &[SessionState::Approved],
            &probeward_store::SessionChange {
                proposal: Some(probeward_model::Proposal {
                    action: "restart-web".into(),
                    reason: "r".into(),
                }),
                deadline_at: Some(t1 + wardens::EXECUTE_CLAIM_WITHIN),
                ..Default::default()
            },
        )
        .await?;
    let r = expect!(lab.claim().await, StatusCode::OK);
    assert_eq!(r.json["step"], "execute");
    let claimed = lab.session(executing).await;
    assert_eq!(claimed.state, SessionState::Executing);
    let at = claimed.claimed_at.ok_or("claimed")?;
    assert_eq!(claimed.deadline_at, at + wardens::EXECUTE_FOR);
    wardens::sweep(&store, &events, at + wardens::EXECUTE_FOR).await?;
    assert_eq!(lab.session(executing).await.state, SessionState::Failed);
    let failed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM timeline WHERE kind = 'warden' AND summary LIKE 'Warden session %'",
    )
    .fetch_one(lab.app.db.pool())
    .await?;
    assert_eq!(failed, 5);
    Ok(())
}

#[tokio::test]
async fn closing_the_incident_cancels_what_has_not_started_and_expires_a_proposal() -> R {
    let mut lab = lab("propose").await;
    let db = lab.db.clone();
    let ping = lab.ping.clone();
    let (inc, s) = lab.incident_on(&ping).await;
    let queued = s.ok_or("no session")?;
    let store = lab.app.state.store.clone();
    let events = lab.app.state.events.clone();
    store.incidents().close(inc.id, lab.app.state.now()).await?;
    wardens::incident_closed(&store, &events, inc.id, lab.app.state.now()).await?;
    let q = lab.session(queued.id).await;
    assert_eq!(q.state, SessionState::Cancelled);
    assert!(
        q.reason
            .as_deref()
            .is_some_and(|r| r.contains("recovered by itself"))
    );

    let other = new_sensor(&mut lab, &db, "db").await;
    let (inc, s) = lab.incident_on(&other).await;
    let s = s.ok_or("no session")?;
    expect!(lab.claim().await, StatusCode::OK);
    lab.finish(
        &s.id.to_string(),
        json!({"result": "done", "outcome": "proposed", "report": "r",
               "proposal": {"action": "restart-web", "reason": "x"}}),
    )
    .await;
    assert_eq!(
        lab.session(s.id).await.state,
        SessionState::AwaitingApproval
    );
    store.incidents().close(inc.id, lab.app.state.now()).await?;
    wardens::incident_closed(&store, &events, inc.id, lab.app.state.now()).await?;
    assert_eq!(lab.session(s.id).await.state, SessionState::Expired);
    let r = lab
        .a(
            Method::POST,
            &format!("/api/v1/maintenance-sessions/{}/approve", s.id),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    Ok(())
}

#[tokio::test]
async fn the_switch_and_a_disabled_warden_stop_everything() -> R {
    let mut lab = lab("report").await;
    let db = lab.db.clone();
    let ping = lab.ping.clone();
    let (_, s) = lab.incident_on(&ping).await;
    let held = s.ok_or("no session")?;
    expect!(lab.claim().await, StatusCode::OK);
    let other = new_sensor(&mut lab, &db, "db").await;
    let (_, s) = lab.incident_on(&other).await;
    let queued = s.ok_or("no session")?;

    let r = lab
        .a(
            Method::PUT,
            "/api/v1/settings/warden",
            Some(json!({"enabled": false})),
        )
        .await;
    let r = expect!(r, StatusCode::OK);
    assert_eq!(r.json["sessions_cancelled"], 2);
    assert_eq!(lab.session(queued.id).await.state, SessionState::Cancelled);
    let r = lab.events(&held.id.to_string(), json!([])).await;
    assert_eq!(r.json["stop"], true);
    expect!(lab.claim().await, StatusCode::NO_CONTENT);
    let r = lab
        .w(
            Method::POST,
            "/api/v1/warden/hello",
            Some(json!({"version": "1", "harnesses": ["claude"]})),
        )
        .await;
    assert_eq!(r.json["enabled"], false);
    // Nothing new is queued while off.
    let third = new_sensor(&mut lab, &db, "db 2").await;
    let (_, s) = lab.incident_on(&third).await;
    assert!(s.is_none());
    let r = lab.a(Method::GET, "/api/v1/settings/warden", None).await;
    assert_eq!(r.json["enabled"], false);

    // On again, the Warden works; disabled, it gets 204 and enabled: false.
    expect!(
        lab.a(
            Method::PUT,
            "/api/v1/settings/warden",
            Some(json!({"enabled": true}))
        )
        .await,
        StatusCode::OK
    );
    let fourth = new_sensor(&mut lab, &db, "db 3").await;
    let (_, s) = lab.incident_on(&fourth).await;
    let s = s.ok_or("no session after switching on")?;
    let warden = lab.warden.clone();
    expect!(
        lab.a(
            Method::PATCH,
            &format!("/api/v1/wardens/{warden}"),
            Some(json!({"enabled": false})),
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(lab.session(s.id).await.state, SessionState::Cancelled);
    expect!(lab.claim().await, StatusCode::NO_CONTENT);
    let r = lab
        .w(
            Method::POST,
            "/api/v1/warden/hello",
            Some(json!({"version": "1", "harnesses": []})),
        )
        .await;
    assert_eq!(r.json["enabled"], false);
    Ok(())
}

#[tokio::test]
async fn export_and_import_carry_the_policy_by_playbook_name() -> R {
    let mut lab = lab("propose").await;
    let (group, playbook) = (lab.group.clone(), lab.playbook.clone());
    expect!(
        lab.settings(
            "group",
            &group,
            json!({"warden": {"mode": "propose", "playbook": playbook, "start_delay_secs": 600}})
        )
        .await,
        StatusCode::OK
    );
    let r = lab
        .a(
            Method::GET,
            "/api/v1/config/export?scope=tree&layout=single&format=json",
            None,
        )
        .await;
    let files = expect!(r, StatusCode::OK).json["files"].clone();
    let text = files.to_string();
    assert!(
        text.contains("\"Shop\"") || text.contains("playbook: Shop"),
        "{text}"
    );
    assert!(!text.contains(&lab.playbook));
    // Clear the setting, then import the files back.
    expect!(
        lab.settings("group", &group, json!({"warden": null})).await,
        StatusCode::OK
    );
    let body = json!({"files": files});
    let plan = lab
        .a(
            Method::POST,
            "/api/v1/config/import/plan",
            Some(body.clone()),
        )
        .await;
    let plan = expect!(plan, StatusCode::OK);
    let mut apply = body;
    apply["plan_id"] = plan.json["plan"]["plan_id"].clone();
    expect!(
        lab.a(Method::POST, "/api/v1/config/import/apply", Some(apply))
            .await,
        StatusCode::OK
    );
    let g = lab
        .a(Method::GET, &format!("/api/v1/groups/{group}"), None)
        .await;
    let g = expect!(g, StatusCode::OK);
    let settings = &g.json["group"]["settings"];
    let settings = if settings.is_null() {
        &g.json["settings"]
    } else {
        settings
    };
    assert_eq!(settings["warden"]["mode"], "propose", "{}", g.text);
    assert_eq!(settings["warden"]["playbook"], lab.playbook.as_str());
    assert_eq!(settings["warden"]["start_delay_secs"], 600);
    lab.assert_no_canary().await;
    Ok(())
}

/// A destination the incidents of these tests page.
async fn destination(lab: &mut Lab) -> String {
    let r = lab
        .a(
            Method::POST,
            "/api/v1/destinations",
            Some(json!({"name": "Ops", "kind": "email", "config": {"to": ["ops@example.org"]}})),
        )
        .await;
    id(&expect!(r, StatusCode::CREATED).json)
}

/// The Warden notifications stored for `incident`: each payload and the destinations it waits
/// for, every payload checked against the published schema.
async fn warden_notifications(lab: &Lab, incident: IncidentId) -> Vec<(Value, Vec<String>)> {
    let rows: Vec<(uuid::Uuid, String, Value)> = sqlx::query_as(
        "SELECT id, event_type, payload FROM notification_events
         WHERE incident_id = $1 AND event_type LIKE 'warden_%' ORDER BY created_at, id",
    )
    .bind(incident.0)
    .fetch_all(lab.app.db.pool())
    .await
    .expect("events");
    let schema_text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/webhook-payload.schema.json"
    ))
    .expect("the schema file");
    let schema = jsonschema::options()
        .should_validate_formats(true)
        .build(&serde_json::from_str(&schema_text).expect("JSON"))
        .expect("the schema compiles");
    let mut out = Vec::new();
    for (event, event_type, payload) in rows {
        let errors: Vec<String> = schema
            .iter_errors(&payload)
            .map(|e| e.to_string())
            .collect();
        assert!(errors.is_empty(), "{errors:#?}\n{payload:#}");
        assert_eq!(payload["event_type"], event_type.as_str());
        let to: Vec<String> = sqlx::query_scalar(
            "SELECT destination_id::text FROM notification_deliveries
             WHERE event_id = $1 AND status = 'pending'",
        )
        .bind(event)
        .fetch_all(lab.app.db.pool())
        .await
        .expect("deliveries");
        out.push((payload, to));
    }
    out
}

#[tokio::test]
async fn a_sessions_report_or_failure_is_sent_to_whoever_the_incident_paged() -> R {
    let mut lab = lab("report").await;
    let dest = destination(&mut lab).await;
    let ping = lab.ping.clone();

    // A failure, with a credential in its reason.
    let (inc, s) = lab
        .incident_paging(&ping, std::slice::from_ref(&dest))
        .await;
    let sid = s.ok_or("no session")?.id.to_string();
    expect!(lab.claim().await, StatusCode::OK);
    lab.release(&sid).await;
    let r = lab
        .finish(
            &sid,
            json!({"result": "failed", "reason": format!("login as ops/{CANARY_PASSWORD} failed"),
                   "report": ""}),
        )
        .await;
    expect!(r, StatusCode::OK);
    let sent = warden_notifications(&lab, inc.id).await;
    assert_eq!(sent.len(), 1);
    let (p, to) = &sent[0];
    assert_eq!(p["event_type"], "warden_failed");
    assert_eq!(to, &vec![dest.clone()]);
    assert_eq!(p["warden"]["state"], "failed");
    assert_eq!(p["warden"]["session_id"], sid.as_str());
    let reason = p["warden"]["reason"].as_str().ok_or("reason")?;
    assert!(reason.contains("[redacted]"), "{reason}");
    assert!(
        p["summary"]
            .as_str()
            .ok_or("summary")?
            .starts_with("WARDEN ")
    );
    assert_eq!(p["incident"]["id"], inc.id.to_string());
    assert_eq!(p["sensor"]["id"], ping.as_str());
    assert!(p["links"]["ui_incident"].as_str().is_some());
    let store = lab.app.state.store.clone();
    store.incidents().close(inc.id, lab.app.state.now()).await?;

    // A report.
    let (inc, s) = lab
        .incident_paging(&ping, std::slice::from_ref(&dest))
        .await;
    let sid = s.ok_or("no session")?.id.to_string();
    expect!(lab.claim().await, StatusCode::OK);
    lab.release(&sid).await;
    let r = lab
        .finish(
            &sid,
            json!({"result": "done", "outcome": "reported", "report": report_with_canaries()}),
        )
        .await;
    expect!(r, StatusCode::OK);
    let sent = warden_notifications(&lab, inc.id).await;
    assert_eq!(sent.len(), 1);
    let (p, to) = &sent[0];
    assert_eq!(p["event_type"], "warden_report");
    assert_eq!(to, &vec![dest.clone()]);
    assert_eq!(p["warden"]["outcome"], "reported");
    let report = p["warden"]["report"].as_str().ok_or("report")?;
    assert!(report.starts_with("# What I found"), "{report}");
    assert!(report.contains("[redacted]"), "{report}");
    store.incidents().close(inc.id, lab.app.state.now()).await?;

    // A session nobody claimed expires and says so.
    let (inc, s) = lab
        .incident_paging(&ping, std::slice::from_ref(&dest))
        .await;
    s.ok_or("no session")?;
    let at = lab.app.state.now() + wardens::CLAIM_WITHIN + TimeDelta::seconds(1);
    assert_eq!(wardens::sweep_and_notify(&lab.app.state, at).await?, 1);
    let sent = warden_notifications(&lab, inc.id).await;
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0["event_type"], "warden_failed");
    assert_eq!(sent[0].0["warden"]["state"], "expired");
    store.incidents().close(inc.id, lab.app.state.now()).await?;

    // An incident that paged nobody sends nothing, and neither does a cancelled session. These
    // are on the other device: the first has had its three sessions for the hour.
    let db = lab.db.clone();
    let other = new_sensor(&mut lab, &db, "db ping").await;
    let (inc, s) = lab.incident_on(&other).await;
    let sid = s.ok_or("no session")?.id.to_string();
    expect!(lab.claim().await, StatusCode::OK);
    let r = lab
        .finish(
            &sid,
            json!({"result": "done", "outcome": "reported", "report": "fine"}),
        )
        .await;
    expect!(r, StatusCode::OK);
    assert!(warden_notifications(&lab, inc.id).await.is_empty());
    store.incidents().close(inc.id, lab.app.state.now()).await?;
    let (inc, s) = lab
        .incident_paging(&other, std::slice::from_ref(&dest))
        .await;
    let sid = s.ok_or("no session")?.id.to_string();
    let r = lab
        .a(
            Method::POST,
            &format!("/api/v1/maintenance-sessions/{sid}/cancel"),
            Some(json!({"reason": "not now"})),
        )
        .await;
    expect!(r, StatusCode::OK);
    assert!(warden_notifications(&lab, inc.id).await.is_empty());

    lab.assert_no_canary().await;
    Ok(())
}

#[tokio::test]
async fn a_proposal_is_sent_with_the_action_it_waits_on() -> R {
    let mut lab = lab("propose").await;
    let dest = destination(&mut lab).await;
    let ping = lab.ping.clone();
    let (inc, s) = lab
        .incident_paging(&ping, std::slice::from_ref(&dest))
        .await;
    let sid = s.ok_or("no session")?.id.to_string();
    expect!(lab.claim().await, StatusCode::OK);
    lab.release(&sid).await;
    let r = lab
        .finish(
            &sid,
            json!({"result": "done", "outcome": "proposed", "report": "nginx is stopped.",
                   "proposal": {"action": "restart-web",
                                "reason": format!("it stopped; ops:{CANARY_PASSWORD}")}}),
        )
        .await;
    expect!(r, StatusCode::OK);
    assert_eq!(
        lab.session(SessionId(sid.parse()?)).await.state,
        SessionState::AwaitingApproval
    );
    let sent = warden_notifications(&lab, inc.id).await;
    assert_eq!(sent.len(), 1);
    let (p, to) = &sent[0];
    assert_eq!(p["event_type"], "warden_proposal");
    assert_eq!(to, &vec![dest]);
    let proposal = &p["warden"]["proposal"];
    assert_eq!(proposal["action"], "restart-web");
    assert_eq!(proposal["title"], "Restart nginx");
    assert_eq!(proposal["role"], "incident");
    assert!(
        proposal["reason"]
            .as_str()
            .is_some_and(|r| r.contains("[redacted]"))
    );
    assert!(
        p["summary"]
            .as_str()
            .is_some_and(|s| s.contains("proposes `Restart nginx`, approval needed")),
        "{}",
        p["summary"]
    );
    lab.assert_no_canary().await;
    Ok(())
}

/// Give the group a policy in report mode with the playbook and `delay` seconds of start delay.
async fn set_delay(lab: &mut Lab, delay: u32) {
    let (group, playbook) = (lab.group.clone(), lab.playbook.clone());
    expect!(
        lab.settings(
            "group",
            &group,
            json!({"warden": {"mode": "report", "playbook": playbook, "start_delay_secs": delay}})
        )
        .await,
        StatusCode::OK
    );
}

async fn session_count(lab: &Lab) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM maintenance_sessions")
        .fetch_one(lab.app.db.pool())
        .await
        .expect("count")
}

#[tokio::test]
async fn an_incident_still_open_after_the_start_delay_gets_exactly_one_session() -> R {
    let mut lab = lab("report").await;
    set_delay(&mut lab, 300).await;
    let store = lab.app.state.store.clone();
    let events = lab.app.state.events.clone();
    let r = lab
        .a(Method::GET, &format!("/api/v1/sensors/{}", lab.ping), None)
        .await;
    assert_eq!(
        expect!(r, StatusCode::OK).json["effective"]["warden"]["value"]["start_delay_secs"],
        300
    );

    // Nothing is queued when the incident opens, nor before it has been open five minutes.
    let ping = lab.ping.clone();
    let (inc, s) = lab.incident_on(&ping).await;
    assert!(s.is_none());
    assert_eq!(session_count(&lab).await, 0);
    expect!(lab.claim().await, StatusCode::NO_CONTENT);
    lab.app.clock.advance(TimeDelta::seconds(299));
    assert!(
        wardens::start_deferred(&store, &events, lab.app.state.now())
            .await?
            .is_empty()
    );
    assert_eq!(session_count(&lab).await, 0);

    // At five minutes it is queued as it would have been at once, and only once.
    lab.app.clock.advance(TimeDelta::seconds(1));
    let started = wardens::start_deferred(&store, &events, lab.app.state.now()).await?;
    // PostgreSQL keeps microseconds.
    let queued_at = lab.app.state.now().trunc_subsecs(6);
    assert_eq!(started.len(), 1);
    let s = &started[0];
    assert_eq!(s.incident_id, inc.id);
    assert_eq!(s.state, SessionState::Queued);
    assert_eq!(s.created_at, queued_at);
    assert_eq!(s.deadline_at, queued_at + wardens::CLAIM_WITHIN);
    lab.app.clock.advance(TimeDelta::minutes(1));
    assert!(
        wardens::start_deferred(&store, &events, lab.app.state.now())
            .await?
            .is_empty()
    );
    assert_eq!(session_count(&lab).await, 1);

    // Its claim deadline counts from when it was queued, not from when the incident opened.
    lab.app
        .clock
        .set(queued_at + wardens::CLAIM_WITHIN - TimeDelta::seconds(1));
    assert_eq!(
        wardens::sweep(&store, &events, lab.app.state.now()).await?,
        0
    );
    let r = expect!(lab.claim().await, StatusCode::OK);
    assert_eq!(id(&r.json), s.id.to_string());
    assert_eq!(r.json["incident"]["id"], inc.id.to_string());
    Ok(())
}

#[tokio::test]
async fn an_incident_that_recovers_within_the_start_delay_gets_no_session() -> R {
    let mut lab = lab("report").await;
    set_delay(&mut lab, 300).await;
    let dest = destination(&mut lab).await;
    let store = lab.app.state.store.clone();
    let events = lab.app.state.events.clone();
    let ping = lab.ping.clone();
    let (inc, s) = lab.incident_paging(&ping, &[dest]).await;
    assert!(s.is_none());

    // A backup takes the host away for two minutes.
    lab.app.clock.advance(TimeDelta::minutes(2));
    store.incidents().close(inc.id, lab.app.state.now()).await?;
    wardens::incident_closed(&store, &events, inc.id, lab.app.state.now()).await?;
    let said = skipped(&lab).await;
    assert_eq!(
        said,
        vec![
            "No Warden session: the incident closed before the Warden delay of 5 minutes was \
             over"
                .to_owned()
        ]
    );

    // Long after the delay nothing is queued, claimed or sent.
    lab.app.clock.advance(TimeDelta::hours(1));
    assert!(
        wardens::start_deferred(&store, &events, lab.app.state.now())
            .await?
            .is_empty()
    );
    assert_eq!(session_count(&lab).await, 0);
    expect!(lab.claim().await, StatusCode::NO_CONTENT);
    assert!(warden_notifications(&lab, inc.id).await.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_start_delay_of_zero_queues_at_once_and_the_bounds_are_checked() -> R {
    let mut lab = lab("report").await;
    set_delay(&mut lab, 0).await;
    let ping = lab.ping.clone();
    let (inc, s) = lab.incident_on(&ping).await;
    let s = s.ok_or("no session queued at once")?;
    assert_eq!(s.incident_id, inc.id);
    assert_eq!(s.created_at, inc.opened_at);

    let group = lab.group.clone();
    for bad in [json!(86_401), json!(-1), json!("5m")] {
        let r = lab
            .settings(
                "group",
                &group,
                json!({"warden": {"mode": "report", "start_delay_secs": bad}}),
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}: {}", r.text);
    }
    expect!(
        lab.settings(
            "group",
            &group,
            json!({"warden": {"mode": "report", "start_delay_secs": 86_400}})
        )
        .await,
        StatusCode::OK
    );
    // Without the field, the default of five minutes.
    expect!(
        lab.settings("group", &group, json!({"warden": {"mode": "report"}}))
            .await,
        StatusCode::OK
    );
    let g = lab
        .a(Method::GET, &format!("/api/v1/groups/{group}"), None)
        .await;
    assert!(g.text.contains("\"start_delay_secs\":300"), "{}", g.text);
    Ok(())
}

#[tokio::test]
async fn the_busy_device_and_the_limits_are_checked_when_the_delay_is_over() -> R {
    let mut lab = lab("report").await;
    set_delay(&mut lab, 300).await;
    let store = lab.app.state.store.clone();
    let events = lab.app.state.events.clone();
    let (device, db) = (lab.device.clone(), lab.db.clone());

    // The web device is busy when its incident opens, and free again before the delay is over.
    let first = new_sensor(&mut lab, &device, "first").await;
    let busy = stored_session(&lab, &first, None).await;
    let ping = lab.ping.clone();
    let (freed, s) = lab.incident_on(&ping).await;
    assert!(s.is_none());
    assert!(skipped(&lab).await.is_empty());
    store
        .maintenance_sessions()
        .transition(
            busy,
            &[SessionState::Queued],
            &wardens::ending(SessionState::Cancelled, "test", lab.app.state.now()),
        )
        .await?;

    // The db device is free when its incident opens, and busy when the delay is over.
    let other = new_sensor(&mut lab, &db, "db").await;
    let (blocked, s) = lab.incident_on(&other).await;
    assert!(s.is_none());
    let late = new_sensor(&mut lab, &db, "late").await;
    stored_session(&lab, &late, None).await;

    lab.app.clock.advance(TimeDelta::minutes(5));
    let started = wardens::start_deferred(&store, &events, lab.app.state.now()).await?;
    let incidents: Vec<IncidentId> = started.iter().map(|s| s.incident_id).collect();
    assert_eq!(incidents, vec![freed.id]);
    let said = skipped(&lab).await;
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].contains("already under way"));
    let on_blocked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM timeline WHERE incident_id = $1 AND kind = 'warden'",
    )
    .bind(blocked.id.0)
    .fetch_one(lab.app.db.pool())
    .await?;
    assert_eq!(on_blocked, 1);
    Ok(())
}
