//! A runtime on a scratch database with scripted sensors, a fake notification transport and a
//! manual clock. Tests drive it through the API and by moving the clock.

use crate::common::{App, Client};
use async_trait::async_trait;
use axum::http::StatusCode;
use chrono::TimeDelta;
use probeward_model::{ChannelValue, FailureKind, Health, PollOutcome, SensorEvent};
use probeward_sensors::registry::CredentialRequirement;
use probeward_sensors::{PollContext, PollOutput, Registry, Sensor};
use probeward_server::build_router;
use probeward_server::notify::transport::{SendError, Target, Transport};
use probeward_server::runtime::poller::{RegistryFactory, SensorFactory};
use probeward_server::runtime::writers::WriterConfig;
use probeward_server::runtime::{Runtime, RuntimeOptions};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// What a scripted sensor answers.
#[derive(Clone, Debug)]
pub enum Behave {
    Up(f64),
    Fail(FailureKind, &'static str),
    /// A successful poll with these channel values and message, as the real sensor of the
    /// kind would report them.
    Channels(&'static [(&'static str, f64)], &'static str),
    /// What a receiver sensor reports: the count of matches, the matches as events (key and
    /// summary) and the state the sensor sets itself while something matched.
    Receiver {
        matched: f64,
        events: &'static [(&'static str, &'static str)],
        verdict: Option<Health>,
    },
}

#[derive(Default)]
pub struct Script {
    behaviour: Mutex<HashMap<(IpAddr, String), Behave>>,
    polls: Mutex<Vec<(IpAddr, String)>>,
    /// Credential kinds seen per poll, to show which credential a poll got.
    credentials: Mutex<Vec<Option<String>>>,
    /// The secret part of the credential each poll got (a password, a community, a secret's
    /// value), to show which value of a rotated credential was used.
    secrets: Mutex<Vec<Option<String>>>,
}

impl Script {
    pub fn set(&self, address: &str, kind: &str, b: Behave) {
        let a: IpAddr = address.parse().expect("address");
        self.behaviour
            .lock()
            .expect("lock")
            .insert((a, kind.to_owned()), b);
    }

    pub fn polls_of(&self, address: &str, kind: &str) -> usize {
        let a: IpAddr = address.parse().expect("address");
        self.polls
            .lock()
            .expect("lock")
            .iter()
            .filter(|(x, k)| *x == a && k == kind)
            .count()
    }

    pub fn credentials_seen(&self) -> Vec<Option<String>> {
        self.credentials.lock().expect("lock").clone()
    }

    pub fn secrets_seen(&self) -> Vec<Option<String>> {
        self.secrets.lock().expect("lock").clone()
    }
}

fn secret_part(c: &probeward_model::Credential) -> Option<String> {
    use probeward_model::Credential as C;
    match c {
        C::SshPassword { password, .. } | C::Login { password, .. } => Some(password.clone()),
        C::SnmpV2c { community } => Some(community.clone()),
        C::Secret { value } => Some(value.clone()),
        _ => None,
    }
}

struct Scripted {
    kind: String,
    script: Arc<Script>,
}

#[async_trait]
impl Sensor for Scripted {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let a = ctx.target.address;
        self.script
            .polls
            .lock()
            .expect("lock")
            .push((a, self.kind.clone()));
        self.script
            .credentials
            .lock()
            .expect("lock")
            .push(ctx.credential.as_ref().map(|c| c.kind().to_owned()));
        self.script
            .secrets
            .lock()
            .expect("lock")
            .push(ctx.credential.as_ref().and_then(secret_part));
        let b = self
            .script
            .behaviour
            .lock()
            .expect("lock")
            .get(&(a, self.kind.clone()))
            .cloned()
            .unwrap_or(Behave::Up(1.0));
        let n = previous
            .as_ref()
            .and_then(|v| v.get("n"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let state = Some(json!({ "n": n + 1 }));
        match b {
            Behave::Up(v) => PollOutput {
                outcome: PollOutcome::Ok {
                    channels: vec![ChannelValue::new("response_time", v)],
                    verdict: None,
                    message: None,
                    descriptors: Box::default(),
                    events: Box::default(),
                },
                state,
            },
            Behave::Channels(values, msg) => PollOutput {
                outcome: PollOutcome::Ok {
                    channels: values
                        .iter()
                        .map(|(k, v)| ChannelValue::new(*k, *v))
                        .collect(),
                    verdict: None,
                    message: Some(msg.to_owned()),
                    descriptors: Box::default(),
                    events: Box::default(),
                },
                state,
            },
            Behave::Receiver {
                matched,
                events,
                verdict,
            } => PollOutput {
                outcome: PollOutcome::Ok {
                    channels: vec![ChannelValue::new("matched", matched)],
                    verdict,
                    message: Some(format!("{matched} matched")),
                    descriptors: Box::default(),
                    events: events
                        .iter()
                        .map(|(key, summary)| {
                            SensorEvent::new(key, ctx.now, None, summary, json!({"key": key}))
                        })
                        .collect(),
                },
                state,
            },
            Behave::Fail(kind, msg) => PollOutput {
                outcome: PollOutcome::failed(kind, msg),
                state,
            },
        }
    }
}

pub struct ScriptedFactory {
    pub script: Arc<Script>,
    pub real: RegistryFactory,
}

impl SensorFactory for ScriptedFactory {
    fn build(&self, kind: &str, _params: &Value) -> Result<Arc<dyn Sensor>, String> {
        Ok(Arc::new(Scripted {
            kind: kind.to_owned(),
            script: self.script.clone(),
        }))
    }

    fn requirement(&self, kind: &str) -> CredentialRequirement {
        self.real.requirement(kind)
    }
}

/// One send the fake transport saw.
#[derive(Clone, Debug)]
pub struct Sent {
    pub destination: String,
    pub event_id: String,
    pub event_type: String,
    pub attempt: u32,
    pub payload: Value,
    pub secret: Option<String>,
    /// For a grouped message, the event ids of every notification it stands for; empty when
    /// the message was for one event alone.
    #[allow(dead_code)] // read by the notify tests, which share this file
    pub group: Vec<String>,
}

#[derive(Clone, Debug)]
pub enum Answer {
    Ok,
    Fail {
        permanent: bool,
        retry_after: Option<Duration>,
    },
}

#[derive(Default)]
pub struct FakeTransport {
    pub sent: Mutex<Vec<Sent>>,
    answers: Mutex<HashMap<String, Answer>>,
}

impl FakeTransport {
    pub fn answer(&self, destination: &str, a: Answer) {
        self.answers
            .lock()
            .expect("lock")
            .insert(destination.to_owned(), a);
    }

    pub fn sent(&self) -> Vec<Sent> {
        self.sent.lock().expect("lock").clone()
    }

    pub fn of_type(&self, t: &str) -> Vec<Sent> {
        self.sent()
            .into_iter()
            .filter(|s| s.event_type == t)
            .collect()
    }
}

#[async_trait]
impl Transport for FakeTransport {
    async fn send(
        &self,
        target: &Target,
        msg: &probeward_server::notify::transport::Outgoing,
    ) -> Result<(), SendError> {
        let name = target.destination.name.clone();
        self.sent.lock().expect("lock").push(Sent {
            destination: name.clone(),
            event_id: msg.event_id.to_string(),
            event_type: msg.payload.event_type.as_str().to_owned(),
            attempt: msg.attempt,
            payload: serde_json::from_slice(&msg.body).unwrap_or_default(),
            secret: target.secret.as_ref().map(|s| s.expose().to_owned()),
            group: msg.group.iter().map(|p| p.event_id.to_string()).collect(),
        });
        let answer = self
            .answers
            .lock()
            .expect("lock")
            .get(&name)
            .cloned()
            .unwrap_or(Answer::Ok);
        match answer {
            Answer::Ok => Ok(()),
            Answer::Fail {
                permanent,
                retry_after,
            } => Err(SendError {
                message: "the receiver answered 503".into(),
                permanent,
                retry_after,
            }),
        }
    }
}

pub struct Rt {
    pub app: App,
    pub admin: Client,
    pub rt: Option<Runtime>,
    pub script: Arc<Script>,
    pub transport: Arc<FakeTransport>,
}

pub fn options(script: &Arc<Script>, transport: &Arc<FakeTransport>) -> RuntimeOptions {
    RuntimeOptions {
        factory: Some(Arc::new(ScriptedFactory {
            script: script.clone(),
            real: RegistryFactory::new(Arc::new(Registry::new())),
        })),
        transport: Some(transport.clone()),
        writer: WriterConfig {
            flush_every: Duration::from_millis(50),
            ..WriterConfig::default()
        },
        snapshot_every: Duration::from_millis(200),
        config_poll_every: Duration::from_millis(200),
        heartbeat: false,
        housekeeping: false,
        ..RuntimeOptions::default()
    }
}

impl Rt {
    /// A fresh database with first-run setup done, and no runtime yet.
    pub async fn new() -> Rt {
        let app = App::new().await;
        let admin = app.admin().await;
        Rt {
            app,
            admin,
            rt: None,
            script: Arc::new(Script::default()),
            transport: Arc::new(FakeTransport::default()),
        }
    }

    pub async fn start(&mut self) {
        self.start_with(|o| o).await;
    }

    /// Read credential references through `secrets`. Before [`Self::start`].
    pub fn with_secrets(&mut self, secrets: probeward_server::extstore::Resolver) {
        let state = self.app.state.clone().with_secrets(secrets);
        self.app.state = state.clone();
        self.app.router = build_router(state);
        self.admin.router = self.app.router.clone();
    }

    pub async fn start_with(&mut self, f: impl FnOnce(RuntimeOptions) -> RuntimeOptions) {
        let opts = f(options(&self.script, &self.transport));
        let rt = Runtime::start(self.app.state.clone(), opts)
            .await
            .expect("runtime starts");
        let state = self
            .app
            .state
            .clone()
            .with_control(rt.control())
            .with_discovery(rt.discovery());
        self.app.state = state.clone();
        self.app.router = build_router(state);
        self.admin.router = self.app.router.clone();
        self.rt = Some(rt);
    }

    pub async fn stop(&mut self) {
        if let Some(rt) = self.rt.take() {
            rt.shutdown().await;
        }
        let state = self
            .app
            .state
            .clone()
            .with_control(Arc::new(probeward_server::control::NoRuntime))
            .with_discovery(Arc::new(probeward_server::discovery::NoDiscoveryRunner));
        self.app.state = state.clone();
        self.app.router = build_router(state);
        self.admin.router = self.app.router.clone();
    }

    pub fn runtime(&self) -> &Runtime {
        self.rt.as_ref().expect("runtime running")
    }

    /// Move the clock forward in one-second steps, giving the tasks a moment at each.
    pub async fn advance(&self, secs: i64) {
        self.advance_unsynced(secs).await;
        self.settle().await;
    }

    /// Like [`Rt::advance`] without waiting for the journal, for when the database is away.
    /// Each step waits for the polls already running: a poll's deadline is on the manual
    /// clock, so stepping on while one waits for real I/O would time it out on a loaded
    /// machine although nothing is wrong with it.
    pub async fn advance_unsynced(&self, secs: i64) {
        for _ in 0..secs {
            self.app.clock.advance(TimeDelta::seconds(1));
            tokio::time::sleep(Duration::from_millis(3)).await;
            self.polls_done().await;
        }
    }

    /// Wait (real time, bounded) until no local poll is running.
    pub async fn polls_done(&self) {
        let Some(rt) = &self.rt else {
            return;
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while rt
            .control()
            .health()
            .engine
            .is_some_and(|e| e.polls_in_flight > 0)
            && std::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    /// Let running polls finish and the journal write everything handed to it so far.
    pub async fn settle(&self) {
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if let Some(rt) = &self.rt {
                let _ = tokio::time::timeout(Duration::from_secs(20), rt.sync()).await;
            }
        }
    }

    /// Wait until the engine runs the configuration the database holds now.
    pub async fn caught_up(&self) {
        let want = self
            .app
            .state
            .store
            .tree()
            .revision()
            .await
            .expect("revision");
        for _ in 0..400 {
            let h = self.runtime().control().health();
            if h.engine.is_some_and(|e| e.config_revision >= want) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("the engine never loaded configuration revision {want}");
    }

    /// Wait (real time) until `f` holds.
    pub async fn until<F, Fut>(&self, what: &str, mut f: F)
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        for _ in 0..400 {
            if f().await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("timed out waiting for: {what}");
    }

    pub async fn device(&mut self, parent: Value, name: &str, address: &str) -> String {
        let r = self
            .admin
            .post(
                "/api/v1/devices",
                json!({"parent": parent, "name": name, "address": address}),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        r.json["id"].as_str().expect("id").to_owned()
    }

    pub async fn sensor(&mut self, device: &str, kind: &str, name: &str, params: Value) -> String {
        let r = self
            .admin
            .post(
                "/api/v1/sensors",
                json!({"device_id": device, "kind": kind, "name": name, "params": params}),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        r.json["id"].as_str().expect("id").to_owned()
    }

    pub async fn group(&mut self, name: &str) -> String {
        let probe = self.app.local_probe().await;
        let r = self
            .admin
            .post("/api/v1/groups", json!({"parent": probe, "name": name}))
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        r.json["id"].as_str().expect("id").to_owned()
    }

    /// A node's current version, for the next change to it.
    pub async fn version(&mut self, kind: &str, id: &str) -> Value {
        let cur = self.admin.get(&format!("/api/v1/{kind}s/{id}")).await;
        assert_eq!(cur.status, StatusCode::OK, "{}", cur.text);
        // Detail responses nest the node (`{"group": {...}, ...}`).
        if cur.json["version"].is_i64() {
            cur.json["version"].clone()
        } else {
            cur.json
                .as_object()
                .and_then(|o| o.values().find(|x| x["version"].is_i64()))
                .map(|x| x["version"].clone())
                .unwrap_or(Value::Null)
        }
    }

    pub async fn settings(&mut self, kind: &str, id: &str, settings: Value) {
        let version = self.version(kind, id).await;
        let r = self
            .admin
            .patch(
                &format!("/api/v1/nodes/{kind}/{id}/settings"),
                json!({"version": version, "settings": settings}),
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    }

    pub async fn secret(&mut self, name: &str, value: &str) -> String {
        let r = self
            .admin
            .post(
                "/api/v1/credentials",
                json!({"name": name, "credential": {"kind": "secret", "value": value}}),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        r.json["id"].as_str().expect("id").to_owned()
    }

    /// A webhook destination whose URL (the secret) is `url`.
    pub async fn webhook(&mut self, name: &str, url: &str) -> String {
        let cred = self.secret(&format!("{name} URL"), url).await;
        let r = self
            .admin
            .post(
                "/api/v1/destinations",
                json!({"name": name, "kind": "webhook", "credential_id": cred}),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
        r.json["id"].as_str().expect("id").to_owned()
    }

    pub async fn open_incidents(&self) -> Vec<probeward_store::Incident> {
        self.app
            .state
            .store
            .incidents()
            .list_open(probeward_store::Scope::All, None, 100)
            .await
            .expect("incidents")
            .items
    }

    pub async fn status(&mut self, sensor: &str) -> Value {
        let r = self.admin.get(&format!("/api/v1/sensors/{sensor}")).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        r.json["status"].clone()
    }

    pub async fn timeline(&mut self) -> Vec<Value> {
        let r = self.admin.get("/api/v1/timeline?limit=500").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        r.json["items"].as_array().cloned().unwrap_or_default()
    }

    pub async fn finish(mut self) {
        self.stop().await;
        let Rt { app, .. } = self;
        app.db.drop_database().await.expect("drop database");
    }
}
