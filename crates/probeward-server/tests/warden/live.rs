//! The broker against a real SSH host: every check of the diagnostics catalogue and one
//! `restart_unit` action, over the real SSH client, with trust on first use of the host key.
//! See `docs/dev/live-tests.md` for the variables; without them the test prints a line and
//! returns.

use async_trait::async_trait;
use probeward_model::{
    ActionKind, Credential, CredentialId, CredentialRequest, DeviceId, IncidentBrief, IncidentId,
    Playbook, PlaybookAction, RecoveryCheck, ReleasedCredential, SealedBundle, SensorId,
    SessionBrief, SessionEventsIn, SessionFinish, SessionHost, SessionId, SessionPulse,
    SessionStep, WardenHello, WardenMode, WardenWelcome,
};
use probeward_sensors::proto::ssh::SystemSsh;
use probeward_server::clock::SystemClock;
use probeward_server::warden::broker::{Broker, BrokerLimits, BrokerParts};
use probeward_server::warden::core::{CoreApi, CoreError};
use probeward_server::warden::hostkeys::HostKeyPins;
use serde_json::json;
use std::sync::Arc;
use tokio::sync::{mpsc, watch};

struct NoCore;

#[async_trait]
impl CoreApi for NoCore {
    async fn hello(&self, _: &WardenHello) -> Result<WardenWelcome, CoreError> {
        Err(CoreError::Status(501))
    }
    async fn claim(&self) -> Result<Option<SessionBrief>, CoreError> {
        Ok(None)
    }
    async fn credentials(
        &self,
        _: SessionId,
        _: &CredentialRequest,
    ) -> Result<SealedBundle, CoreError> {
        Err(CoreError::Status(501))
    }
    async fn events(&self, _: SessionId, _: &SessionEventsIn) -> Result<SessionPulse, CoreError> {
        Ok(SessionPulse { stop: false })
    }
    async fn recovery(&self, _: SessionId) -> Result<RecoveryCheck, CoreError> {
        Ok(RecoveryCheck {
            incident_open: false,
            status: "not checked in the live test".into(),
            stop: false,
        })
    }
    async fn finish(&self, _: SessionId, _: &SessionFinish) -> Result<SessionPulse, CoreError> {
        Ok(SessionPulse { stop: false })
    }
}

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

#[tokio::test]
async fn live_diagnostics_and_a_restart_over_real_ssh() {
    let (Some(addr), Some(user), Some(unit), Some(log_path)) = (
        var("PROBEWARD_TEST_WARDEN_SSH_ADDR"),
        var("PROBEWARD_TEST_WARDEN_SSH_USER"),
        var("PROBEWARD_TEST_WARDEN_SSH_UNIT"),
        var("PROBEWARD_TEST_WARDEN_SSH_LOG_PATH"),
    ) else {
        println!(
            "warden_live: PROBEWARD_TEST_WARDEN_SSH_ADDR/USER/UNIT/LOG_PATH and _PASSWORD or _KEY_FILE not set, live test not run"
        );
        return;
    };
    let credential = match (
        var("PROBEWARD_TEST_WARDEN_SSH_PASSWORD"),
        var("PROBEWARD_TEST_WARDEN_SSH_KEY_FILE"),
    ) {
        (_, Some(file)) => Credential::SshKey {
            username: user,
            private_key: std::fs::read_to_string(&file).expect("the key file is readable"),
            passphrase: var("PROBEWARD_TEST_WARDEN_SSH_PASSWORD"),
        },
        (Some(password), None) => Credential::SshPassword {
            username: user,
            password,
        },
        (None, None) => {
            println!(
                "warden_live: PROBEWARD_TEST_WARDEN_SSH_PASSWORD or _KEY_FILE not set, live test not run"
            );
            return;
        }
    };
    let (host, port) = match addr.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => (h.to_owned(), p.parse().unwrap_or(22)),
        _ => (addr.clone(), 22),
    };
    let cred_id = CredentialId::new();
    let brief = SessionBrief {
        id: SessionId::new(),
        step: SessionStep::Investigate,
        mode: WardenMode::Fix,
        harness: None,
        deadline: chrono::Utc::now() + chrono::TimeDelta::minutes(10),
        incident: IncidentBrief {
            id: IncidentId::new(),
            sensor: SensorId::new(),
            sensor_name: "live".into(),
            sensor_kind: "ssh".into(),
            device_name: host.clone(),
            severity: "down".into(),
            message: "a live test".into(),
            opened_at: chrono::Utc::now(),
        },
        playbook: Some(Playbook {
            name: "Live".into(),
            body: String::new(),
            hosts: vec![],
            log_paths: vec![log_path.clone()],
            actions: vec![PlaybookAction {
                id: "restart".into(),
                title: "Restart the test unit".into(),
                role: "incident".into(),
                kind: ActionKind::RestartUnit { unit: unit.clone() },
                auto: true,
            }],
        }),
        hosts: vec![SessionHost {
            role: "incident".into(),
            device: DeviceId::new(),
            name: host.clone(),
            address: host,
            ssh_port: port,
            credential: Some(cred_id),
            host_key: None,
        }],
    };
    let dir = tempfile::tempdir().expect("dir");
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (stop, _stop_rx) = watch::channel(false);
    let broker = Broker::new(
        BrokerParts {
            brief: Arc::new(brief),
            ssh: Arc::new(SystemSsh),
            core: Arc::new(NoCore),
            pins: Arc::new(HostKeyPins::new(dir.path())),
            clock: Arc::new(SystemClock),
            limits: BrokerLimits::default(),
            events: tx,
            stop: Arc::new(stop),
        },
        vec![ReleasedCredential {
            id: cred_id,
            credential,
        }],
    );
    let checks = [
        json!({"check": "unit_status", "unit": unit}),
        json!({"check": "unit_journal", "unit": unit, "lines": 20}),
        json!({"check": "failed_units"}),
        json!({"check": "units"}),
        json!({"check": "units", "match": "ssh"}),
        json!({"check": "log_tail", "path": log_path, "lines": 10}),
        json!({"check": "disk"}),
        json!({"check": "memory"}),
        json!({"check": "load"}),
        json!({"check": "processes"}),
        json!({"check": "listeners"}),
        json!({"check": "http_local", "port": 80, "path": "/"}),
    ];
    for mut c in checks {
        c["role"] = json!("incident");
        let out = broker.call_tool("diagnose", &c).await;
        println!("--- {c}\n{}", out.text);
        assert!(!out.is_error, "{c}: {}", out.text);
        assert!(out.text.starts_with("exit status: "), "{}", out.text);
    }
    let out = broker
        .call_tool("run_action", &json!({"action": "restart"}))
        .await;
    println!("--- restart\n{}", out.text);
    assert!(!out.is_error, "{}", out.text);
    assert!(out.text.contains("exit status: 0"), "{}", out.text);
    let mut events = Vec::new();
    while let Ok(e) = rx.try_recv() {
        events.push(e);
    }
    assert!(
        events
            .iter()
            .any(|e| e.summary.contains("pinned the SSH host key")),
        "the first key was pinned"
    );
}
