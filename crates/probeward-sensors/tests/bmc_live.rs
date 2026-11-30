//! The Redfish sensor against a real Redfish service that manages a real virtual machine.
//!
//! Runs only when its variables are set, and says so when they are not:
//! `PROBEWARD_TEST_REDFISH_HOST` (the address), `PROBEWARD_TEST_REDFISH_PORT`,
//! `PROBEWARD_TEST_REDFISH_NAME` (the name in the service's certificate),
//! `PROBEWARD_TEST_REDFISH_PIN` (that certificate's SHA-256 fingerprint, so its authority need not
//! be trusted), and `PROBEWARD_TEST_REDFISH_USER` and `_PASSWORD`. The service must manage one
//! system that is powered on, as sushy-tools in front of a running libvirt guest does.

use chrono::Utc;
use probeward_model::{Credential, FailureKind, PollOutcome, PollTarget};
use probeward_sensors::{Clients, PollContext, PollOutput, Registry};
use serde_json::{Value, json};
use std::net::IpAddr;
use std::time::Duration;

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

struct Bmc {
    address: IpAddr,
    port: u16,
    name: String,
    pin: String,
    user: String,
    password: String,
}

fn bmc() -> Option<Bmc> {
    let bmc = Bmc {
        address: var("PROBEWARD_TEST_REDFISH_HOST")?.parse().ok()?,
        port: var("PROBEWARD_TEST_REDFISH_PORT")?.parse().ok()?,
        name: var("PROBEWARD_TEST_REDFISH_NAME")?,
        pin: var("PROBEWARD_TEST_REDFISH_PIN")?,
        user: var("PROBEWARD_TEST_REDFISH_USER")?,
        password: var("PROBEWARD_TEST_REDFISH_PASSWORD")?,
    };
    Some(bmc)
}

fn skipped() {
    eprintln!(
        "skipped: PROBEWARD_TEST_REDFISH_HOST, _PORT, _NAME, _PIN, _USER and _PASSWORD are not set or not valid"
    );
}

async fn poll(b: &Bmc, extra: Value, secret: String) -> PollOutput {
    let mut params = json!({"scheme": "https", "port": b.port, "tls_fingerprint": b.pin});
    for (k, v) in extra.as_object().expect("object") {
        params[k] = v.clone();
    }
    let sensor = Registry::new()
        .build("redfish", &params)
        .unwrap_or_else(|e| panic!("{e}"));
    let ctx = PollContext {
        target: PollTarget {
            address: b.address,
            hostname: Some(b.name.clone()),
        },
        credential: Some(Credential::Secret { value: secret }),
        timeout: Duration::from_secs(20),
        now: Utc::now(),
        clients: Clients::system(),
    };
    sensor.poll(&ctx, None).await
}

fn channel(out: &PollOutput, key: &str) -> Option<f64> {
    match &out.outcome {
        PollOutcome::Ok { channels, .. } => channels
            .iter()
            .find(|c| c.key.as_str() == key)
            .and_then(|c| c.value),
        other => panic!("expected an Ok poll, got {other:?}"),
    }
}

#[tokio::test]
async fn a_powered_on_virtual_machine_reads_as_on_through_redfish() {
    let Some(b) = bmc() else {
        return skipped();
    };
    let login = format!("{}:{}", b.user, b.password);
    let out = poll(&b, json!({}), login.clone()).await;
    assert_eq!(channel(&out, "power_on"), Some(1.0), "{:?}", out.outcome);
    // A virtual machine has no fans or power supplies to be unhealthy.
    assert_eq!(channel(&out, "fans_unhealthy"), Some(0.0));
    assert_eq!(channel(&out, "psus_unhealthy"), Some(0.0));
}

#[tokio::test]
async fn a_wrong_redfish_password_is_an_authentication_failure_that_names_no_secret() {
    let Some(b) = bmc() else {
        return skipped();
    };
    let wrong = format!("{}:not-the-password", b.user);
    let out = poll(&b, json!({}), wrong).await;
    match &out.outcome {
        PollOutcome::Failed { kind, message, .. } => {
            assert_eq!(*kind, FailureKind::AuthFailed, "{message}");
            assert!(!message.contains("not-the-password"), "{message}");
        }
        other => panic!("expected a failure, got {other:?}"),
    }
}

#[tokio::test]
async fn a_certificate_that_does_not_match_the_pin_is_refused_with_its_fingerprint() {
    let Some(b) = bmc() else {
        return skipped();
    };
    let login = format!("{}:{}", b.user, b.password);
    let other_pin = "00".repeat(32);
    let out = poll(&b, json!({"tls_fingerprint": other_pin}), login).await;
    match &out.outcome {
        PollOutcome::Failed { message, .. } => {
            let shown = b.pin.replace(':', "").to_ascii_lowercase();
            assert!(
                message
                    .to_ascii_lowercase()
                    .replace(':', "")
                    .contains(&shown),
                "{message}"
            );
        }
        other => panic!("expected a failure, got {other:?}"),
    }
}
