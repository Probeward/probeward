//! Derived sensors through the real runtime: a business process that pages and recovers, a
//! combined sensor that computes from its sources' values, and what a deleted source does.

use crate::harness::{Behave, Rt};
use probeward_model::FailureKind;
use serde_json::{Value, json};

const REFUSED: Behave = Behave::Fail(FailureKind::Unreachable, "connection refused");

struct Estate {
    web: String,
    process: String,
}

/// Two TCP checks on two devices and a business process over both, paging a webhook; the
/// process is down when both sources are.
async fn estate(t: &mut Rt) -> Estate {
    let g = t.group("Shop").await;
    let hook = t.webhook("ops", "https://hooks.example/ops-SECRET").await;
    t.settings(
        "group",
        &g,
        json!({"interval_secs": 60, "failure_count": 2, "repeat_interval_secs": 0,
               "notify": [{"destination": hook}]}),
    )
    .await;
    let parent = json!({"type": "group", "id": g});
    let web1 = t.device(parent.clone(), "web1", "192.0.2.10").await;
    let db1 = t.device(parent.clone(), "db1", "192.0.2.11").await;
    let svc = t.device(parent, "checkout", "192.0.2.12").await;
    let web = t
        .sensor(&web1, "tcp_port", "HTTP", json!({"port": 80}))
        .await;
    let db = t
        .sensor(&db1, "tcp_port", "SQL", json!({"port": 5432}))
        .await;
    let process = t
        .sensor(
            &svc,
            "business_process",
            "Checkout",
            json!({"sources": [web, db],
                   "down_when": {"states": ["down"], "at_least": 2}}),
        )
        .await;
    Estate { web, process }
}

fn value_of(status: &Value, key: &str) -> Option<f64> {
    status["last_values"]
        .as_array()?
        .iter()
        .find(|v| v["key"] == key)?["value"]
        .as_f64()
}

#[tokio::test]
async fn a_business_process_pages_once_when_its_rule_holds_and_recovers_with_its_sources() {
    let mut t = Rt::new().await;
    let e = estate(&mut t).await;
    t.script.set("192.0.2.10", "tcp_port", Behave::Up(1.0));
    t.script.set("192.0.2.11", "tcp_port", Behave::Up(1.0));
    t.start().await;
    t.advance(130).await;
    let st = t.status(&e.process).await;
    assert_eq!(st["health"], "up", "{st}");
    assert_eq!(value_of(&st, "sources_up"), Some(2.0), "{st}");

    // One source down is not "both down": the process is in warning and nobody is paged for it.
    t.script.set("192.0.2.10", "tcp_port", REFUSED);
    t.advance(200).await;
    let st = t.status(&e.process).await;
    assert_eq!(st["health"], "warning", "{st}");
    let tr = t.transport.clone();
    let about = |kind: &str, sensor: &str| {
        tr.of_type(kind)
            .into_iter()
            .filter(|s| s.payload["sensor"]["id"] == sensor)
            .count()
    };
    assert_eq!(about("opened", &e.web), 1, "the source pages on its own");
    assert_eq!(about("opened", &e.process), 0);

    // Both down: the rule holds, and the process pages once.
    t.script.set("192.0.2.11", "tcp_port", REFUSED);
    t.advance(300).await;
    t.until("the process page", || async {
        about("opened", &e.process) == 1
    })
    .await;
    let st = t.status(&e.process).await;
    assert_eq!(st["health"], "down", "{st}");
    assert_eq!(value_of(&st, "sources_down"), Some(2.0), "{st}");
    let page = tr
        .of_type("opened")
        .into_iter()
        .find(|s| s.payload["sensor"]["id"] == e.process.as_str())
        .expect("page");
    assert_eq!(page.payload["sensor"]["kind"], "business_process");
    assert!(
        page.payload["summary"]
            .as_str()
            .unwrap_or_default()
            .starts_with("DOWN checkout / Checkout"),
        "{}",
        page.payload["summary"]
    );
    assert!(
        page.payload.to_string().contains("2 down"),
        "the page says what is wrong: {}",
        page.payload
    );
    assert!(!page.payload.to_string().contains("SECRET"));

    // The database returns: the process recovers once.
    t.script.set("192.0.2.11", "tcp_port", Behave::Up(1.0));
    t.advance(200).await;
    t.until("the process recovery", || async {
        about("recovered", &e.process) == 1
    })
    .await;
    assert_eq!(about("opened", &e.process), 1);
    assert_eq!(
        t.script.polls_of("192.0.2.12", "business_process"),
        0,
        "a derived sensor is never polled"
    );
    t.finish().await;
}

#[tokio::test]
async fn a_combined_sensor_sums_its_sources_and_a_deleted_source_leaves_its_value_unknown() {
    let mut t = Rt::new().await;
    let g = t.group("Links").await;
    let parent = json!({"type": "group", "id": g});
    t.settings("group", &g, json!({"interval_secs": 60})).await;
    let a = t.device(parent.clone(), "link-a", "192.0.2.21").await;
    let b = t.device(parent.clone(), "link-b", "192.0.2.22").await;
    let svc = t.device(parent, "uplinks", "192.0.2.23").await;
    let sa = t.sensor(&a, "tcp_port", "A", json!({"port": 80})).await;
    let sb = t.sensor(&b, "tcp_port", "B", json!({"port": 80})).await;
    let total = t
        .sensor(
            &svc,
            "combined",
            "Total",
            json!({"channels": [
                {"key": "total", "name": "Total", "unit": "bit/s", "function": "sum",
                 "inputs": [{"sensor": sa, "channel": "bps"}, {"sensor": sb, "channel": "bps"}]},
                {"key": "busiest", "name": "Busiest", "unit": "bit/s", "function": "max",
                 "inputs": [{"sensor": sa, "channel": "bps"}, {"sensor": sb, "channel": "bps"}]}]}),
        )
        .await;
    t.script.set(
        "192.0.2.21",
        "tcp_port",
        Behave::Channels(&[("bps", 700.0)], "ok"),
    );
    t.script.set(
        "192.0.2.22",
        "tcp_port",
        Behave::Channels(&[("bps", 250.0)], "ok"),
    );
    t.start().await;
    t.advance(200).await;
    let st = t.status(&total).await;
    assert_eq!(value_of(&st, "total"), Some(950.0), "{st}");
    assert_eq!(value_of(&st, "busiest"), Some(700.0), "{st}");
    assert_eq!(st["health"], "up");

    // The sensor B is deleted: the total is no longer a total, and the sensor says why.
    let version = t.version("sensor", &sb).await;
    let r = t
        .admin
        .delete(&format!("/api/v1/nodes/sensor/{sb}?version={version}"))
        .await;
    assert!(r.status.is_success(), "{}", r.text);
    t.advance(130).await;
    let st = t.status(&total).await;
    assert_eq!(value_of(&st, "total"), None, "{st}");
    assert_eq!(st["freshness"], "fresh", "{st}");
    assert!(
        st["message"]
            .as_str()
            .unwrap_or_default()
            .contains("no longer exists"),
        "{st}"
    );
    t.finish().await;
}
