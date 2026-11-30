//! The VMware sensors against recorded vSphere answers (`fixtures/vmware`): an ESXi 8.0 host with
//! two virtual machines, one powered on and one off, and its datastore. The names, the session
//! identifiers and the account were replaced before the files were committed.
//!
//! Where a case needs an answer the recorded host could not give (a disconnected host, a
//! datastore that is not accessible), the recording is edited by hand and the test says so.

mod common;

use common::vmware::{esxi, vm_fixture};
use common::*;
use probeward_model::{Credential, FailureKind, Health, PollTarget};
use probeward_sensors::testing::FakeSoap;
use probeward_sensors::{Clients, PollContext};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

const PASSWORD: &str = "p<&>\"w'0rd-for-the-test";

fn credential() -> Credential {
    Credential::Vsphere {
        username: "monitor".into(),
        password: PASSWORD.into(),
    }
}

fn ctx(soap: &Arc<FakeSoap>, credential: Option<Credential>) -> PollContext {
    let mut clients: Clients = probeward_sensors::testing::Fakes::new().clients();
    clients.web = soap.clone();
    PollContext {
        target: PollTarget {
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            hostname: None,
        },
        credential,
        timeout: Duration::from_secs(5),
        now: t0(),
        clients,
    }
}

fn soap(s: FakeSoap) -> Arc<FakeSoap> {
    Arc::new(s)
}

async fn poll(
    soap: &Arc<FakeSoap>,
    kind: &str,
    params: Value,
    previous: Option<Value>,
) -> probeward_sensors::PollOutput {
    build(kind, params)
        .poll(&ctx(soap, Some(credential())), previous)
        .await
}

fn operations(soap: &FakeSoap) -> Vec<String> {
    soap.bodies()
        .iter()
        .map(|b| {
            let start = b.find("<soapenv:Body><").map_or(0, |i| i + 15);
            b[start..].split([' ', '>']).next().unwrap_or("").to_owned()
        })
        .collect()
}

#[tokio::test]
async fn the_host_is_read_with_one_login_and_one_logout() {
    let s = soap(esxi());
    let out = poll(&s, "vmware_host", json!({}), None).await;
    assert_eq!(value(&out, "connected"), 1.0);
    assert_eq!(value(&out, "overall_status"), 0.0);
    assert_eq!(value(&out, "maintenance_mode"), 0.0);
    // 1239 MHz of 4 cores at 2496 MHz.
    assert!(
        (value(&out, "cpu_pct") - 12.410).abs() < 0.001,
        "{:?}",
        channels(&out)
    );
    assert_eq!(value(&out, "cpu_used_mhz"), 1239.0);
    assert_eq!(value(&out, "mem_used_bytes"), 1753.0 * 1024.0 * 1024.0);
    assert_eq!(value(&out, "mem_total_bytes"), 12_879_859_712.0);
    assert!((value(&out, "mem_used_pct") - 14.271).abs() < 0.01);
    assert_eq!(value(&out, "uptime_s"), 5092.0);
    assert!(value(&out, "api_ms") > 0.0);
    assert_eq!(verdict(&out), None);
    assert!(
        message(&out).contains("esx1.example.test is connected"),
        "{}",
        message(&out)
    );
    assert_channels_declared("vmware_host", &out);
    assert_eq!(
        operations(&s),
        [
            "RetrieveServiceContent",
            "Login",
            "CreateContainerView",
            "RetrievePropertiesEx",
            "RetrievePropertiesEx",
            "Logout"
        ]
    );
    assert_eq!(out.state, Some(json!({"moref": "ha-host"})));
}

#[tokio::test]
async fn the_password_is_sent_once_and_only_in_the_login() {
    let s = soap(esxi());
    poll(&s, "vmware_host", json!({}), None).await;
    let bodies = s.bodies();
    let with_password: Vec<_> = bodies.iter().filter(|b| b.contains("w&apos;0rd")).collect();
    assert_eq!(with_password.len(), 1);
    assert!(with_password[0].contains("<Login"));
    // It is escaped, and the session cookie goes back on every request after the login.
    assert!(with_password[0].contains("p&lt;&amp;&gt;&quot;w&apos;0rd"));
    let reqs = s.requests();
    assert!(reqs[0].headers.iter().all(|(k, _)| k != "Cookie"));
    assert!(reqs[1].headers.iter().all(|(k, _)| k != "Cookie"));
    for r in &reqs[2..] {
        let cookie = r
            .headers
            .iter()
            .find(|(k, _)| k == "Cookie")
            .expect("cookie");
        assert!(cookie.1.starts_with("vmware_soap_session="), "{cookie:?}");
        assert!(!cookie.1.contains("Path"), "only the pair is sent back");
    }
    // The request is aimed at the stored address, whatever the URL says.
    assert_eq!(reqs[0].url, "https://192.0.2.10:443/sdk");
}

#[tokio::test]
async fn a_kept_identifier_spares_listing_the_inventory() {
    let s = soap(esxi());
    let first = poll(&s, "vmware_vm", json!({"vm": "app-vm"}), None).await;
    let before = s.bodies().len();
    let second = poll(
        &s,
        "vmware_vm",
        json!({"vm": "app-vm"}),
        first.state.clone(),
    )
    .await;
    assert_eq!(value(&second, "power_state"), 1.0);
    let ops = operations(&s)[before..].to_vec();
    assert!(!ops.contains(&"CreateContainerView".to_owned()), "{ops:?}");
    assert!(
        !s.bodies()[before..]
            .iter()
            .any(|b| b.contains("pathSet>perfCounter"))
    );
}

#[tokio::test]
async fn an_identifier_that_now_names_another_machine_is_not_trusted() {
    let s = soap(esxi());
    // Machine 2 is "parked-vm"; asking for "app-vm" with the identifier 2 must list instead.
    let out = poll(
        &s,
        "vmware_vm",
        json!({"vm": "app-vm"}),
        Some(json!({"moref": "2"})),
    )
    .await;
    assert_eq!(value(&out, "power_state"), 1.0);
    assert!(operations(&s).contains(&"CreateContainerView".to_owned()));
}

#[tokio::test]
async fn a_machine_that_is_on_reports_its_figures_and_rates() {
    let s = soap(esxi());
    let out = poll(&s, "vmware_vm", json!({"vm": "app-vm"}), None).await;
    assert_eq!(value(&out, "power_state"), 1.0);
    assert_eq!(value(&out, "connected"), 1.0);
    assert_eq!(value(&out, "overall_status"), 0.0);
    // 321 MHz of 2495.
    assert!(
        (value(&out, "cpu_pct") - 12.866).abs() < 0.001,
        "{:?}",
        channels(&out)
    );
    assert_eq!(value(&out, "mem_total_bytes"), 32.0 * 1024.0 * 1024.0);
    assert_eq!(value(&out, "mem_used_bytes"), 24.0 * 1024.0 * 1024.0);
    assert_eq!(value(&out, "mem_used_pct"), 75.0);
    assert_eq!(value(&out, "mem_host_bytes"), 26.0 * 1024.0 * 1024.0);
    assert_eq!(value(&out, "uptime_s"), 43.0);
    assert_eq!(value(&out, "disk_used_bytes"), 118_499_225.0);
    assert_eq!(value(&out, "disk_provisioned_bytes"), 118_499_225.0);
    // The recording has no traffic: zero is a reading.
    for k in [
        "disk_read_bps",
        "disk_write_bps",
        "net_in_bps",
        "net_out_bps",
    ] {
        assert_eq!(value(&out, k), 0.0, "{k}");
    }
    assert_eq!(verdict(&out), None);
    assert_channels_declared("vmware_vm", &out);
    let state = out.state.expect("state");
    assert_eq!(state["moref"], "1");
    assert_eq!(state["counters"]["net.received.average"], 196_614);
    assert_eq!(state["counters"]["virtualDisk.write.average"], 589_827);
}

#[tokio::test]
async fn rates_are_converted_from_kilobytes_per_second() {
    // Hand-made: the recorded machine moved no data, so the samples are changed here.
    let mut rates = vm_fixture("queryperf-on");
    for (counter, kbps) in [
        (589_826, "10"),
        (589_827, "20"),
        (196_614, "5"),
        (196_615, "-1"),
    ] {
        let from = format!("<counterId>{counter}</counterId><instance></instance></id><value>0<");
        let to =
            format!("<counterId>{counter}</counterId><instance></instance></id><value>{kbps}<");
        assert!(rates.contains(&from), "{counter}");
        rates = rates.replace(&from, &to);
    }
    let s = soap(esxi().over(
        &["<QueryPerf", "<entity type=\"VirtualMachine\">1<"],
        &rates,
    ));
    let out = poll(&s, "vmware_vm", json!({"vm": "app-vm"}), None).await;
    assert_eq!(value(&out, "disk_read_bps"), 10.0 * 1024.0);
    assert_eq!(value(&out, "disk_write_bps"), 20.0 * 1024.0);
    assert_eq!(value(&out, "net_in_bps"), 5.0 * 1024.0 * 8.0);
    // -1 marks a sample the server does not have yet.
    assert!(is_unknown(&out, "net_out_bps"));
}

#[tokio::test]
async fn a_stale_counter_identifier_is_read_again_once() {
    let s = soap(esxi().over_status(
        &["<QueryPerf", "<counterId>111</counterId>"],
        500,
        &vm_fixture("queryperf-bad-counter"),
    ));
    let stale = json!({"moref": "1", "counters": {
        "virtualDisk.read.average": 111, "virtualDisk.write.average": 112,
        "net.received.average": 113, "net.transmitted.average": 114}});
    let out = poll(&s, "vmware_vm", json!({"vm": "app-vm"}), Some(stale)).await;
    assert_eq!(value(&out, "disk_read_bps"), 0.0);
    assert_eq!(
        out.state.expect("state")["counters"]["net.received.average"],
        196_614
    );
}

#[tokio::test]
async fn a_machine_that_is_off_is_down_unless_expected_off() {
    let s = soap(esxi());
    let out = poll(&s, "vmware_vm", json!({"vm": "parked-vm"}), None).await;
    assert_eq!(value(&out, "power_state"), 0.0);
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(message(&out).contains("parked-vm is powered off"));
    for k in [
        "cpu_pct",
        "mem_used_pct",
        "uptime_s",
        "net_in_bps",
        "disk_read_bps",
    ] {
        assert!(is_unknown(&out, k), "{k}");
    }
    // What the machine holds on disk is still known, and nothing asks for rates it cannot have.
    assert_eq!(value(&out, "disk_used_bytes"), 1_050_029.0);
    assert_eq!(
        value(&out, "disk_provisioned_bytes"),
        1_050_029.0 + 2_426_572_800.0
    );
    assert!(!s.bodies().iter().any(|b| b.contains("<QueryPerf")));

    let out = poll(
        &s,
        "vmware_vm",
        json!({"vm": "parked-vm", "expect_running": false}),
        None,
    )
    .await;
    assert_eq!(verdict(&out), None);
}

#[tokio::test]
async fn the_rates_failing_does_not_fail_the_machine() {
    let s = soap(esxi().over_status(
        &["<QueryPerf", "<entity type=\"VirtualMachine\">1<"],
        500,
        "<e:Envelope xmlns:e=\"x\"><e:Body><e:Fault><faultcode>ServerFaultCode</faultcode>\
         <faultstring>Permission to perform this operation was denied.</faultstring>\
         <detail><NoPermissionFault xmlns=\"urn:vim25\"/></detail></e:Fault></e:Body></e:Envelope>",
    ));
    let out = poll(&s, "vmware_vm", json!({"vm": "app-vm"}), None).await;
    assert_eq!(value(&out, "power_state"), 1.0);
    assert!(is_unknown(&out, "net_in_bps"));
    assert!(message(&out).contains("System.Read"), "{}", message(&out));
}

#[tokio::test]
async fn an_unknown_machine_is_reported_with_the_names_there_are() {
    let s = soap(esxi());
    let out = poll(&s, "vmware_vm", json!({"vm": "nope"}), None).await;
    let (kind, text) = failure(&out);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(text.contains("no vm named \"nope\""), "{text}");
    assert!(text.contains("\"app-vm\", \"parked-vm\""), "{text}");
    // The session is closed even though the poll failed.
    assert_eq!(operations(&s).last().map(String::as_str), Some("Logout"));
}

#[tokio::test]
async fn two_machines_of_one_name_cannot_be_told_apart() {
    let twice = vm_fixture("vms-names").replace(
        "</returnval>",
        "<objects><obj type=\"VirtualMachine\">7</obj><propSet><name>name</name><val xsi:type=\"xsd:string\">app-vm</val></propSet></objects></returnval>",
    );
    let s = soap(esxi().over(
        &[
            "<RetrievePropertiesEx",
            "<obj type=\"ContainerView\">",
            "<type>VirtualMachine",
        ],
        &twice,
    ));
    poll(&s, "vmware_vm", json!({"vm": "app-vm"}), None).await;
    let out = poll(&s, "vmware_vm", json!({"vm": "app-vm"}), None).await;
    let (kind, text) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(text.contains("2 vms are named \"app-vm\""), "{text}");
}

#[tokio::test]
async fn a_datastore_reports_its_space() {
    let s = soap(esxi());
    let out = poll(
        &s,
        "vmware_datastore",
        json!({"datastore": "datastore1"}),
        None,
    )
    .await;
    assert_eq!(value(&out, "accessible"), 1.0);
    assert_eq!(value(&out, "total_bytes"), 72_746_008_576.0);
    assert_eq!(value(&out, "free_bytes"), 71_228_719_104.0);
    assert_eq!(value(&out, "used_bytes"), 1_517_289_472.0);
    assert!((value(&out, "used_pct") - 2.0857).abs() < 0.001);
    assert!((value(&out, "provisioned_pct") - 2.0857).abs() < 0.001);
    assert_eq!(verdict(&out), None);
    assert!(
        message(&out).contains("datastore datastore1: 2% used"),
        "{}",
        message(&out)
    );
    assert_channels_declared("vmware_datastore", &out);
}

#[tokio::test]
async fn a_datastore_that_is_not_accessible_is_down_and_has_no_figures() {
    // Hand-made from the recording: an unmounted datastore keeps no live figures.
    let gone = vm_fixture("datastore")
        .replace(
            "<name>summary.accessible</name><val xsi:type=\"xsd:boolean\">true<",
            "<name>summary.accessible</name><val xsi:type=\"xsd:boolean\">false<",
        )
        .replace("72746008576", "0")
        .replace("71228719104", "0");
    let s = soap(esxi().over(
        &["<RetrievePropertiesEx", "<obj type=\"Datastore\">5a1b2c3d"],
        &gone,
    ));
    let out = poll(
        &s,
        "vmware_datastore",
        json!({"datastore": "datastore1"}),
        None,
    )
    .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert_eq!(value(&out, "accessible"), 0.0);
    for k in ["used_pct", "free_bytes", "total_bytes"] {
        assert!(is_unknown(&out, k), "{k}");
    }
    assert!(message(&out).contains("is not accessible"));
}

#[tokio::test]
async fn a_datastore_in_maintenance_is_a_warning() {
    // Hand-made: ESXi omits the maintenance mode, vCenter reports it.
    let maint = vm_fixture("datastore").replace(
        "<propSet><name>summary.type",
        "<propSet><name>summary.maintenanceMode</name><val xsi:type=\"xsd:string\">inMaintenance</val></propSet><propSet><name>summary.type",
    );
    let s = soap(esxi().over(
        &["<RetrievePropertiesEx", "<obj type=\"Datastore\">5a1b2c3d"],
        &maint,
    ));
    let out = poll(
        &s,
        "vmware_datastore",
        json!({"datastore": "datastore1"}),
        None,
    )
    .await;
    assert_eq!(verdict(&out), Some(Health::Warning));
    assert!(message(&out).contains("maintenance mode inMaintenance"));
}

#[tokio::test]
async fn a_host_that_is_not_connected_is_down() {
    // Hand-made: a host vCenter lost keeps no live figures.
    let lost = vm_fixture("host").replace(
        "<val xsi:type=\"HostSystemConnectionState\">connected<",
        "<val xsi:type=\"HostSystemConnectionState\">notResponding<",
    );
    let s = soap(esxi().over(
        &["<RetrievePropertiesEx", "<obj type=\"HostSystem\">ha-host"],
        &lost,
    ));
    let out = poll(
        &s,
        "vmware_host",
        json!({"host": "esx1.example.test"}),
        None,
    )
    .await;
    assert_eq!(verdict(&out), Some(Health::Down));
    assert_eq!(value(&out, "connected"), 0.0);
    assert!(is_unknown(&out, "cpu_pct"));
    assert!(is_unknown(&out, "uptime_s"));
    assert!(message(&out).contains("is notResponding"));
}

#[tokio::test]
async fn vsphere_own_verdict_on_a_host_is_followed() {
    for (status, health, word) in [
        ("yellow", Health::Warning, "yellow"),
        ("red", Health::Down, "red"),
    ] {
        let hand_made = vm_fixture("host").replace(
            "<val xsi:type=\"ManagedEntityStatus\">green<",
            &format!("<val xsi:type=\"ManagedEntityStatus\">{status}<"),
        );
        let s = soap(esxi().over(
            &["<RetrievePropertiesEx", "<obj type=\"HostSystem\">ha-host"],
            &hand_made,
        ));
        let out = poll(&s, "vmware_host", json!({}), None).await;
        assert_eq!(verdict(&out), Some(health), "{status}");
        assert!(message(&out).contains(word));
    }
}

#[tokio::test]
async fn a_refused_login_is_an_authentication_failure_that_keeps_the_password_out() {
    let s = soap(
        FakeSoap::default()
            .on(&["<RetrieveServiceContent"], &vm_fixture("service-content"))
            .on_status(&["<Login "], 500, &vm_fixture("login-refused")),
    );
    let out = poll(&s, "vmware_host", json!({}), None).await;
    let (kind, text) = failure(&out);
    assert_eq!(kind, FailureKind::AuthFailed);
    assert!(text.contains("user name or password"), "{text}");
    assert!(!text.contains("w'0rd"));
    // No session was opened, so none is closed.
    assert!(!operations(&s).contains(&"Logout".to_owned()));
}

#[tokio::test]
async fn the_wrong_kind_of_credential_or_none_is_a_configuration_failure() {
    let s = soap(esxi());
    for credential in [
        None,
        Some(Credential::Secret {
            value: "token".into(),
        }),
    ] {
        let out = build("vmware_host", json!({}))
            .poll(&ctx(&s, credential), None)
            .await;
        assert_eq!(failure(&out).0, FailureKind::Config);
    }
    assert!(
        s.requests().is_empty(),
        "nothing is sent without an account"
    );
}

#[tokio::test]
async fn something_that_is_not_vsphere_is_a_protocol_failure() {
    let s = soap(FakeSoap::default().on_status(
        &["<RetrieveServiceContent"],
        200,
        "<html><body>Welcome</body></html>",
    ));
    let out = poll(&s, "vmware_host", json!({}), None).await;
    let (kind, text) = failure(&out);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(text.contains("not a SOAP envelope"), "{text}");

    let s = soap(FakeSoap::default().on_status(&["<RetrieveServiceContent"], 404, "Not Found"));
    let out = poll(&s, "vmware_host", json!({}), None).await;
    assert!(failure(&out).1.contains("no vSphere API at /sdk"));
}

#[tokio::test]
async fn a_long_inventory_is_read_page_by_page() {
    // Hand-made: the recorded host has two machines, so they are given on two pages with the
    // token a real server hands out, and the machine asked for is on the second.
    let page = |continued: bool, id: &str, name: &str, token: &str| {
        let tag = if continued {
            "ContinueRetrievePropertiesExResponse"
        } else {
            "RetrievePropertiesExResponse"
        };
        format!(
            "<e:Envelope xmlns:e=\"x\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\"><e:Body><{tag} xmlns=\"urn:vim25\"><returnval>{token}\
             <objects><obj type=\"VirtualMachine\">{id}</obj><propSet><name>name</name>\
             <val xsi:type=\"xsd:string\">{name}</val></propSet></objects></returnval></{tag}>\
             </e:Body></e:Envelope>"
        )
    };
    let s = soap(
        esxi()
            .over(
                &[
                    "<RetrievePropertiesEx",
                    "<obj type=\"ContainerView\">",
                    "<type>VirtualMachine",
                ],
                &page(false, "1", "app-vm", "<token>page-2</token>"),
            )
            .over(
                &["<ContinueRetrievePropertiesEx", "<token>page-2</token>"],
                &page(true, "2", "parked-vm", ""),
            ),
    );
    let out = poll(&s, "vmware_vm", json!({"vm": "parked-vm"}), None).await;
    assert_eq!(value(&out, "power_state"), 0.0, "{}", message(&out));
    assert!(operations(&s).contains(&"ContinueRetrievePropertiesEx".to_owned()));
}

#[tokio::test]
async fn parameters_are_checked() {
    let r = probeward_sensors::Registry::new();
    assert!(r.validate("vmware_host", &json!({})).is_ok());
    assert!(r.validate("vmware_host", &json!({"host": ""})).is_err());
    assert!(r.validate("vmware_host", &json!({"port": 0})).is_err());
    assert!(r.validate("vmware_vm", &json!({})).is_err());
    assert!(r.validate("vmware_vm", &json!({"vm": "a\nb"})).is_err());
    assert!(
        r.validate("vmware_vm", &json!({"vm": "web 01 (prod)"}))
            .is_ok()
    );
    assert!(
        r.validate(
            "vmware_datastore",
            &json!({"datastore": "datastore1", "tls_fingerprint": "zz"})
        )
        .is_err()
    );
    assert!(
        r.validate("vmware_datastore", &json!({"datastore": "d", "colour": 1}))
            .is_err()
    );
    let id = |k, p| r.identity_key(k, &p).expect("identity");
    assert_ne!(
        id("vmware_vm", json!({"vm": "a"})),
        id("vmware_vm", json!({"vm": "b"}))
    );
    assert_eq!(
        id("vmware_vm", json!({"vm": "a"})),
        id("vmware_vm", json!({"vm": "a", "port": 8443}))
    );
}
