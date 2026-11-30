//! The Windows role sensors: IIS, SQL Server and Active Directory replication.
//!
//! The recordings (`fixtures/winrm/iis-*.xml`, `sql-*.xml`, `ad-replication.xml`) come from a
//! real Windows Server 2022 domain controller that also runs IIS and a default SQL Server
//! instance, scrubbed. Two readings of each rate counter were taken about eight seconds
//! apart. Everything the recordings cannot show (a stopped pool, a failing link, an empty
//! counter class) is written by hand and says so.

mod common;

use chrono::{DateTime, Utc};
use common::*;
use probeward_model::{FailureKind, Health, evaluate_limits};
use probeward_sensors::proto::winrm::WmiObject;
use probeward_sensors::templates::Templates;
use probeward_sensors::testing::{FakeWinrm, Fakes, windows_ntlm, wmi};
use probeward_sensors::{PollOutput, ProtoError};
use serde_json::{Value, json};
use std::sync::Arc;

fn rec(name: &str) -> String {
    fixture(&format!("winrm/{name}"))
}

fn fakes(w: FakeWinrm) -> Fakes {
    let mut f = Fakes::new();
    f.winrm = Arc::new(w);
    f
}

async fn run_at(
    kind: &str,
    params: Value,
    f: &Fakes,
    now: DateTime<Utc>,
    prev: Option<Value>,
) -> PollOutput {
    build(kind, params)
        .poll(&f.ctx(Some(windows_ntlm()), now), prev)
        .await
}

async fn run(kind: &str, params: Value, f: &Fakes, prev: Option<Value>) -> PollOutput {
    run_at(kind, params, f, at(0), prev).await
}

/// The health a template's limits give a reading.
fn limit_health(kind: &str, key: &str, v: f64) -> Health {
    let t = Templates::load_embedded().expect("templates");
    evaluate_limits(v, &t.channel(kind, key).expect("channel").limits)
}

fn close(got: f64, want: f64) {
    assert!(
        (got - want).abs() <= want.abs() * 1e-9 + 1e-9,
        "got {got}, wanted {want}"
    );
}

// IIS -----------------------------------------------------------------------------------------

const W3SVC: &str = "name='w3svc'";
const WEB: &str = "FROM Win32_PerfRawData_W3SVC_WebService";
const POOLS: &str = "FROM Win32_PerfRawData_APPPOOLCountersProvider_APPPOOLWAS";

fn iis(web: &str) -> FakeWinrm {
    FakeWinrm::default()
        .on_fixture(W3SVC, &rec("iis-services.xml"))
        .on_fixture(WEB, &rec(web))
        .on_fixture(POOLS, &rec("iis-pools.xml"))
}

fn pool(name: &str, state: &str) -> WmiObject {
    wmi(
        "Win32_PerfRawData_APPPOOLCountersProvider_APPPOOLWAS",
        &[("Name", name), ("CurrentApplicationPoolState", state)],
    )
}

fn service(name: &str, state: &str) -> WmiObject {
    wmi("Win32_Service", &[("Name", name), ("State", state)])
}

#[tokio::test]
async fn iis_reports_services_pools_and_rates_from_recorded_counters() {
    let f = fakes(iis("iis-web-1.xml"));
    let first = run("win_iis", json!({}), &f, None).await;
    assert_eq!(value(&first, "w3svc_state"), 4.0);
    assert_eq!(value(&first, "was_state"), 4.0);
    assert_eq!(value(&first, "connections"), 0.0);
    // The recorded server has three application pools and the `_Total` pseudo-instance,
    // which must not be counted as a pool.
    assert_eq!(value(&first, "pools"), 3.0);
    assert_eq!(value(&first, "pools_not_running"), 0.0);
    assert!(is_unknown(&first, "requests_ps"));
    assert!(
        message(&first).contains("first reading"),
        "{}",
        message(&first)
    );
    assert_channels_declared("win_iis", &first);

    f.winrm.set(WEB, {
        let w = rec("iis-web-2.xml");
        probeward_sensors::proto::winrm::parse_recording(&w).expect("recording")
    });
    let second = run("win_iis", json!({}), &f, first.state.clone()).await;
    // 8 requests became 18 in 8.063 seconds by the target's own clock.
    close(value(&second, "requests_ps"), 10.0 / 8.063);
    assert!(value(&second, "in_bps") >= 0.0);
    assert!(value(&second, "not_found_ps") >= 0.0);
    assert!(message(&second).contains("3 of 3 application pools running"));
    assert_channels_declared("win_iis", &second);
    assert_eq!(verdict(&second), None);
}

#[tokio::test]
async fn iis_reads_one_site_by_name_and_names_the_ones_that_exist() {
    let f = fakes(iis("iis-web-1.xml"));
    let out = run("win_iis", json!({"site": "default web site"}), &f, None).await;
    assert!(message(&out).contains("site default web site"));
    let out = run("win_iis", json!({"site": "Intranet"}), &f, None).await;
    let (kind, text) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(
        text.contains("Intranet") && text.contains("Default Web Site"),
        "{text}"
    );
}

#[tokio::test]
async fn iis_counts_a_stopped_pool_and_the_template_makes_it_an_error() {
    let f = fakes(iis("iis-web-1.xml"));
    // Written by hand: the stopped state (5) was seen on the lab server while a pool was
    // stopped, but not recorded.
    f.winrm.set(
        POOLS,
        vec![
            pool("DefaultAppPool", "5"),
            pool("Reports", "3"),
            pool("_Total", "0"),
        ],
    );
    let out = run("win_iis", json!({}), &f, None).await;
    assert_eq!(value(&out, "pools"), 2.0);
    assert_eq!(value(&out, "pools_not_running"), 1.0);
    assert!(
        message(&out).contains("DefaultAppPool is stopped"),
        "{}",
        message(&out)
    );
    assert_eq!(
        limit_health("win_iis", "pools_not_running", 1.0),
        Health::Down
    );
    assert_eq!(
        limit_health("win_iis", "pools_not_running", 0.0),
        Health::Up
    );

    // Counting only a pool that is fine ignores the stopped one.
    let ok = run("win_iis", json!({"app_pool": "reports"}), &f, None).await;
    assert_eq!(value(&ok, "pools"), 1.0);
    assert_eq!(value(&ok, "pools_not_running"), 0.0);
    let gone = run("win_iis", json!({"app_pool": "Nope"}), &f, None).await;
    let (kind, text) = failure(&gone);
    assert_eq!(kind, FailureKind::Config);
    assert!(text.contains("Nope") && text.contains("Reports"), "{text}");
}

#[tokio::test]
async fn iis_with_a_stopped_service_reports_only_the_services() {
    let f = fakes(iis("iis-web-1.xml"));
    f.winrm.set(
        W3SVC,
        vec![service("W3SVC", "Stopped"), service("WAS", "Running")],
    );
    let out = run("win_iis", json!({}), &f, None).await;
    assert_eq!(value(&out, "w3svc_state"), 1.0);
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(is_unknown(&out, "connections"));
    assert!(is_unknown(&out, "pools_not_running"));
    assert!(message(&out).contains("W3SVC is stopped"));
    assert_channels_declared("win_iis", &out);

    f.winrm.set(
        W3SVC,
        vec![service("W3SVC", "Start Pending"), service("WAS", "Running")],
    );
    let out = run("win_iis", json!({}), &f, None).await;
    assert_eq!(verdict(&out), Some(Health::Warning));
}

#[tokio::test]
async fn iis_that_is_not_installed_or_has_no_counters_says_what_to_do() {
    let f = fakes(iis("iis-web-1.xml"));
    f.winrm.set(W3SVC, vec![]);
    let (kind, text) = failure(&run("win_iis", json!({}), &f, None).await);
    assert_eq!(kind, FailureKind::Config);
    assert!(text.contains("IIS is not installed"), "{text}");

    // WMI answers an empty list until it has resynchronised its counters.
    let f = fakes(iis("iis-web-1.xml"));
    f.winrm.set(WEB, vec![]);
    let (kind, text) = failure(&run("win_iis", json!({}), &f, None).await);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(text.contains("winmgmt /resyncperf"), "{text}");
}

#[tokio::test]
async fn iis_keeps_its_state_when_the_target_does_not_answer() {
    let f = fakes(iis("iis-web-1.xml"));
    let first = run("win_iis", json!({}), &f, None).await;
    f.winrm.fail_with(Some(ProtoError::auth(
        "192.0.2.10:5985 rejected the Windows credential for monitor (NTLM)",
    )));
    let out = run("win_iis", json!({}), &f, first.state.clone()).await;
    let (kind, _) = failure(&out);
    assert_eq!(kind, FailureKind::AuthFailed);
    assert_eq!(out.state, first.state);
}

#[tokio::test]
async fn iis_after_a_restart_of_the_target_waits_for_the_next_poll() {
    let f = fakes(iis("iis-web-2.xml"));
    let first = run("win_iis", json!({}), &f, None).await;
    // The earlier recording has the older clock, which is what a restart looks like.
    f.winrm.set(
        WEB,
        probeward_sensors::proto::winrm::parse_recording(&rec("iis-web-1.xml")).expect("rec"),
    );
    let out = run("win_iis", json!({}), &f, first.state.clone()).await;
    assert!(is_unknown(&out, "requests_ps"));
}

// SQL Server ----------------------------------------------------------------------------------

const SQL_SERVICE: &str = "name='mssqlserver'";
const BATCH: &str = "SQLServerSQLStatistics";
const GENERAL: &str = "SQLServerGeneralStatistics";
const BUFFER: &str = "SQLServerBufferManager";
const LOCKS: &str = "SQLServerLocks";
const DATABASES: &str = "SQLServerDatabases";

fn sql(n: u8) -> FakeWinrm {
    FakeWinrm::default()
        .on_fixture(SQL_SERVICE, &rec("sql-service.xml"))
        .on_fixture(BATCH, &rec(&format!("sql-batch-{n}.xml")))
        .on_fixture(GENERAL, &rec("sql-general.xml"))
        .on_fixture(BUFFER, &rec("sql-buffer.xml"))
        .on_fixture(LOCKS, &rec(&format!("sql-locks-{n}.xml")))
        .on_fixture(DATABASES, &rec("sql-databases.xml"))
}

fn swap(f: &Fakes, class: &str, file: &str) {
    f.winrm.set(
        class,
        probeward_sensors::proto::winrm::parse_recording(&rec(file)).expect("recording"),
    );
}

#[tokio::test]
async fn sql_server_reports_counters_and_rates_from_recorded_answers() {
    let f = fakes(sql(1));
    let first = run("win_sqlserver", json!({}), &f, None).await;
    assert_eq!(value(&first, "service_state"), 4.0);
    assert_eq!(value(&first, "connections"), 1.0);
    assert_eq!(value(&first, "blocked_processes"), 0.0);
    // 132 of 132 pages were found in the buffer cache.
    close(value(&first, "buffer_cache_hit_pct"), 100.0);
    assert_eq!(value(&first, "page_life_expectancy_s"), 3194.0);
    // Six system databases; `_Total` and the hidden resource database are not databases.
    assert_eq!(value(&first, "databases"), 6.0);
    assert_eq!(value(&first, "databases_missing"), 0.0);
    assert!(is_unknown(&first, "batch_requests_ps"));
    assert!(is_unknown(&first, "deadlocks_ps"));
    assert_channels_declared("win_sqlserver", &first);

    swap(&f, BATCH, "sql-batch-2.xml");
    swap(&f, LOCKS, "sql-locks-2.xml");
    let second = run("win_sqlserver", json!({}), &f, first.state.clone()).await;
    // The server was idle between the two readings.
    assert_eq!(value(&second, "batch_requests_ps"), 0.0);
    assert_eq!(value(&second, "deadlocks_ps"), 0.0);
    assert!(
        message(&second).contains("0.0 batches/s, 1 user connections"),
        "{}",
        message(&second)
    );
    assert_eq!(verdict(&second), None);
    assert_channels_declared("win_sqlserver", &second);
}

#[tokio::test]
async fn sql_server_rates_use_the_clock_of_each_class() {
    // Written by hand: the recorded server was idle. 100 batches and 3 deadlocks in 10 s.
    let class = "Win32_PerfRawData_MSSQLSERVER_SQLServerSQLStatistics";
    let locks = "Win32_PerfRawData_MSSQLSERVER_SQLServerLocks";
    let stamp = |secs: u64| (134_405_000_000_000_000u64 + secs * 10_000_000).to_string();
    let batch = |secs: u64, n: u64| {
        wmi(
            class,
            &[
                ("BatchRequestsPersec", &n.to_string()),
                ("Timestamp_Sys100NS", &stamp(secs)),
                ("Timestamp_PerfTime", &(secs * 10_000_000).to_string()),
                ("Frequency_PerfTime", "10000000"),
            ],
        )
    };
    let lock = |secs: u64, n: u64| {
        wmi(
            locks,
            &[
                ("Name", "_Total"),
                ("NumberofDeadlocksPersec", &n.to_string()),
                ("Timestamp_Sys100NS", &stamp(secs)),
                ("Timestamp_PerfTime", &(secs * 10_000_000).to_string()),
                ("Frequency_PerfTime", "10000000"),
            ],
        )
    };
    let f = fakes(sql(1));
    f.winrm.set(BATCH, vec![batch(100, 1_000)]);
    f.winrm.set(LOCKS, vec![lock(100, 5)]);
    let first = run("win_sqlserver", json!({}), &f, None).await;
    f.winrm.set(BATCH, vec![batch(110, 1_100)]);
    f.winrm.set(LOCKS, vec![lock(110, 8)]);
    let second = run("win_sqlserver", json!({}), &f, first.state).await;
    close(value(&second, "batch_requests_ps"), 10.0);
    close(value(&second, "deadlocks_ps"), 0.3);
    // Any deadlock is worth a warning, and none is not.
    assert_eq!(
        limit_health("win_sqlserver", "deadlocks_ps", 0.3),
        Health::Warning
    );
    assert_eq!(
        limit_health("win_sqlserver", "deadlocks_ps", 0.0),
        Health::Up
    );
}

#[tokio::test]
async fn sql_server_names_a_database_that_is_not_online() {
    let f = fakes(sql(1));
    let out = run(
        "win_sqlserver",
        json!({"databases": ["MASTER", "Sales", "model"]}),
        &f,
        None,
    )
    .await;
    assert_eq!(value(&out, "databases_missing"), 1.0);
    assert!(
        message(&out).contains("not online: Sales"),
        "{}",
        message(&out)
    );
    assert_eq!(
        limit_health("win_sqlserver", "databases_missing", 1.0),
        Health::Down
    );
    // The case of a name does not matter.
    let out = run("win_sqlserver", json!({"databases": ["MASTER"]}), &f, None).await;
    assert_eq!(value(&out, "databases_missing"), 0.0);
}

#[tokio::test]
async fn sql_server_thresholds_follow_the_counters() {
    assert_eq!(
        limit_health("win_sqlserver", "page_life_expectancy_s", 250.0),
        Health::Warning
    );
    assert_eq!(
        limit_health("win_sqlserver", "page_life_expectancy_s", 3194.0),
        Health::Up
    );
    assert_eq!(
        limit_health("win_sqlserver", "buffer_cache_hit_pct", 85.0),
        Health::Warning
    );
    assert_eq!(
        limit_health("win_sqlserver", "buffer_cache_hit_pct", 70.0),
        Health::Down
    );
}

#[tokio::test]
async fn sql_server_with_a_stopped_service_reports_only_the_service() {
    let f = fakes(sql(1));
    f.winrm
        .set(SQL_SERVICE, vec![service("MSSQLSERVER", "Stopped")]);
    let out = run("win_sqlserver", json!({}), &f, None).await;
    assert_eq!(value(&out, "service_state"), 1.0);
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(is_unknown(&out, "batch_requests_ps"));
    assert!(is_unknown(&out, "databases"));
    assert_channels_declared("win_sqlserver", &out);
}

#[tokio::test]
async fn sql_server_that_is_missing_or_has_no_counters_says_so() {
    let f = fakes(sql(1));
    f.winrm.set(SQL_SERVICE, vec![]);
    let (kind, text) = failure(&run("win_sqlserver", json!({}), &f, None).await);
    assert_eq!(kind, FailureKind::Config);
    assert!(text.contains("named instance"), "{text}");

    let f = fakes(sql(1));
    f.winrm.set(BUFFER, vec![]);
    let (kind, text) = failure(&run("win_sqlserver", json!({}), &f, None).await);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(text.contains("winmgmt /resyncperf"), "{text}");

    let f = fakes(sql(1));
    f.winrm
        .fail_with(Some(ProtoError::unreachable("192.0.2.10:5985 refused")));
    let (kind, _) = failure(&run("win_sqlserver", json!({}), &f, None).await);
    assert_eq!(kind, FailureKind::Unreachable);
}

// Active Directory replication ----------------------------------------------------------------

const NEIGHBOUR: &str = "FROM MSAD_ReplNeighbor";
const CLOCK: &str = "FROM Win32_OperatingSystem";

/// What the controller's clock said when the recording was made, half an hour on: the
/// directory service writes its times as the controller's wall clock, so the clock is given
/// the same way and in the controller's own offset.
const LOCAL_NOW: &str = "2026-11-30T10:36:29+01:00";

fn clock_answer(local: &str) -> Vec<WmiObject> {
    vec![wmi("Win32_OperatingSystem", &[("LocalDateTime", local)])]
}

/// A controller that answers the replication query as given and says what time it is.
fn controller(links: FakeWinrm, local: &str) -> Fakes {
    fakes(links.on(CLOCK, clock_answer(local)))
}

fn link(partner: &str, context: &str, extra: &[(&str, &str)]) -> WmiObject {
    let mut props = vec![
        ("SourceDsaCN", partner),
        ("NamingContextDN", context),
        ("LastSyncResult", "0"),
        ("NumConsecutiveSyncFailures", "0"),
        ("TimeOfLastSyncSuccess", "2026-11-30T10:30:00Z"),
        ("TimeOfLastSyncAttempt", "2026-11-30T10:30:00Z"),
        ("NeverSynced", "false"),
        ("IsDeletedSourceDsa", "false"),
    ];
    props.retain(|(k, _)| !extra.iter().any(|(e, _)| e == k));
    props.extend_from_slice(extra);
    wmi("MSAD_ReplNeighbor", &props)
}

#[tokio::test]
async fn replication_of_a_healthy_recorded_controller() {
    let f = controller(
        FakeWinrm::default().on_fixture(NEIGHBOUR, &rec("ad-replication.xml")),
        LOCAL_NOW,
    );
    let out = run("win_ad_replication", json!({}), &f, None).await;
    assert_eq!(value(&out, "links"), 5.0);
    assert_eq!(value(&out, "failing_links"), 0.0);
    assert_eq!(value(&out, "consecutive_failures"), 0.0);
    assert_eq!(value(&out, "last_error"), 0.0);
    // The oldest success, in the domain's DNS zones, was 10:00:18 by the controller's clock.
    assert_eq!(value(&out, "last_success_age_s"), 36.0 * 60.0 + 11.0);
    assert_eq!(verdict(&out), None);
    assert_channels_declared("win_ad_replication", &out);
    let seen = f.winrm.seen.lock().unwrap().clone();
    assert_eq!(seen[0].1.namespace, "root/MicrosoftActiveDirectory");
}

#[tokio::test]
async fn replication_ages_ignore_our_clock_and_the_label_on_the_controllers_times() {
    // Our clock is a day away, and the controller is in another time zone. The times it
    // wrote carry a Z that is not true (they are its wall clock), so they are compared with
    // its wall clock and not with UTC. Taken as UTC, 10:00:18Z against 09:36:29Z would be
    // in the future and every link would read as having just succeeded.
    let f = controller(
        FakeWinrm::default().on_fixture(NEIGHBOUR, &rec("ad-replication.xml")),
        "2026-11-30T10:36:29+01:00",
    );
    let far = at(86_400 * 30);
    let out = run_at("win_ad_replication", json!({}), &f, far, None).await;
    assert_eq!(value(&out, "last_success_age_s"), 36.0 * 60.0 + 11.0);

    // The same wall clock with another offset gives the same age.
    let f = controller(
        FakeWinrm::default().on_fixture(NEIGHBOUR, &rec("ad-replication.xml")),
        "20261130103629.000000-300",
    );
    let out = run_at("win_ad_replication", json!({}), &f, far, None).await;
    assert_eq!(value(&out, "last_success_age_s"), 36.0 * 60.0 + 11.0);
}

#[tokio::test]
async fn replication_without_the_controllers_clock_has_no_age() {
    let f = fakes(FakeWinrm::default().on_fixture(NEIGHBOUR, &rec("ad-replication.xml")));
    let out = run("win_ad_replication", json!({}), &f, None).await;
    assert!(is_unknown(&out, "last_success_age_s"));
    assert_eq!(value(&out, "links"), 5.0);
    assert!(
        message(&out).contains("no age is known"),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn a_failing_link_is_counted_and_its_error_named() {
    // Written by hand: the lab was broken on purpose, but the broken state was not recorded.
    let f = controller(
        FakeWinrm::default().on(
            NEIGHBOUR,
            vec![
                link("DC2", "DC=corp,DC=example", &[]),
                link(
                    "DC2",
                    "CN=Configuration,DC=corp,DC=example",
                    &[
                        ("LastSyncResult", "8457"),
                        ("NumConsecutiveSyncFailures", "7"),
                        ("TimeOfLastSyncSuccess", "2026-11-30T08:00:00Z"),
                    ],
                ),
            ],
        ),
        LOCAL_NOW,
    );
    let out = run("win_ad_replication", json!({}), &f, None).await;
    assert_eq!(value(&out, "links"), 2.0);
    assert_eq!(value(&out, "failing_links"), 1.0);
    assert_eq!(value(&out, "consecutive_failures"), 7.0);
    assert_eq!(value(&out, "last_error"), 8457.0);
    assert!(
        message(&out).contains(
            "DC2 CN=Configuration,DC=corp,DC=example failed 7 time(s) in a row, error 8457"
        ),
        "{}",
        message(&out)
    );
    assert_eq!(
        limit_health("win_ad_replication", "failing_links", 1.0),
        Health::Down
    );

    // Narrowed to the naming context that is fine, the sensor is fine.
    let ok = run(
        "win_ad_replication",
        json!({"naming_context": "dc=corp,dc=example"}),
        &f,
        None,
    )
    .await;
    assert_eq!(value(&ok, "failing_links"), 0.0);
    assert_eq!(value(&ok, "links"), 1.0);
}

#[tokio::test]
async fn disabled_replication_shows_as_an_age_that_grows() {
    // Written by hand. With inbound replication disabled no attempt is made, so nothing
    // fails: the last success just gets older.
    let f = controller(
        FakeWinrm::default().on(
            NEIGHBOUR,
            vec![link(
                "DC2",
                "DC=corp,DC=example",
                &[("TimeOfLastSyncSuccess", "2026-11-28T10:30:00Z")],
            )],
        ),
        LOCAL_NOW,
    );
    let out = run("win_ad_replication", json!({}), &f, None).await;
    assert_eq!(value(&out, "failing_links"), 0.0);
    let age = value(&out, "last_success_age_s");
    assert!(age > 2.0 * 86_400.0, "{age}");
    assert_eq!(
        limit_health("win_ad_replication", "last_success_age_s", age),
        Health::Down
    );
    assert_eq!(
        limit_health("win_ad_replication", "last_success_age_s", 600.0),
        Health::Up
    );
    assert_eq!(
        limit_health("win_ad_replication", "last_success_age_s", 5.0 * 3600.0),
        Health::Warning
    );
}

#[tokio::test]
async fn a_link_that_never_succeeded_fails_and_has_no_age() {
    let f = controller(
        FakeWinrm::default().on(
            NEIGHBOUR,
            vec![link(
                "DC3",
                "DC=corp,DC=example",
                &[
                    ("NeverSynced", "true"),
                    ("LastSyncResult", "1722"),
                    ("NumConsecutiveSyncFailures", "1"),
                    ("TimeOfLastSyncSuccess", "1601-01-01T00:00:00Z"),
                ],
            )],
        ),
        LOCAL_NOW,
    );
    let out = run("win_ad_replication", json!({}), &f, None).await;
    assert_eq!(value(&out, "failing_links"), 1.0);
    assert!(is_unknown(&out, "last_success_age_s"));
    assert_eq!(value(&out, "last_error"), 1722.0);
}

#[tokio::test]
async fn replication_can_be_narrowed_to_one_partner_and_names_the_others() {
    let f = controller(
        FakeWinrm::default().on(
            NEIGHBOUR,
            vec![
                link("DC2", "DC=corp,DC=example", &[]),
                link("DC3", "DC=corp,DC=example", &[("LastSyncResult", "5")]),
            ],
        ),
        LOCAL_NOW,
    );
    let one = run("win_ad_replication", json!({"partner": "dc2"}), &f, None).await;
    assert_eq!(value(&one, "links"), 1.0);
    assert_eq!(value(&one, "failing_links"), 0.0);
    let (kind, text) =
        failure(&run("win_ad_replication", json!({"partner": "DC9"}), &f, None).await);
    assert_eq!(kind, FailureKind::Config);
    assert!(text.contains("DC2, DC3"), "{text}");
}

#[tokio::test]
async fn replication_on_a_machine_that_is_not_a_controller_says_so() {
    let f = fakes(FakeWinrm::default().on_error(
        NEIGHBOUR,
        ProtoError::config("the WMI namespace does not exist: Invalid namespace"),
    ));
    let (kind, text) = failure(&run("win_ad_replication", json!({}), &f, None).await);
    assert_eq!(kind, FailureKind::Config);
    assert!(text.contains("not a domain controller"), "{text}");

    // A controller with no partners (the only one in its domain) is a configuration
    // mistake for this sensor, not a healthy link.
    let f = controller(FakeWinrm::default().on(NEIGHBOUR, vec![]), LOCAL_NOW);
    let (kind, text) = failure(&run("win_ad_replication", json!({}), &f, None).await);
    assert_eq!(kind, FailureKind::Config);
    assert!(text.contains("no replication partners"), "{text}");

    // A rejected credential is the credential's problem, not the target's role.
    let f = fakes(FakeWinrm::default());
    f.winrm
        .fail_with(Some(ProtoError::auth("rejected the Windows credential")));
    let (kind, _) = failure(&run("win_ad_replication", json!({}), &f, None).await);
    assert_eq!(kind, FailureKind::AuthFailed);
}

#[tokio::test]
async fn a_deleted_partner_is_not_a_link() {
    let f = controller(
        FakeWinrm::default().on(
            NEIGHBOUR,
            vec![
                link("DC2", "DC=corp,DC=example", &[]),
                link(
                    "OLD",
                    "DC=corp,DC=example",
                    &[("IsDeletedSourceDsa", "true"), ("LastSyncResult", "8446")],
                ),
            ],
        ),
        LOCAL_NOW,
    );
    let out = run("win_ad_replication", json!({}), &f, None).await;
    assert_eq!(value(&out, "links"), 1.0);
    assert_eq!(value(&out, "failing_links"), 0.0);
}
