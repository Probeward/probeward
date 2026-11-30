//! The `win_process` and `win_file` sensors against WS-Man responses recorded from a Windows
//! Server (scrubbed, see `fixtures/README.md`), plus scripted failures and hostile parameters.
//!
//! The recorded files were written 2026-11-30 16:11:01 UTC (`fresh.txt`), one day, seven days
//! and thirty days before that. The tests pick the poll clock themselves, so every age is exact.

mod common;

use chrono::{DateTime, Utc};
use common::*;
use probeward_model::{FailureKind, Health, Timestamp, evaluate_limits};
use probeward_sensors::proto::winrm::{MAX_OBJECTS, WmiObject, parse_recording};
use probeward_sensors::templates::Templates;
use probeward_sensors::testing::{FakeWinrm, Fakes, snmp_v2c, windows_ntlm, wmi};
use probeward_sensors::{PollOutput, ProtoError, Registry};
use serde_json::{Value, json};
use std::sync::Arc;

fn rec(name: &str) -> String {
    fixture(&format!("winrm/{name}"))
}

fn objects(name: &str) -> Vec<WmiObject> {
    parse_recording(&rec(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn fakes(w: FakeWinrm) -> Fakes {
    let mut f = Fakes::new();
    f.winrm = Arc::new(w);
    f
}

fn utc(s: &str) -> Timestamp {
    DateTime::parse_from_rfc3339(s)
        .unwrap_or_else(|e| panic!("{s}: {e}"))
        .with_timezone(&Utc)
}

async fn run_at(
    kind: &str,
    params: Value,
    f: &Fakes,
    now: Timestamp,
    prev: Option<Value>,
) -> PollOutput {
    // The file sensor reads the age against the target's own clock. Tests run the target
    // and the poll on one clock unless they say otherwise.
    f.winrm.set(CLOCK, vec![target_clock(now)]);
    build(kind, params)
        .poll(&f.ctx(Some(windows_ntlm()), now), prev)
        .await
}

const CLOCK: &str = "FROM Win32_OperatingSystem";

fn target_clock(now: Timestamp) -> WmiObject {
    wmi(
        "XmlFragment",
        &[(
            "LocalDateTime",
            &now.to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
        )],
    )
}

/// What the template's default limits say about a value of a channel.
fn health_of(kind: &str, key: &str, v: f64) -> Health {
    let t = Templates::load_embedded().expect("templates");
    evaluate_limits(v, &t.channel(kind, key).expect("channel").limits)
}

/// The health a poll gets from the default limits of every channel it reported.
fn worst(kind: &str, out: &PollOutput) -> Health {
    channels(out)
        .iter()
        .filter_map(|(k, v)| Some(health_of(kind, k, (*v)?)))
        .max()
        .unwrap_or(Health::Up)
}

/// The string literals of a WQL query and what is left when they are taken out, following
/// WQL's own rule: a backslash escapes the next character.
fn wql_literals(q: &str) -> (Vec<String>, String) {
    let (mut lits, mut rest, mut cur) = (Vec::new(), String::new(), None::<String>);
    let mut chars = q.chars();
    while let Some(c) = chars.next() {
        match (&mut cur, c) {
            (None, '\'') => cur = Some(String::new()),
            (None, c) => rest.push(c),
            (Some(s), '\\') => {
                s.push(c);
                s.extend(chars.next());
            }
            (Some(_), '\'') => lits.extend(cur.take()),
            (Some(s), c) => s.push(c),
        }
    }
    assert!(cur.is_none(), "unterminated literal in {q}");
    (lits, rest)
}

// ------------------------------------------------------------------------------------ file

const DATA_FILE: &str = "FROM CIM_DataFile";
const DIRECTORY: &str = "FROM Win32_Directory";
/// 2026-11-30 16:11:01.545373 UTC, the write time of the seven-day-old recording plus 7 days.
const NOW: &str = "2026-11-30T16:11:01.545373Z";

fn folder_fakes() -> Fakes {
    fakes(
        FakeWinrm::default()
            .on_fixture(DATA_FILE, &rec("file-folder.xml"))
            .on_fixture(DIRECTORY, &rec("directory-one.xml")),
    )
}

#[tokio::test]
async fn a_folder_of_recorded_files() {
    let f = folder_fakes();
    let params = json!({"item": "folder", "path": r"C:\PWLab\files"});
    let out = run_at("win_file", params, &f, utc(NOW), None).await;
    assert_eq!(value(&out, "exists"), 1.0);
    assert_eq!(value(&out, "file_count"), 4.0);
    assert_eq!(value(&out, "size_bytes"), 4000.0);
    // fresh.txt was written 0.03 s before the poll.
    assert_eq!(value(&out, "age_s"), 0.0);
    let msg = message(&out);
    assert!(
        msg.contains("4 file(s)") && msg.contains("newest is fresh.txt"),
        "{msg}"
    );
    assert_channels_declared("win_file", &out);
    assert_eq!(worst("win_file", &out), Health::Up);

    // The listing names the drive and the folder, so WMI reads one directory only.
    let q = f.winrm.queries();
    assert_eq!(q.len(), 3);
    assert_eq!(q[2], "SELECT LocalDateTime FROM Win32_OperatingSystem");
    assert_eq!(
        q[0],
        r"SELECT Name,FileSize,LastModified FROM CIM_DataFile WHERE Drive='C:' AND Path='\\PWLab\\files\\'"
    );
    assert_eq!(
        q[1],
        r"SELECT Name FROM Win32_Directory WHERE Drive='C:' AND Path='\\PWLab\\' AND Name='C:\\PWLab\\files'"
    );
}

#[tokio::test]
async fn the_backup_check_a_filter_picks_the_newest_matching_file() {
    let f = folder_fakes();
    let params = json!({"item": "folder", "path": r"c:/pwlab/FILES/", "filter": "*.BAK"});
    let out = run_at("win_file", params, &f, utc(NOW), None).await;
    assert_eq!(value(&out, "file_count"), 2.0);
    assert_eq!(value(&out, "size_bytes"), 2000.0);
    // one-week.bak, written exactly seven days before the poll clock.
    assert_eq!(value(&out, "age_s"), 7.0 * 86_400.0);
    assert!(
        message(&out).contains("newest is one-week.bak"),
        "{}",
        message(&out)
    );
    // Older than 48 hours: Down with the default limits.
    assert_eq!(worst("win_file", &out), Health::Down);
    // The plain extension is also given to WMI, escaped as a literal; the rest is ours.
    assert!(
        f.winrm.queries()[0].ends_with("AND Extension='BAK'"),
        "{:?}",
        f.winrm.queries()
    );
}

#[tokio::test]
async fn filters_match_like_a_directory_listing() {
    let f = folder_fakes();
    let count = |filter: String| {
        let f = &f;
        async move {
            let p = json!({"item": "folder", "path": r"C:\PWLab\files", "filter": filter});
            let out = run_at("win_file", p, f, utc(NOW), None).await;
            value(&out, "file_count")
        }
    };
    assert_eq!(count("*.txt".to_owned()).await, 2.0);
    assert_eq!(count("one-*".to_owned()).await, 3.0);
    assert_eq!(count("one-?ay.txt".to_owned()).await, 1.0);
    assert_eq!(count("*".to_owned()).await, 4.0);
    assert_eq!(count("*.b*".to_owned()).await, 2.0);
    assert_eq!(count("FRESH.TXT".to_owned()).await, 1.0);
    assert_eq!(count("*.zip".to_owned()).await, 0.0);
    // A filter is matched against the file's name, never its path.
    assert_eq!(count("*pwlab*".to_owned()).await, 0.0);
    // Wildcard abuse is just a pattern that matches nothing.
    assert_eq!(count("*a".repeat(60)).await, 0.0);
}

#[tokio::test]
async fn no_file_matches_the_filter_in_a_folder_that_has_files() {
    let f = folder_fakes();
    let params = json!({"item": "folder", "path": r"C:\PWLab\files", "filter": "*.zip"});
    let out = run_at("win_file", params, &f, utc(NOW), None).await;
    assert_eq!(value(&out, "exists"), 1.0);
    assert_eq!(value(&out, "file_count"), 0.0);
    assert_eq!(value(&out, "size_bytes"), 0.0);
    assert!(is_unknown(&out, "age_s"));
    assert!(
        message(&out).contains("holds 4 file(s) but none matching *.zip"),
        "{}",
        message(&out)
    );
    // The backup did not run: Down by the default limit on the file count.
    assert_eq!(worst("win_file", &out), Health::Down);
}

#[tokio::test]
async fn an_empty_folder_exists_but_is_down_by_default() {
    let f = fakes(
        FakeWinrm::default()
            .on_fixture(DATA_FILE, &rec("file-none.xml"))
            .on_fixture(DIRECTORY, &rec("directory-one.xml")),
    );
    let params = json!({"item": "folder", "path": r"C:\PWLab\empty"});
    let out = run_at("win_file", params, &f, utc(NOW), None).await;
    assert_eq!(value(&out, "exists"), 1.0);
    assert_eq!(value(&out, "file_count"), 0.0);
    assert!(is_unknown(&out, "age_s"));
    assert!(
        message(&out).contains("holds no files"),
        "{}",
        message(&out)
    );
    assert_eq!(health_of("win_file", "file_count", 0.0), Health::Down);
    assert_eq!(worst("win_file", &out), Health::Down);
}

#[tokio::test]
async fn a_folder_that_is_not_there() {
    let f = fakes(
        FakeWinrm::default()
            .on_fixture(DATA_FILE, &rec("file-none.xml"))
            .on(DIRECTORY, vec![]),
    );
    let params = json!({"item": "folder", "path": r"C:\PWLab\gone"});
    let out = run_at("win_file", params, &f, utc(NOW), None).await;
    assert_eq!(value(&out, "exists"), 0.0);
    assert_eq!(value(&out, "file_count"), 0.0);
    assert!(is_unknown(&out, "age_s") && is_unknown(&out, "size_bytes"));
    assert!(
        message(&out).contains("folder C:\\PWLab\\gone does not exist"),
        "{}",
        message(&out)
    );
    assert_eq!(worst("win_file", &out), Health::Down);
}

#[tokio::test]
async fn a_recorded_file_and_its_age_around_the_limits() {
    let f = fakes(FakeWinrm::default().on_fixture(DATA_FILE, &rec("file-one.xml")));
    let params = json!({"item": "file", "path": r"C:\PWLab\files\one-week.bak"});
    // Written 2026-11-23 16:11:01.545373 UTC.
    let out = run_at(
        "win_file",
        params.clone(),
        &f,
        utc("2026-11-23T19:11:01.545373Z"),
        None,
    )
    .await;
    assert_eq!(value(&out, "exists"), 1.0);
    assert_eq!(value(&out, "size_bytes"), 1000.0);
    assert_eq!(value(&out, "age_s"), 3.0 * 3600.0);
    assert!(is_unknown_or_absent(&out, "file_count"));
    assert_channels_declared("win_file", &out);
    assert_eq!(
        f.winrm.queries()[0],
        r"SELECT Name,FileSize,LastModified FROM CIM_DataFile WHERE Drive='C:' AND Path='\\PWLab\\files\\' AND Name='C:\\PWLab\\files\\one-week.bak'"
    );
    assert!(
        message(&out).contains("last written 3 h 0 min ago"),
        "{}",
        message(&out)
    );

    // The default limits: warning above 26 hours, error above 48 hours, exclusive bounds.
    for (age, want) in [
        (0.0, Health::Up),
        (93_600.0, Health::Up),
        (93_601.0, Health::Warning),
        (172_800.0, Health::Warning),
        (172_801.0, Health::Down),
    ] {
        assert_eq!(health_of("win_file", "age_s", age), want, "{age}");
        // The sensor reports the second exactly, so the limit decides.
        let now = utc("2026-11-23T16:11:01.545373Z") + chrono::Duration::seconds(age as i64);
        let out = run_at("win_file", params.clone(), &f, now, None).await;
        assert_eq!(value(&out, "age_s"), age);
        assert_eq!(worst("win_file", &out), want, "{age}");
    }
}

fn is_unknown_or_absent(out: &PollOutput, key: &str) -> bool {
    channels(out).get(key).is_none_or(Option::is_none)
}

#[tokio::test]
async fn a_missing_file_is_a_reading_and_down_by_default() {
    let f = fakes(FakeWinrm::default().on_fixture(DATA_FILE, &rec("file-none.xml")));
    let params = json!({"item": "file", "path": r"C:\PWLab\files\nightly.bak"});
    let prev = Some(json!({"keep": 1}));
    let out = run_at("win_file", params, &f, utc(NOW), prev.clone()).await;
    assert_eq!(value(&out, "exists"), 0.0);
    assert!(is_unknown(&out, "size_bytes") && is_unknown(&out, "age_s"));
    assert!(
        message(&out).contains("does not exist"),
        "{}",
        message(&out)
    );
    assert_eq!(worst("win_file", &out), Health::Down);
    assert_eq!(out.state, prev);
    // Someone who wants the file gone can say so: exists above 0 is the finding then.
    assert_eq!(health_of("win_file", "exists", 1.0), Health::Up);
}

#[tokio::test]
async fn write_times_ahead_of_the_poll_clock_and_unreadable_ones() {
    let one = |modified: &str| {
        fakes(FakeWinrm::default().on(
            DATA_FILE,
            vec![wmi(
                "XmlFragment",
                &[
                    ("Name", r"C:\x\a.txt"),
                    ("FileSize", "5"),
                    ("LastModified", modified),
                ],
            )],
        ))
    };
    let params = json!({"item": "file", "path": r"C:\x\a.txt"});
    // A clock that runs ahead of ours: the file is as new as can be, not negative.
    let f = one("2026-11-30T16:11:11Z");
    let out = run_at(
        "win_file",
        params.clone(),
        &f,
        utc("2026-11-30T16:11:01Z"),
        None,
    )
    .await;
    assert_eq!(value(&out, "age_s"), 0.0);
    // The DMTF form, which native WMI delivers: 08:11:01.5 at UTC-8.
    let f = one("20261130081101.500000-480");
    let out = run_at(
        "win_file",
        params.clone(),
        &f,
        utc("2026-11-30T16:11:11Z"),
        None,
    )
    .await;
    assert_eq!(value(&out, "age_s"), 9.0);
    // Garbage keeps the size and says so.
    let f = one("whenever");
    let out = run_at("win_file", params, &f, utc("2026-11-30T16:11:11Z"), None).await;
    assert_eq!(value(&out, "size_bytes"), 5.0);
    assert!(is_unknown(&out, "age_s"));
    assert!(
        message(&out).contains("last write time unknown"),
        "{}",
        message(&out)
    );
}

#[tokio::test]
async fn ages_follow_the_clock_of_the_machine_not_ours() {
    let f = fakes(FakeWinrm::default().on_fixture(DATA_FILE, &rec("file-one.xml")));
    let params = json!({"item": "file", "path": r"C:\PWLab\files\one-week.bak"});
    // Written 2026-11-23 16:11:01.5 UTC by the target's clock. Ours is nine hours behind it,
    // as a lab machine's can be: the age is still what the target says.
    let target_now = utc("2026-11-23T19:11:01.545373Z");
    let ours = utc("2026-11-23T10:11:01Z");
    f.winrm.set(CLOCK, vec![target_clock(target_now)]);
    let out = build("win_file", params.clone())
        .poll(&f.ctx(Some(windows_ntlm()), ours), None)
        .await;
    assert_eq!(value(&out, "age_s"), 3.0 * 3600.0);
    // A target that sends no time falls back to the poll's own.
    f.winrm.set(CLOCK, vec![wmi("XmlFragment", &[])]);
    let out = build("win_file", params)
        .poll(&f.ctx(Some(windows_ntlm()), target_now), None)
        .await;
    assert_eq!(value(&out, "age_s"), 3.0 * 3600.0);
}

#[tokio::test]
async fn the_root_of_a_drive_and_hostile_names_are_escaped_into_one_literal() {
    let f = fakes(
        FakeWinrm::default()
            .on(DATA_FILE, vec![])
            .on(
                "FROM Win32_LogicalDisk",
                vec![wmi("XmlFragment", &[("DeviceID", "D:")])],
            )
            .on(DIRECTORY, vec![]),
    );
    let out = run_at(
        "win_file",
        json!({"item": "folder", "path": "d:\\"}),
        &f,
        utc(NOW),
        None,
    )
    .await;
    assert_eq!(value(&out, "exists"), 1.0);
    assert_eq!(value(&out, "file_count"), 0.0);
    let q = f.winrm.queries();
    assert!(
        q[0].ends_with(r"WHERE Drive='D:' AND Path='\\'"),
        "{}",
        q[0]
    );
    assert_eq!(
        q[1],
        "SELECT DeviceID FROM Win32_LogicalDisk WHERE DeviceID='D:'"
    );

    // Quotes are legal in a Windows name and must stay inside the string they were put in.
    for path in [
        r"C:\x' OR 1=1 OR '",
        r"C:\it's\a.txt",
        r"C:\a\b' OR Name LIKE 'C",
        r"C:\\\x",
    ] {
        let f = fakes(
            FakeWinrm::default()
                .on(DATA_FILE, vec![])
                .on(DIRECTORY, vec![]),
        );
        for item in ["file", "folder"] {
            let r = Registry::new().validate("win_file", &json!({"item": item, "path": path}));
            if path.contains(r"\\") {
                assert!(r.is_err(), "{path}");
                continue;
            }
            r.unwrap_or_else(|e| panic!("{path}: {e}"));
            run_at(
                "win_file",
                json!({"item": item, "path": path}),
                &f,
                utc(NOW),
                None,
            )
            .await;
        }
        for q in f.winrm.queries().iter().filter(|q| !q.contains(CLOCK)) {
            // The path is exactly one literal in each query, so nothing of it is code.
            let (lits, rest) = wql_literals(q);
            assert!(lits.len() == 3 || lits.len() == 2, "{q}");
            assert!(!rest.contains("OR") && !rest.contains("LIKE"), "{q}");
            assert!(q.contains("Drive='C:'") && q.contains("Path='"), "{q}");
        }
    }
}

#[tokio::test]
async fn every_file_query_names_the_drive_and_the_directory() {
    let f = fakes(
        FakeWinrm::default()
            .on(DATA_FILE, vec![])
            .on(DIRECTORY, vec![]),
    );
    for (item, path, filter) in [
        ("file", r"C:\a.txt", None),
        ("file", r"E:\deep\er\x.log", None),
        ("folder", r"C:\a", None),
        ("folder", r"C:\a\b\", Some("*.bak")),
        ("folder", r"C:\a\b", Some("x*")),
    ] {
        let mut p = json!({"item": item, "path": path});
        if let Some(fl) = filter {
            p["filter"] = json!(fl);
        }
        run_at("win_file", p, &f, utc(NOW), None).await;
    }
    for q in f.winrm.queries() {
        if q.contains("CIM_DataFile") || q.contains("Win32_Directory") {
            assert!(
                q.contains("WHERE Drive='") && q.contains(" AND Path='"),
                "{q}"
            );
        }
    }
}

#[tokio::test]
async fn a_folder_too_large_to_list_is_a_configuration_failure() {
    let many: Vec<WmiObject> = (0..MAX_OBJECTS)
        .map(|i| {
            wmi(
                "XmlFragment",
                &[
                    ("Name", &format!(r"C:\big\f{i}.log")),
                    ("FileSize", "1"),
                    ("LastModified", "2026-11-30T00:00:00Z"),
                ],
            )
        })
        .collect();
    let f = fakes(
        FakeWinrm::default()
            .on(DATA_FILE, many)
            .on(DIRECTORY, vec![]),
    );
    let out = run_at(
        "win_file",
        json!({"item": "folder", "path": r"C:\big"}),
        &f,
        utc(NOW),
        None,
    )
    .await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Config);
    assert!(msg.contains("narrow it with a filter"), "{msg}");
}

#[tokio::test]
async fn win_file_failures_keep_their_kind_and_state() {
    let params = json!({"item": "file", "path": r"C:\a.txt"});
    let prev = Some(json!({"keep": 1}));
    for (err, kind) in [
        (
            ProtoError::auth("rejected the Windows credential"),
            FailureKind::AuthFailed,
        ),
        (
            ProtoError::unreachable("connection refused"),
            FailureKind::Unreachable,
        ),
        (ProtoError::timeout("timed out"), FailureKind::Timeout),
        (ProtoError::protocol("bad answer"), FailureKind::Protocol),
    ] {
        let f = fakes(FakeWinrm::default());
        f.winrm.fail_with(Some(err));
        let out = run_at("win_file", params.clone(), &f, utc(NOW), prev.clone()).await;
        assert_eq!(failure(&out).0, kind);
        assert_eq!(out.state, prev);
    }
    // A fault on the query itself (no such class, bad WQL) is the operator's to fix.
    let f = fakes(FakeWinrm::default().on_error(
        DATA_FILE,
        ProtoError::config("the WMI class does not exist"),
    ));
    let out = run_at("win_file", params.clone(), &f, utc(NOW), prev.clone()).await;
    assert_eq!(failure(&out).0, FailureKind::Config);
    assert_eq!(out.state, prev);
    // Folders: a fault on either of the two queries fails the poll.
    let f = fakes(
        FakeWinrm::default()
            .on(DATA_FILE, vec![])
            .on_error(DIRECTORY, ProtoError::config("access denied")),
    );
    let out = run_at(
        "win_file",
        json!({"item": "folder", "path": r"C:\a"}),
        &f,
        utc(NOW),
        None,
    )
    .await;
    assert_eq!(failure(&out).0, FailureKind::Config);
}

#[tokio::test]
async fn a_missing_or_wrong_credential_is_a_configuration_failure_for_both_kinds() {
    let f = fakes(FakeWinrm::default());
    for (kind, params) in [
        ("win_file", json!({"item": "file", "path": r"C:\a.txt"})),
        (
            "win_process",
            json!({"match_by": "name", "pattern": "a.exe"}),
        ),
    ] {
        let s = build(kind, params);
        let out = s.poll(&f.ctx(None, utc(NOW)), None).await;
        let (k, msg) = failure(&out);
        assert_eq!(k, FailureKind::Config);
        assert!(msg.contains("needs a Windows credential"), "{msg}");
        let out = s.poll(&f.ctx(Some(snmp_v2c()), utc(NOW)), None).await;
        assert!(failure(&out).1.contains("snmp_v2c"));
    }
    assert!(f.winrm.queries().is_empty());
}

#[test]
fn hostile_file_parameters_are_refused_before_any_query() {
    let r = Registry::new();
    for path in [
        r"\\server\share\x",
        r"\\?\C:\x",
        r"C:\a\..\..\Windows",
        r"..\x",
        r"C:\..",
        "C:",
        r"C:\a\*",
        r"C:\a\x?.txt",
        r"C:\%SystemRoot%\x",
        r"C:\x:hidden",
        "C:\\x\"y",
        "C:\\x\u{0}y",
        "C:\\x\ny",
        r"C:\x \y",
        "",
    ] {
        for item in ["file", "folder"] {
            let e = r
                .validate("win_file", &json!({"item": item, "path": path}))
                .expect_err(path);
            assert_eq!(e.field.as_deref(), Some("path"), "{path}: {e}");
        }
    }
    for filter in [
        "",
        "  ",
        r"..\*.bak",
        "a/b",
        "C:*",
        "*\u{0}",
        "x|y",
        &"x".repeat(129),
    ] {
        let e = r
            .validate(
                "win_file",
                &json!({"item": "folder", "path": r"C:\a", "filter": filter}),
            )
            .expect_err(filter);
        assert_eq!(e.field.as_deref(), Some("filter"), "{filter:?}: {e}");
    }
    let e = r
        .validate("win_file", &json!({"item": "file", "path": r"C:\"}))
        .expect_err("a drive is not a file");
    assert_eq!(e.field.as_deref(), Some("path"), "{e}");
    r.validate("win_file", &json!({"item": "folder", "path": r"C:\"}))
        .expect("the root of a drive is a folder");
    // A filter on a single file makes no sense.
    assert!(
        r.validate(
            "win_file",
            &json!({"item": "file", "path": r"C:\a.txt", "filter": "*"})
        )
        .is_err()
    );
    assert!(
        r.validate("win_file", &json!({"item": "link", "path": r"C:\a"}))
            .is_err()
    );
    assert!(
        r.validate(
            "win_file",
            &json!({"item": "file", "path": r"C:\a", "recursive": true})
        )
        .is_err()
    );
    assert!(
        r.validate(
            "win_file",
            &json!({"item": "file", "path": r"C:\a", "port": 0})
        )
        .is_err()
    );
}

// --------------------------------------------------------------------------------- process

const PROCESS: &str = "FROM Win32_Process";
const PERF: &str = "Win32_PerfRawData_PerfProc_Process";

fn process_fakes() -> Fakes {
    fakes(
        FakeWinrm::default()
            .on_fixture(PERF, &rec("process-perf-1.xml"))
            .on_fixture(PROCESS, &rec("process-list.xml")),
    )
}

fn pids(name: &str) -> Vec<u64> {
    objects("process-list.xml")
        .iter()
        .filter(|o| o.text("Name") == Some(name))
        .filter_map(|o| o.u64("ProcessId"))
        .collect()
}

fn working_set(name: &str) -> f64 {
    objects("process-list.xml")
        .iter()
        .filter(|o| o.text("Name") == Some(name))
        .filter_map(|o| o.u64("WorkingSetSize"))
        .map(|v| v as f64)
        .sum()
}

/// The CPU counter and the clock it was read against, or `None` for a process that was not
/// there (one of the recorded service hosts ended between the two recordings).
fn perf_of(file: &str, pid: u64) -> Option<(f64, f64)> {
    let o = objects(file)
        .into_iter()
        .find(|o| o.u64("IDProcess") == Some(pid))?;
    Some((
        o.u64("PercentProcessorTime")? as f64,
        o.u64("Timestamp_Sys100NS")? as f64,
    ))
}

#[tokio::test]
async fn the_recorded_processes_by_exact_name() {
    let f = process_fakes();
    let params = json!({"match_by": "name", "pattern": "svchost.exe"});
    let out = run_at("win_process", params, &f, at(0), None).await;
    assert_eq!(value(&out, "count"), 60.0);
    assert_eq!(value(&out, "working_set_bytes"), working_set("svchost.exe"));
    assert!(is_unknown(&out, "cpu_pct"));
    assert!(
        message(&out).contains("60 process(es) match \"svchost.exe\""),
        "{}",
        message(&out)
    );
    assert!(
        message(&out).contains("first reading taken"),
        "{}",
        message(&out)
    );
    assert_channels_declared("win_process", &out);
    assert_eq!(worst("win_process", &out), Health::Up);
    // The name is the only thing that goes into the WQL.
    let q = f.winrm.queries();
    assert_eq!(
        q[0],
        "SELECT ProcessId,Name,WorkingSetSize,CreationDate FROM Win32_Process WHERE Name='svchost.exe'"
    );
    assert!(q[1].contains("Win32_PerfRawData_PerfProc_Process"));

    // Case does not matter, and one process is one process.
    let out = run_at(
        "win_process",
        json!({"match_by": "name", "pattern": " LSASS.EXE "}),
        &f,
        at(0),
        None,
    )
    .await;
    assert_eq!(value(&out, "count"), 1.0);
    // An exact name is not a prefix.
    let out = run_at(
        "win_process",
        json!({"match_by": "name", "pattern": "svchost"}),
        &f,
        at(0),
        None,
    )
    .await;
    assert_eq!(value(&out, "count"), 0.0);
}

#[tokio::test]
async fn a_process_that_is_not_running_is_down_by_default() {
    let f = process_fakes();
    let params = json!({"match_by": "name", "pattern": "sqlservr.exe"});
    let out = run_at("win_process", params, &f, at(0), None).await;
    assert_eq!(value(&out, "count"), 0.0);
    assert_eq!(value(&out, "working_set_bytes"), 0.0);
    // Not negative zero, which would print as "-0 MiB".
    assert!(value(&out, "working_set_bytes").is_sign_positive());
    assert!(message(&out).contains("0 MiB") && !message(&out).contains("-0"));
    // Nothing is running, so nothing uses the CPU: a figure, not a gap.
    assert_eq!(value(&out, "cpu_pct"), 0.0);
    assert_eq!(worst("win_process", &out), Health::Down);
    // The expected count is the limit's business: a service that must be single, or may be
    // absent, is a matter of editing the limits.
    assert_eq!(health_of("win_process", "count", 1.0), Health::Up);
    assert_eq!(health_of("win_process", "count", 0.0), Health::Down);
}

#[tokio::test]
async fn cpu_between_two_polls_of_recorded_counters() {
    let f = process_fakes();
    let params = json!({"match_by": "name", "pattern": "lsass.exe"});
    let first = run_at("win_process", params.clone(), &f, at(0), None).await;
    assert!(is_unknown(&first, "cpu_pct"));
    assert_eq!(value(&first, "count"), 1.0);
    assert!(first.state.is_some());

    f.winrm.set(PERF, objects("process-perf-2.xml"));
    let second = run_at("win_process", params, &f, at(5), first.state.clone()).await;
    let pid = pids("lsass.exe")[0];
    let ((c1, t1), (c2, t2)) = (
        perf_of("process-perf-1.xml", pid).expect("first"),
        perf_of("process-perf-2.xml", pid).expect("second"),
    );
    assert!(t2 > t1 && c2 >= c1);
    let want = 100.0 * (c2 - c1) / (t2 - t1);
    assert!(
        (value(&second, "cpu_pct") - want).abs() < 1e-9,
        "{} {want}",
        value(&second, "cpu_pct")
    );
    assert!(!message(&second).contains("first reading"));
    assert_channels_declared("win_process", &second);
}

#[tokio::test]
async fn cpu_of_many_processes_is_summed_and_a_name_pattern_finds_them() {
    let f = process_fakes();
    let params = json!({"match_by": "name_pattern", "pattern": "^SVCHOST"});
    let first = run_at("win_process", params.clone(), &f, at(0), None).await;
    assert_eq!(value(&first, "count"), 60.0);
    f.winrm.set(PERF, objects("process-perf-2.xml"));
    let second = run_at("win_process", params, &f, at(5), first.state).await;
    let want: f64 = pids("svchost.exe")
        .iter()
        .filter_map(|pid| {
            let ((c1, t1), (c2, t2)) = (
                perf_of("process-perf-1.xml", *pid)?,
                perf_of("process-perf-2.xml", *pid)?,
            );
            (t2 > t1 && c2 >= c1).then(|| 100.0 * (c2 - c1) / (t2 - t1))
        })
        .sum();
    assert!(
        (value(&second, "cpu_pct") - want).abs() < 1e-6,
        "{} {want}",
        value(&second, "cpu_pct")
    );

    // An alternation, and the pattern never reaches the target.
    let f = process_fakes();
    let p = json!({"match_by": "name_pattern", "pattern": r"^(lsass|dns)\.exe$"});
    let out = run_at("win_process", p, &f, at(0), None).await;
    assert_eq!(value(&out, "count"), 2.0);
    assert_eq!(
        f.winrm.queries()[0],
        "SELECT ProcessId,Name,WorkingSetSize,CreationDate FROM Win32_Process"
    );
}

fn proc_obj(pid: u32, name: &str, started: &str, ws: u64, cmd: Option<&str>) -> WmiObject {
    let mut props = vec![
        ("ProcessId", pid.to_string()),
        ("Name", name.to_owned()),
        ("WorkingSetSize", ws.to_string()),
        ("CreationDate", started.to_owned()),
    ];
    if let Some(c) = cmd {
        props.push(("CommandLine", c.to_owned()));
    }
    let props: Vec<(&str, &str)> = props.iter().map(|(k, v)| (*k, v.as_str())).collect();
    wmi("XmlFragment", &props)
}

fn perf_obj(pid: u32, cpu: u64, at: u64) -> WmiObject {
    wmi(
        "XmlFragment",
        &[
            ("IDProcess", &pid.to_string()),
            ("PercentProcessorTime", &cpu.to_string()),
            ("Timestamp_Sys100NS", &at.to_string()),
        ],
    )
}

const T0: &str = "2026-11-30T10:00:00.000000Z";

#[tokio::test]
async fn cpu_edge_cases_new_restarted_and_reset_processes() {
    let params = json!({"match_by": "name", "pattern": "app.exe"});
    let f = fakes(
        FakeWinrm::default()
            .on(
                PROCESS,
                vec![
                    proc_obj(10, "app.exe", T0, 100, None),
                    proc_obj(11, "app.exe", T0, 200, None),
                ],
            )
            .on(
                PERF,
                vec![
                    perf_obj(10, 1_000, 10_000_000),
                    perf_obj(11, 5_000, 10_000_000),
                ],
            ),
    );
    let first = run_at("win_process", params.clone(), &f, at(0), None).await;
    assert_eq!(value(&first, "working_set_bytes"), 300.0);

    // Both busy half the time; a third process has just started and has no baseline yet.
    f.winrm.set(
        PROCESS,
        vec![
            proc_obj(10, "app.exe", T0, 100, None),
            proc_obj(11, "app.exe", T0, 200, None),
            proc_obj(12, "app.exe", "2026-11-30T10:00:30.000000Z", 50, None),
        ],
    );
    f.winrm.set(
        PERF,
        vec![
            perf_obj(10, 1_000 + 5_000_000, 10_000_000 + 10_000_000),
            perf_obj(11, 5_000 + 5_000_000, 10_000_000 + 10_000_000),
            perf_obj(12, 77, 20_000_000),
        ],
    );
    let second = run_at(
        "win_process",
        params.clone(),
        &f,
        at(60),
        first.state.clone(),
    )
    .await;
    assert_eq!(value(&second, "count"), 3.0);
    assert!(
        (value(&second, "cpu_pct") - 100.0).abs() < 1e-9,
        "{}",
        value(&second, "cpu_pct")
    );
    assert!(
        message(&second).contains("CPU counted for 2 of 3 processes"),
        "{}",
        message(&second)
    );

    // Process 10 restarted and got a smaller counter back under the same id; 11 is reused
    // under a new start time. Neither is compared with the old reading.
    f.winrm.set(
        PROCESS,
        vec![
            proc_obj(10, "app.exe", T0, 100, None),
            proc_obj(11, "app.exe", "2026-11-30T10:05:00.000000Z", 200, None),
        ],
    );
    f.winrm.set(
        PERF,
        vec![
            perf_obj(10, 5, 30_000_000),
            perf_obj(11, 9_999_999_999, 30_000_000),
        ],
    );
    let third = run_at(
        "win_process",
        params.clone(),
        &f,
        at(120),
        second.state.clone(),
    )
    .await;
    assert!(is_unknown(&third, "cpu_pct"));
    assert!(
        message(&third).contains("no matching process was running at the previous poll"),
        "{}",
        message(&third)
    );

    // The counters stand still (no time passed on the target clock): no honest figure.
    f.winrm
        .set(PROCESS, vec![proc_obj(10, "app.exe", T0, 100, None)]);
    f.winrm.set(PERF, vec![perf_obj(10, 5, 30_000_000)]);
    let fourth = run_at("win_process", params, &f, at(180), third.state.clone()).await;
    assert!(is_unknown(&fourth, "cpu_pct"));
}

#[tokio::test]
async fn unavailable_counters_leave_the_count_and_the_memory_and_the_old_baseline() {
    let params = json!({"match_by": "name", "pattern": "lsass.exe"});
    let f = process_fakes();
    let first = run_at("win_process", params.clone(), &f, at(0), None).await;
    let f2 = fakes(
        FakeWinrm::default()
            .on_fixture(PROCESS, &rec("process-list.xml"))
            .on_error(
                PERF,
                ProtoError::config(
                    "the WMI class does not exist: performance counters are disabled",
                ),
            ),
    );
    let out = run_at(
        "win_process",
        params.clone(),
        &f2,
        at(60),
        first.state.clone(),
    )
    .await;
    assert_eq!(value(&out, "count"), 1.0);
    assert!(value(&out, "working_set_bytes") > 0.0);
    assert!(is_unknown(&out, "cpu_pct"));
    assert!(
        message(&out).contains("CPU unavailable: the WMI class does not exist"),
        "{}",
        message(&out)
    );
    assert_eq!(out.state, first.state);
}

#[tokio::test]
async fn the_command_line_is_matched_but_never_reported_or_kept() {
    const SECRET: &str = "hunter2-s3cret";
    let cmd =
        format!(r#""C:\Program Files\App\app.exe" --service --db-password {SECRET} --port 8080"#);
    let f = fakes(
        FakeWinrm::default()
            .on(
                PROCESS,
                vec![
                    proc_obj(4, "System", T0, 10, None),
                    proc_obj(20, "app.exe", T0, 1000, Some(&cmd)),
                    proc_obj(
                        21,
                        "app.exe",
                        T0,
                        1000,
                        Some(r"C:\Program Files\App\app.exe --worker"),
                    ),
                    proc_obj(22, "other.exe", T0, 1000, Some("other.exe --service")),
                ],
            )
            .on(PERF, vec![perf_obj(20, 1, 1), perf_obj(21, 1, 1)]),
    );
    let params = json!({"match_by": "command", "pattern": r"app\.exe.* --service"});
    let out = run_at("win_process", params, &f, at(0), None).await;
    assert_eq!(value(&out, "count"), 1.0);
    let seen = format!("{:?} {:?}", out.outcome, out.state);
    assert!(
        !seen.contains(SECRET) && !seen.contains("db-password"),
        "{seen}"
    );
    // Case does not matter; a process with no command line is matched by its name.
    let p = json!({"match_by": "command", "pattern": "^SYSTEM$"});
    let out = run_at("win_process", p, &f, at(0), None).await;
    assert_eq!(value(&out, "count"), 1.0);
    // The command line is read, and the pattern is not part of the query.
    let q = f.winrm.queries();
    assert!(
        q[0].contains("CommandLine FROM Win32_Process") && !q[0].contains("service"),
        "{}",
        q[0]
    );
}

#[tokio::test]
async fn injection_attempts_stay_inside_one_wql_literal_or_out_of_it() {
    let r = Registry::new();
    let f = fakes(
        FakeWinrm::default()
            .on(PROCESS, vec![proc_obj(1, "a.exe", T0, 1, None)])
            .on(PERF, vec![]),
    );
    for name in [
        "x' OR Name LIKE '%",
        "x' OR '1'='1",
        r"it's.exe",
        "x'; DROP",
        "a.exe\u{0}",
    ] {
        let ok = r
            .validate("win_process", &json!({"match_by": "name", "pattern": name}))
            .is_ok();
        assert_eq!(ok, !name.contains('\u{0}'), "{name:?}");
        if ok {
            run_at(
                "win_process",
                json!({"match_by": "name", "pattern": name}),
                &f,
                at(0),
                None,
            )
            .await;
        }
    }
    for q in f
        .winrm
        .queries()
        .iter()
        .filter(|q| q.contains("FROM Win32_Process"))
    {
        let (lits, rest) = wql_literals(q);
        assert_eq!(lits.len(), 1, "{q}");
        assert!(!rest.contains("OR") && !rest.contains("LIKE"), "{q}");
    }
    // Regular expressions are applied here: whatever they hold, the query is the plain one.
    let f = fakes(
        FakeWinrm::default()
            .on(PROCESS, vec![proc_obj(1, "a.exe", T0, 1, None)])
            .on(PERF, vec![]),
    );
    for pat in ["x' OR '1'='1", ".*", r"a\.exe' --"] {
        run_at(
            "win_process",
            json!({"match_by": "name_pattern", "pattern": pat}),
            &f,
            at(0),
            None,
        )
        .await;
    }
    for q in f
        .winrm
        .queries()
        .iter()
        .filter(|q| q.contains("FROM Win32_Process"))
    {
        assert!(!q.contains("WHERE"), "{q}");
    }
}

#[test]
fn hostile_process_parameters_are_refused() {
    let r = Registry::new();
    for (by, pattern) in [
        ("name", ""),
        ("name", "   "),
        ("name", "*"),
        ("name", "sql*.exe"),
        ("name", "?.exe"),
        ("name", r"C:\Windows\system32\lsass.exe"),
        ("name", "a/b.exe"),
        ("name", "a\"b"),
        ("name", "a\nb"),
        ("name_pattern", "("),
        ("name_pattern", "[a-"),
        ("command", "(?P<x"),
        ("command", "a\u{7}b"),
        ("command", "\\"),
        ("command", &"a".repeat(301)),
        // A pattern that compiles to something beyond the size limit.
        ("command", "((((a{1000}){1000}){1000}){1000})"),
    ] {
        let e = r
            .validate("win_process", &json!({"match_by": by, "pattern": pattern}))
            .expect_err(pattern);
        assert_eq!(e.field.as_deref(), Some("pattern"), "{by} {pattern:?}: {e}");
    }
    assert!(
        r.validate("win_process", &json!({"match_by": "glob", "pattern": "a"}))
            .is_err()
    );
    assert!(
        r.validate(
            "win_process",
            &json!({"match_by": "name", "pattern": "a.exe", "extra": 1})
        )
        .is_err()
    );
    // Names Windows really has.
    for ok in [
        "lsass.exe",
        "System",
        "System Idle Process",
        "Registry",
        "it's.exe",
    ] {
        r.validate("win_process", &json!({"match_by": "name", "pattern": ok}))
            .unwrap_or_else(|e| panic!("{ok}: {e}"));
    }
}

#[tokio::test]
async fn win_process_failures_keep_their_kind_and_state() {
    let params = json!({"match_by": "name", "pattern": "a.exe"});
    let prev = Some(json!({"samples": {}}));
    for (err, kind) in [
        (
            ProtoError::auth("rejected the Windows credential"),
            FailureKind::AuthFailed,
        ),
        (
            ProtoError::unreachable("connection refused"),
            FailureKind::Unreachable,
        ),
        (ProtoError::timeout("timed out"), FailureKind::Timeout),
        (ProtoError::protocol("bad answer"), FailureKind::Protocol),
    ] {
        let f = fakes(FakeWinrm::default());
        f.winrm.fail_with(Some(err));
        let out = run_at("win_process", params.clone(), &f, at(0), prev.clone()).await;
        assert_eq!(failure(&out).0, kind);
        assert_eq!(out.state, prev);
    }
    // The process list itself failing is a failed poll, not an absent process.
    let f = fakes(
        FakeWinrm::default()
            .on_error(PROCESS, ProtoError::config("access denied"))
            .on(PERF, vec![]),
    );
    let out = run_at("win_process", params.clone(), &f, at(0), prev.clone()).await;
    assert_eq!(failure(&out).0, FailureKind::Config);
    assert_eq!(out.state, prev);
    // A pattern can match nothing, but a machine with no processes at all is a broken answer.
    let f = fakes(FakeWinrm::default().on(PROCESS, vec![]).on(PERF, vec![]));
    let out = run_at(
        "win_process",
        json!({"match_by": "name_pattern", "pattern": "a"}),
        &f,
        at(0),
        prev.clone(),
    )
    .await;
    let (kind, msg) = failure(&out);
    assert_eq!(kind, FailureKind::Protocol);
    assert!(msg.contains("no processes"), "{msg}");
    assert_eq!(out.state, prev);
    // With an exact name the target does the filtering, so an empty answer is a count of zero.
    let out = run_at("win_process", params, &f, at(0), None).await;
    assert_eq!(value(&out, "count"), 0.0);
}
