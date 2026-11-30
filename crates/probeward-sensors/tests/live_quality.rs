//! Ping jitter and loss, traceroute, the TCP port range and the QoS sensors against a target
//! whose network is impaired on purpose.
//!
//! Set the variables below to run them; without them each test prints one line saying so and
//! returns. The addresses of a test lab never go into the repository. Nothing here changes the
//! target: every request is an echo, a connection or a packet to a responder.
//!
//! The target is a machine with one address per impairment, the impairment applied to what it
//! sends back (Linux `tc netem` on its network interface, one class per source address):
//!
//! | Variable | Address that sends back with |
//! | :--- | :--- |
//! | `PROBEWARD_TEST_NETEM_CLEAN` | no impairment |
//! | `PROBEWARD_TEST_NETEM_DELAY50` | a delay of 50 ms |
//! | `PROBEWARD_TEST_NETEM_DELAY100J` | a delay of 100 ms with a jitter setting of 20 ms |
//! | `PROBEWARD_TEST_NETEM_LOSS5` | 5 % of packets lost |
//! | `PROBEWARD_TEST_NETEM_DELAY80J_LOSS2` | 80 ms, plus or minus 10 ms, and 2 % lost |
//! | `PROBEWARD_TEST_NETEM_BLACKHOLE` | everything dropped |
//!
//! The QoS tests need responders on those addresses: a plain UDP echo on
//! `PROBEWARD_TEST_NETEM_ECHO_PORT` and a Probeward reflector (or anything that speaks its
//! packet format, see `docs/sensors/qos.md`) on `PROBEWARD_TEST_NETEM_REFLECTOR_PORT`.
//! The TCP test needs `PROBEWARD_TEST_NETEM_OPEN_PORT`, a port that is open on the clean address,
//! with the four ports around it closed.
//!
//! Traceroute across several hops needs `PROBEWARD_TEST_TRACE_FAR`, an address a few routers away.
//!
//! The tolerances are chosen so that a correct sensor passes every run, on a lab network that
//! other work shares and that adds a few milliseconds of noise now and then: a sample of a few
//! hundred packets at 5 % loss varies by a few packets. The jitter that comes out depends on how
//! the impairment spreads its delays: evenly over plus or minus `j` it is `2j / 3` on average, as
//! a normal spread with a standard deviation of `j` it is about `1.13 j`. The lab's 100 ms
//! target measures as the second (a standard deviation of 20 ms, jitter near 23 ms) and its
//! 80 ms target as the first (jitter near 6.7 ms), so the window for the first is wide enough
//! for either.

mod common;

use chrono::Utc;
use common::*;
use probeward_model::{Health, PollOutcome, PollTarget};
use probeward_sensors::{Clients, PollContext, PollOutput};
use serde_json::{Value, json};
use std::net::IpAddr;
use std::time::Duration;

/// One test at a time. They share one target and one network, and a flood from one test would
/// show up as jitter in another that measures a clean path.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn vars<const N: usize>(test: &str, names: [&str; N]) -> Option<[String; N]> {
    let got = names.map(var);
    if got.iter().any(Option::is_none) {
        println!("{test}: {} not set, live test not run", names.join(", "));
        return None;
    }
    Some(got.map(|v| v.unwrap_or_default()))
}

fn ctx(host: &str, timeout: Duration) -> PollContext {
    PollContext {
        target: PollTarget {
            address: host
                .parse::<IpAddr>()
                .expect("the host variable is an address"),
            hostname: None,
        },
        credential: None,
        timeout,
        now: Utc::now(),
        clients: Clients::system(),
    }
}

async fn poll(kind: &str, params: Value, host: &str, timeout: Duration) -> PollOutput {
    build(kind, params).poll(&ctx(host, timeout), None).await
}

/// Poll `n` times in a row and give the mean of one channel and the sum of another.
async fn ping_many(host: &str, n: usize, params: Value) -> (f64, f64, f64) {
    let (mut jitter, mut rtt, mut lost, mut sent) = (0.0, 0.0, 0.0, 0.0);
    let count = params["count"].as_f64().unwrap_or(4.0);
    for _ in 0..n {
        let out = poll("ping", params.clone(), host, Duration::from_secs(10)).await;
        jitter += value(&out, "jitter_ms");
        rtt += value(&out, "rtt_avg_ms");
        lost += value(&out, "loss_pct") * count / 100.0;
        sent += count;
    }
    (jitter / n as f64, rtt / n as f64, lost * 100.0 / sent)
}

// ------------------------------------------------------------------------------------ ping

#[tokio::test]
async fn ping_jitter_and_loss_follow_the_impairment() {
    let Some([clean, delay50, jitter100, loss5, mixed]) = vars(
        "ping_jitter_and_loss_follow_the_impairment",
        [
            "PROBEWARD_TEST_NETEM_CLEAN",
            "PROBEWARD_TEST_NETEM_DELAY50",
            "PROBEWARD_TEST_NETEM_DELAY100J",
            "PROBEWARD_TEST_NETEM_LOSS5",
            "PROBEWARD_TEST_NETEM_DELAY80J_LOSS2",
        ],
    ) else {
        return;
    };
    let _guard = ONE_AT_A_TIME.lock().await;
    let steady = json!({"count": 20, "spacing_ms": 100});
    let lossy = json!({"count": 20, "spacing_ms": 20});
    let (c, d50, j100, l5, m) = tokio::join!(
        ping_many(&clean, 6, steady.clone()),
        ping_many(&delay50, 6, steady.clone()),
        ping_many(&jitter100, 10, steady.clone()),
        ping_many(&loss5, 20, lossy.clone()),
        ping_many(&mixed, 20, json!({"count": 20, "spacing_ms": 100})),
    );
    println!("clean: jitter {:.2} rtt {:.1} loss {:.1}", c.0, c.1, c.2);
    println!(
        "delay 50: jitter {:.2} rtt {:.1} loss {:.1}",
        d50.0, d50.1, d50.2
    );
    println!(
        "100 +-20: jitter {:.2} rtt {:.1} loss {:.1}",
        j100.0, j100.1, j100.2
    );
    println!(
        "loss 5%: jitter {:.2} rtt {:.1} loss {:.1}",
        l5.0, l5.1, l5.2
    );
    println!(
        "80 +-10, 2%: jitter {:.2} rtt {:.1} loss {:.1}",
        m.0, m.1, m.2
    );

    assert!(c.0 < 8.0 && c.1 < 25.0 && c.2 == 0.0, "clean: {c:?}");
    // A fixed delay has no jitter.
    assert!(
        (d50.1 - 50.0).abs() < 12.0 && d50.0 < 8.0 && d50.2 == 0.0,
        "50 ms: {d50:?}"
    );
    // 100 ms with a jitter setting of 20 ms: round trip about 100, jitter between 13 and 23.
    assert!((j100.1 - 100.0).abs() < 8.0, "100 ms mean: {j100:?}");
    assert!(
        (10.0..=30.0).contains(&j100.0),
        "100 +- 20 ms jitter: {j100:?}"
    );
    // 5 % of 400 packets is 20; six standard deviations either side.
    assert!((1.5..=10.0).contains(&l5.2), "5 % loss: {l5:?}");
    // 80 ms plus or minus 10 ms with 2 % loss: jitter about 20 / 3, loss about 2 % of 400.
    assert!((m.1 - 80.0).abs() < 8.0, "80 ms mean: {m:?}");
    assert!((4.0..=10.0).contains(&m.0), "80 +- 10 ms jitter: {m:?}");
    assert!((0.2..=6.0).contains(&m.2), "2 % loss: {m:?}");
}

#[tokio::test]
async fn ping_to_a_black_hole_fails_with_total_loss() {
    let Some([hole]) = vars(
        "ping_to_a_black_hole_fails_with_total_loss",
        ["PROBEWARD_TEST_NETEM_BLACKHOLE"],
    ) else {
        return;
    };
    let _guard = ONE_AT_A_TIME.lock().await;
    let out = poll(
        "ping",
        json!({"count": 3, "spacing_ms": 50, "reply_timeout_ms": 300}),
        &hole,
        Duration::from_secs(5),
    )
    .await;
    let (kind, m) = failure(&out);
    assert_eq!(kind, probeward_model::FailureKind::Timeout);
    assert!(m.contains("100% packet loss"), "{m}");
}

// ------------------------------------------------------------------------------ traceroute

#[tokio::test]
async fn traceroute_finds_a_neighbour_in_one_hop_and_a_black_hole_not_at_all() {
    let Some([clean, delay50, hole]) = vars(
        "traceroute_finds_a_neighbour_in_one_hop_and_a_black_hole_not_at_all",
        [
            "PROBEWARD_TEST_NETEM_CLEAN",
            "PROBEWARD_TEST_NETEM_DELAY50",
            "PROBEWARD_TEST_NETEM_BLACKHOLE",
        ],
    ) else {
        return;
    };
    let _guard = ONE_AT_A_TIME.lock().await;
    for method in ["icmp", "udp"] {
        let near = poll(
            "traceroute",
            json!({"method": method}),
            &clean,
            Duration::from_secs(10),
        )
        .await;
        assert_eq!(value(&near, "reached"), 1.0, "{method}: {:?}", near.outcome);
        assert_eq!(value(&near, "hop_count"), 1.0, "{method}");
        assert!(value(&near, "rtt_ms") < 25.0, "{method}");

        let slow = poll(
            "traceroute",
            json!({"method": method}),
            &delay50,
            Duration::from_secs(10),
        )
        .await;
        assert_eq!(value(&slow, "reached"), 1.0, "{method}");
        assert!(
            (value(&slow, "rtt_ms") - 50.0).abs() < 10.0,
            "{method}: {:?}",
            slow.outcome
        );

        let lost = poll(
            "traceroute",
            json!({"method": method, "max_silent_hops": 3, "hop_timeout_ms": 300}),
            &hole,
            Duration::from_secs(10),
        )
        .await;
        assert_eq!(value(&lost, "reached"), 0.0, "{method}");
        assert_eq!(value(&lost, "hop_count"), 0.0, "{method}");
        assert_eq!(value(&lost, "silent_hops"), 3.0, "{method}");
        assert_eq!(verdict(&lost), Some(Health::Down), "{method}");
    }
}

#[tokio::test]
async fn traceroute_across_routers_counts_hops_and_sees_a_stable_path() {
    let Some([far]) = vars(
        "traceroute_across_routers_counts_hops_and_sees_a_stable_path",
        ["PROBEWARD_TEST_TRACE_FAR"],
    ) else {
        return;
    };
    let _guard = ONE_AT_A_TIME.lock().await;
    let sensor = build("traceroute", json!({"max_silent_hops": 8}));
    let c = ctx(&far, Duration::from_secs(25));
    let first = sensor.poll(&c, None).await;
    println!("{}", message(&first));
    assert!(value(&first, "hop_count") > 1.0, "{:?}", first.outcome);
    let second = sensor.poll(&c, first.state.clone()).await;
    // Silent hops are not a change, and a stable path stays stable between two polls.
    assert_eq!(value(&second, "path_changed"), 0.0, "{:?}", second.outcome);
}

// -------------------------------------------------------------------------- TCP port range

#[tokio::test]
async fn the_port_range_counts_open_closed_and_filtered_ports_on_real_hosts() {
    let Some([clean, delay50, hole, open]) = vars(
        "the_port_range_counts_open_closed_and_filtered_ports_on_real_hosts",
        [
            "PROBEWARD_TEST_NETEM_CLEAN",
            "PROBEWARD_TEST_NETEM_DELAY50",
            "PROBEWARD_TEST_NETEM_BLACKHOLE",
            "PROBEWARD_TEST_NETEM_OPEN_PORT",
        ],
    ) else {
        return;
    };
    let _guard = ONE_AT_A_TIME.lock().await;
    let open: u16 = open.parse().expect("the open port is a number");
    let ports = format!("{}-{}", open - 2, open + 2);
    let params = json!({"ports": ports, "expected_open": open.to_string(), "others_closed": true,
        "connect_timeout_ms": 600});

    let out = poll(
        "tcp_port_range",
        params.clone(),
        &clean,
        Duration::from_secs(10),
    )
    .await;
    assert_eq!(value(&out, "open_count"), 1.0, "{:?}", out.outcome);
    assert_eq!(value(&out, "closed_count"), 4.0);
    assert_eq!(value(&out, "filtered_count"), 0.0);
    assert_eq!(verdict(&out), None);
    assert!(value(&out, "connect_avg_ms") < 25.0);

    // The refusals and the handshake come back through the 50 ms delay.
    let out = poll(
        "tcp_port_range",
        params.clone(),
        &delay50,
        Duration::from_secs(10),
    )
    .await;
    assert_eq!(value(&out, "open_count"), 1.0);
    assert_eq!(value(&out, "closed_count"), 4.0);
    assert!(
        (value(&out, "connect_avg_ms") - 50.0).abs() < 15.0,
        "{:?}",
        out.outcome
    );

    // Nothing comes back from a black hole: every port is filtered, and the one that must be
    // open is named.
    let out = poll("tcp_port_range", params, &hole, Duration::from_secs(10)).await;
    assert_eq!(value(&out, "open_count"), 0.0);
    assert_eq!(value(&out, "filtered_count"), 5.0);
    assert_eq!(verdict(&out), Some(Health::Down));
    assert!(
        message(&out).contains(&format!("expected open but not: {open} filtered")),
        "{}",
        message(&out)
    );
}

// ------------------------------------------------------------------------------------ QoS

fn qos_vars(test: &str) -> Option<([String; 5], u16, u16)> {
    let [clean, delay50, j100, loss5, mixed, echo, refl] = vars(
        test,
        [
            "PROBEWARD_TEST_NETEM_CLEAN",
            "PROBEWARD_TEST_NETEM_DELAY50",
            "PROBEWARD_TEST_NETEM_DELAY100J",
            "PROBEWARD_TEST_NETEM_LOSS5",
            "PROBEWARD_TEST_NETEM_DELAY80J_LOSS2",
            "PROBEWARD_TEST_NETEM_ECHO_PORT",
            "PROBEWARD_TEST_NETEM_REFLECTOR_PORT",
        ],
    )?;
    Some((
        [clean, delay50, j100, loss5, mixed],
        echo.parse().expect("a port"),
        refl.parse().expect("a port"),
    ))
}

#[tokio::test]
async fn qos_round_trip_follows_the_impairment_against_a_plain_echo() {
    let Some(([clean, delay50, j100, loss5, _], echo, _)) =
        qos_vars("qos_round_trip_follows_the_impairment_against_a_plain_echo")
    else {
        return;
    };
    let _guard = ONE_AT_A_TIME.lock().await;
    let t = Duration::from_secs(10);
    let stream = |count: u32| json!({"port": echo, "count": count, "interval_ms": 20});
    let (c, d, j, l) = tokio::join!(
        poll("qos", stream(100), &clean, t),
        poll("qos", stream(100), &delay50, t),
        poll("qos", stream(150), &j100, t),
        poll(
            "qos",
            json!({"port": echo, "count": 500, "interval_ms": 5}),
            &loss5,
            t
        ),
    );
    for (name, o) in [("clean", &c), ("50", &d), ("100j", &j), ("5%", &l)] {
        println!("{name}: {}", message(o));
    }
    assert!(value(&c, "rtt_avg_ms") < 25.0 && value(&c, "jitter_ms") < 8.0);
    assert_eq!(value(&c, "loss_pct"), 0.0);
    assert_eq!(value(&c, "out_of_order"), 0.0);
    assert!(
        (value(&d, "rtt_avg_ms") - 50.0).abs() < 8.0,
        "{:?}",
        d.outcome
    );
    assert!(value(&d, "jitter_ms") < 8.0);
    assert!(
        (value(&j, "rtt_avg_ms") - 100.0).abs() < 8.0,
        "{:?}",
        j.outcome
    );
    assert!(
        (10.0..=30.0).contains(&value(&j, "jitter_ms")),
        "{:?}",
        j.outcome
    );
    // Delays that vary by more than the spacing of the packets reorder them, and it shows.
    assert!(value(&j, "out_of_order") > 0.0, "{:?}", j.outcome);
    // 500 packets at 5 %: 25 expected, a standard deviation of 4.9.
    assert!(
        (1.5..=10.0).contains(&value(&l, "loss_pct")),
        "{:?}",
        l.outcome
    );
}

#[tokio::test]
async fn qos_one_way_separates_the_two_directions() {
    let Some(([clean, _, j100, loss5, mixed], _, refl)) =
        qos_vars("qos_one_way_separates_the_two_directions")
    else {
        return;
    };
    let _guard = ONE_AT_A_TIME.lock().await;
    let t = Duration::from_secs(10);
    let stream = |count: u32, interval: u32| json!({"port": refl, "count": count, "interval_ms": interval, "one_way": true});
    let (c, j, l, m) = tokio::join!(
        poll("qos", stream(100, 20), &clean, t),
        poll("qos", stream(150, 20), &j100, t),
        poll("qos", stream(500, 5), &loss5, t),
        poll("qos", stream(500, 5), &mixed, t),
    );
    for (name, o) in [("clean", &c), ("100j", &j), ("5%", &l), ("80j 2%", &m)] {
        println!("{name}: {}", message(o));
    }
    // The impairment is on the way back only, so the way there is clean and the way back
    // carries all of it. This holds whatever the two clocks say: jitter and loss need no clock.
    assert!(value(&j, "forward_jitter_ms") < 8.0, "{:?}", j.outcome);
    assert!(
        (10.0..=30.0).contains(&value(&j, "return_jitter_ms")),
        "{:?}",
        j.outcome
    );
    assert_eq!(value(&j, "forward_loss_pct"), 0.0);
    assert_eq!(value(&l, "forward_loss_pct"), 0.0, "{:?}", l.outcome);
    assert!(
        (1.5..=10.0).contains(&value(&l, "return_loss_pct")),
        "{:?}",
        l.outcome
    );
    assert!(
        (1.5..=10.0).contains(&value(&l, "loss_pct")),
        "{:?}",
        l.outcome
    );
    // 80 ms plus or minus 10 ms, 2 % of 500 packets.
    assert!(
        (4.0..=10.0).contains(&value(&m, "return_jitter_ms")),
        "{:?}",
        m.outcome
    );
    assert!(
        (0.2..=6.0).contains(&value(&m, "return_loss_pct")),
        "{:?}",
        m.outcome
    );
    assert_eq!(value(&m, "forward_loss_pct"), 0.0);
    // The two delays add up to the round trip however far apart the clocks are, and the
    // delay back is the whole of the impairment, so the difference of the two is the clock
    // offset plus the delay: only the sum is checked.
    for o in [&c, &j, &l, &m] {
        let sum = value(o, "forward_delay_ms") + value(o, "return_delay_ms");
        assert!(
            (sum - value(o, "rtt_avg_ms")).abs() < 5.0,
            "{sum}: {:?}",
            o.outcome
        );
    }
}

#[tokio::test]
async fn qos_to_a_black_hole_fails_with_total_loss() {
    let Some([hole, echo]) = vars(
        "qos_to_a_black_hole_fails_with_total_loss",
        [
            "PROBEWARD_TEST_NETEM_BLACKHOLE",
            "PROBEWARD_TEST_NETEM_ECHO_PORT",
        ],
    ) else {
        return;
    };
    let _guard = ONE_AT_A_TIME.lock().await;
    let out = poll(
        "qos",
        json!({"port": echo.parse::<u16>().expect("a port"), "count": 10, "interval_ms": 10, "reply_wait_ms": 300}),
        &hole,
        Duration::from_secs(5),
    )
    .await;
    match out.outcome {
        PollOutcome::Failed { message, .. } => {
            assert!(message.contains("100% packet loss"), "{message}")
        }
        other => panic!("expected a failure, got {other:?}"),
    }
}
