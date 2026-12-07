//! Human-readable forms of a [`Payload`]: email subject, plain text and HTML, the Discord
//! embed, the Telegram message, the Slack blocks and the Teams card ([`teams`]). All are built
//! from the stored payload alone, so a retry
//! after a restart renders exactly what the first attempt did.
//!
//! A simulated or test notification says so in the subject, in the first line of every body
//! and in the Discord title, the Slack header and the Teams card, so nobody mistakes it for a real outage.

pub mod group;
pub mod teams;

use super::payload::{Payload, TriggerInfo, age_text, fmt_duration, fmt_number, trigger_text};
use serde_json::{Value, json};

/// The banner that heads simulated and test messages, if any.
pub fn banner(p: &Payload) -> Option<&'static str> {
    if p.test {
        Some("TEST NOTIFICATION. Nothing is wrong; this checks that the channel works.")
    } else if p.simulated {
        Some("SIMULATED. Nothing is wrong; an operator used Simulate Error.")
    } else {
        None
    }
}

/// The subject is one line whatever the summary holds: control characters, which could end a
/// header line, become spaces.
pub fn email_subject(p: &Payload) -> String {
    let one_line: String = p
        .summary
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    format!("[Probeward] {one_line}")
}

/// Lines of facts, shared by every text form.
fn facts(p: &Payload) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(d) = &p.device {
        let addr = d.address.map(|a| format!(" ({a})")).unwrap_or_default();
        out.push(("Device".into(), format!("{}{addr}", d.name)));
    }
    if let Some(s) = &p.sensor {
        out.push(("Sensor".into(), format!("{} ({})", s.name, s.kind)));
    }
    if !p.group_path.is_empty() {
        let path: Vec<&str> = p.group_path.iter().map(|g| g.name.as_str()).collect();
        out.push(("Group".into(), path.join(" / ")));
    }
    if let Some(pr) = &p.probe {
        out.push(("Probe".into(), pr.name.clone()));
    }
    if let Some(t) = &p.trigger {
        let label = match t {
            TriggerInfo::Failure { kind, .. } => {
                format!("Collection failure ({})", serde_plain(kind))
            }
            TriggerInfo::Limit { .. } => "Limit crossed".into(),
            TriggerInfo::Verdict { .. } => "Check verdict".into(),
            TriggerInfo::Simulated { .. } => "Simulated error".into(),
            TriggerInfo::ProbeNotReporting => "Probe".into(),
        };
        out.push((label, trigger_text(t)));
    }
    if let Some(i) = &p.incident {
        out.push(("Opened".into(), i.opened_at.to_rfc3339()));
        if let Some(c) = i.closed_at {
            out.push(("Recovered".into(), c.to_rfc3339()));
            out.push(("Duration".into(), fmt_duration(i.duration_secs)));
        }
        if let Some(a) = &i.acknowledged {
            let who = a
                .by_name
                .clone()
                .unwrap_or_else(|| a.by_user_id.to_string());
            let note = a
                .note
                .as_ref()
                .map(|n| format!(": {n}"))
                .unwrap_or_default();
            out.push(("Acknowledged".into(), format!("by {who}{note}")));
        }
    }
    if let Some(lg) = &p.last_good {
        let values: Vec<String> = lg
            .channels
            .iter()
            .filter_map(|c| {
                c.value.map(|v| match &c.label {
                    Some(l) => format!("{} {l}", c.name),
                    None => {
                        let unit = match c.unit.as_str() {
                            "" => String::new(),
                            "%" => "%".into(),
                            u => format!(" {u}"),
                        };
                        format!("{} {}{unit}", c.name, fmt_number(v))
                    }
                })
            })
            .collect();
        out.push((
            "Last good".into(),
            format!("{} ({})", values.join(", "), age_text(lg.age_secs)),
        ));
    }
    if !p.dependency_path.is_empty() {
        let deps: Vec<String> = p
            .dependency_path
            .iter()
            .map(|d| {
                let state = if d.status.failing { "failing" } else { "ok" };
                format!("{} / {} ({state})", d.device.name, d.sensor.name)
            })
            .collect();
        out.push(("Depends on".into(), deps.join(" → ")));
    }
    if let Some(w) = &p.warden {
        out.push(("Warden mode".into(), w.mode.clone()));
        if let Some(pr) = &w.proposal {
            let title = pr
                .title
                .as_ref()
                .map(|t| format!(" ({t})"))
                .unwrap_or_default();
            let role = pr
                .role
                .as_ref()
                .map(|r| format!(" on {r}"))
                .unwrap_or_default();
            out.push((
                "Proposed action".into(),
                format!("{}{title}{role}", pr.action),
            ));
            out.push(("Why".into(), pr.reason.clone()));
        }
        if let Some(r) = &w.reason {
            out.push(("Reason".into(), r.clone()));
        }
    }
    if !p.suppressed.is_empty() {
        let s: Vec<String> = p
            .suppressed
            .iter()
            .map(|s| format!("{} / {}", s.device.name, s.sensor.name))
            .collect();
        out.push((
            format!("Suppressed checks ({})", p.suppressed.len()),
            s.join(", "),
        ));
    }
    out
}

/// A serde enum's wire name, for display.
fn serde_plain<T: serde::Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(Value::String(s)) => s.replace('_', " "),
        _ => String::new(),
    }
}

/// A Warden session's report, when the payload carries one.
fn report(p: &Payload) -> Option<&str> {
    p.warden
        .as_ref()
        .and_then(|w| w.report.as_deref())
        .filter(|r| !r.trim().is_empty())
}

fn link(p: &Payload) -> Option<&str> {
    p.links
        .ui_incident
        .as_deref()
        .or(p.links.ui_sensor.as_deref())
}

pub fn email_text(p: &Payload) -> String {
    let mut s = String::new();
    if let Some(b) = banner(p) {
        s.push_str(b);
        s.push_str("\n\n");
    }
    s.push_str(&p.summary);
    s.push_str("\n\n");
    for (k, v) in facts(p) {
        s.push_str(&format!("{k}: {v}\n"));
    }
    if let Some(r) = report(p) {
        s.push_str("\nReport:\n\n");
        s.push_str(r);
        s.push('\n');
    }
    if !p.recent_changes.is_empty() {
        s.push_str("\nRecent changes on this device:\n");
        for c in &p.recent_changes {
            let after = if c.after.failing { "failing" } else { "ok" };
            s.push_str(&format!(
                "  {}  {} became {after}\n",
                c.at.to_rfc3339(),
                c.sensor_name
            ));
        }
    }
    if let Some(l) = link(p) {
        s.push_str(&format!("\nOpen in Probeward: {l}\n"));
    }
    s.push_str(&format!("\nEvent {}\n", p.event_id));
    s
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

pub fn email_html(p: &Payload) -> String {
    let mut s = String::from(
        "<!doctype html><html><body style=\"font-family:sans-serif;font-size:14px;color:#222\">",
    );
    if let Some(b) = banner(p) {
        s.push_str(&format!(
            "<p style=\"background:#fff3cd;border:1px solid #c9a227;padding:8px;font-weight:bold\">{}</p>",
            esc(b)
        ));
    }
    s.push_str(&format!(
        "<h2 style=\"margin:0 0 12px\">{}</h2>",
        esc(&p.summary)
    ));
    s.push_str("<table style=\"border-collapse:collapse\">");
    for (k, v) in facts(p) {
        s.push_str(&format!(
            "<tr><th style=\"text-align:left;padding:2px 12px 2px 0;vertical-align:top\">{}</th><td style=\"padding:2px 0\">{}</td></tr>",
            esc(&k),
            esc(&v)
        ));
    }
    s.push_str("</table>");
    // Markdown from a model, shown as text: it is never turned into HTML.
    if let Some(r) = report(p) {
        s.push_str(&format!(
            "<h3>Report</h3><pre style=\"white-space:pre-wrap;font-family:inherit\">{}</pre>",
            esc(r)
        ));
    }
    if !p.recent_changes.is_empty() {
        s.push_str("<h3>Recent changes on this device</h3><ul>");
        for c in &p.recent_changes {
            let after = if c.after.failing { "failing" } else { "ok" };
            s.push_str(&format!(
                "<li>{} {} became {after}</li>",
                esc(&c.at.to_rfc3339()),
                esc(&c.sensor_name)
            ));
        }
        s.push_str("</ul>");
    }
    if let Some(l) = link(p) {
        s.push_str(&format!(
            "<p><a href=\"{}\">Open in Probeward</a></p>",
            esc(l)
        ));
    }
    s.push_str(&format!(
        "<p style=\"color:#888;font-size:12px\">Event {}</p></body></html>",
        p.event_id
    ));
    s
}

/// Discord embed colours: red for down, amber for warning, green for recovery, grey for tests
/// and simulations so they never look like the real thing.
fn colour(p: &Payload) -> u32 {
    use super::payload::EventType;
    if p.test || p.simulated {
        return 0x8a8f98;
    }
    match p.event_type {
        EventType::Recovered => 0x2e9e4f,
        EventType::WardenReport | EventType::WardenProposal => 0x3a6fd8,
        EventType::WardenFailed => 0x8a8f98,
        _ => match p.incident.as_ref().map(|i| i.severity) {
            Some(probeward_engine::Severity::Warning) => 0xd9a400,
            _ => 0xd0342c,
        },
    }
}

fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        let mut o: String = s.chars().take(max.saturating_sub(1)).collect();
        o.push('…');
        o
    }
}

/// Text for a place where Discord reads Markdown (message content, embed descriptions and field
/// values): every character that could start formatting, a link, a mention or a spoiler is
/// escaped, so a channel name from the monitored side shows as it is. Embed titles and field
/// names are not Markdown and are left alone.
fn discord_text(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(
            c,
            '\\' | '*'
                | '_'
                | '~'
                | '`'
                | '|'
                | '>'
                | '<'
                | '['
                | ']'
                | '('
                | ')'
                | '#'
                | '@'
                | ':'
        ) {
            o.push('\\');
        }
        o.push(c);
    }
    o
}

/// Most characters of a report in a Discord embed, before escaping.
const DISCORD_REPORT_CHARS: usize = 2500;
/// Most characters of a report in a Telegram message, which holds 4,096 in all.
const TELEGRAM_REPORT_CHARS: usize = 2500;

/// The Discord webhook body.
pub fn discord(p: &Payload) -> Value {
    let fields: Vec<Value> = facts(p)
        .into_iter()
        .take(20)
        .map(|(k, v)| {
            json!({"name": clip(&k, 250), "value": clip(&discord_text(&v), 1000), "inline": false})
        })
        .collect();
    let mut embed = json!({
        "title": clip(&p.summary, 250),
        "color": colour(p),
        "fields": fields,
        "footer": {"text": format!("Probeward event {}", p.event_id)},
        "timestamp": p.occurred_at.to_rfc3339(),
    });
    if let Some(b) = banner(p) {
        embed["description"] = json!(discord_text(b));
    } else if let Some(r) = report(p) {
        // An embed allows 4,096 characters of description and 6,000 in all; the report is cut
        // first so that its escaped form still fits beside the facts.
        embed["description"] = json!(clip(&discord_text(&clip(r, DISCORD_REPORT_CHARS)), 4000));
    }
    if let Some(l) = link(p) {
        embed["url"] = json!(l);
    }
    json!({
        "username": "Probeward",
        "content": clip(&discord_text(&p.summary), 1900),
        "embeds": [embed],
        "allowed_mentions": {"parse": []},
    })
}

/// Slack's limits for a message posted through an incoming webhook: a header holds 150
/// characters, a section's text 3,000 and its fields at most 10, a message at most 50 blocks.
const SLACK_HEADER_CHARS: usize = 150;
const SLACK_SECTION_CHARS: usize = 3000;
const SLACK_FIELDS: usize = 10;
const SLACK_MAX_BLOCKS: usize = 50;
/// Each field may hold 2,000 characters; a fact is cut at half that, as in Discord, so that
/// twenty of them stay a readable message.
const SLACK_FIELD_CHARS: usize = 1000;
/// Most characters of a report in a Slack message.
const SLACK_REPORT_CHARS: usize = 2500;
/// Most characters of the notification text before escaping, which at most quintuples it.
const SLACK_TEXT_CHARS: usize = 600;
/// The longest incident link put in a Slack message; ours are far shorter.
const SLACK_URL_CHARS: usize = 1000;

/// Text for a place where Slack reads its markup (the notification text and `mrkdwn` objects).
/// `&`, `<` and `>` are the characters Slack asks to be escaped, and escaping them is what stops
/// a name from the monitored side from making a link or a mention such as `<!channel>`. Slack has
/// no escape for `*`, `_` or `~`, so names go into `plain_text` objects wherever they can.
fn slack_text(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            c => o.push(c),
        }
    }
    o
}

/// A `plain_text` object: shown as it is, never read as markup. Emoji codes such as `:x:` stay
/// text too. Slack refuses an empty one.
fn plain(s: &str) -> Value {
    let text = if s.trim().is_empty() { "-" } else { s };
    json!({"type": "plain_text", "text": text, "emoji": false})
}

/// An incident link fit for `<url|label>`: a web address of a sane length with nothing that
/// could end the link early, escaped as Slack asks.
fn slack_url(l: &str) -> Option<String> {
    let ok = (l.starts_with("http://") || l.starts_with("https://"))
        && l.chars().count() <= SLACK_URL_CHARS
        && !l
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '<' | '>' | '|'));
    ok.then(|| slack_text(l))
}

/// What the notification is about in a word or two, for a message that shows it apart from the
/// summary.
fn status_text(p: &Payload) -> String {
    use super::payload::{EventType, SimulatedEvent};
    let severity = match p.incident.as_ref().map(|i| i.severity) {
        Some(probeward_engine::Severity::Warning) => "Warning",
        _ => "Down",
    };
    let what = match (p.event_type, p.simulated_event) {
        (EventType::Test, _) => "Test".to_owned(),
        (EventType::Recovered, _) | (EventType::Simulated, Some(SimulatedEvent::Recovered)) => {
            "Recovered".to_owned()
        }
        (EventType::Repeated, _) | (EventType::Simulated, Some(SimulatedEvent::Repeated)) => {
            format!("{severity}, reminder")
        }
        (EventType::WardenReport, _) => "Warden report".to_owned(),
        (EventType::WardenProposal, _) => "Warden proposal, approval needed".to_owned(),
        (EventType::WardenFailed, _) => "Warden session failed".to_owned(),
        (EventType::Opened | EventType::Simulated, _) => severity.to_owned(),
    };
    if p.simulated {
        format!("SIMULATED {what}")
    } else {
        what
    }
}

/// The Slack incoming-webhook body: the summary as the header, the banner, the status and the
/// facts as fields, a Warden report, a link to the incident and the event id. Everything that
/// comes from the monitored side is `plain_text`; the one `mrkdwn` object holds only our link.
/// The top-level `text` is what Slack shows in notifications.
pub fn slack(p: &Payload) -> Value {
    let mut blocks = vec![json!({
        "type": "header",
        "text": plain(&clip(&p.summary, SLACK_HEADER_CHARS)),
    })];
    if let Some(b) = banner(p) {
        blocks.push(json!({"type": "section", "text": plain(b)}));
    }
    let mut facts = facts(p);
    facts.insert(0, ("Status".into(), status_text(p)));
    let fields: Vec<Value> = facts
        .into_iter()
        .take(2 * SLACK_FIELDS)
        .map(|(k, v)| plain(&clip(&format!("{k}: {v}"), SLACK_FIELD_CHARS)))
        .collect();
    for chunk in fields.chunks(SLACK_FIELDS) {
        blocks.push(json!({"type": "section", "fields": chunk}));
    }
    if let Some(r) = report(p) {
        blocks.push(json!({"type": "section", "text": plain(&clip(r, SLACK_REPORT_CHARS))}));
    }
    // A link in text rather than a button: a button in a message from an app without
    // interactivity set up shows a warning when clicked.
    if let Some(u) = link(p).and_then(slack_url) {
        blocks.push(json!({
            "type": "section",
            "text": {"type": "mrkdwn", "text": format!("<{u}|Open in Probeward>")},
        }));
    }
    blocks.push(json!({
        "type": "context",
        "elements": [plain(&format!(
            "Probeward event {}, {}",
            p.event_id,
            p.occurred_at.to_rfc3339()
        ))],
    }));
    json!({
        "text": slack_text(&clip(&p.summary, SLACK_TEXT_CHARS)),
        "blocks": blocks,
        "unfurl_links": false,
        "unfurl_media": false,
    })
}

/// The Telegram message text (plain text; no parse mode, so nothing needs escaping).
pub fn telegram(p: &Payload) -> String {
    let mut s = String::new();
    if let Some(b) = banner(p) {
        s.push_str(b);
        s.push_str("\n\n");
    }
    s.push_str(&p.summary);
    s.push('\n');
    for (k, v) in facts(p).into_iter().take(12) {
        s.push_str(&format!("\n{k}: {v}"));
    }
    if let Some(r) = report(p) {
        s.push_str(&format!("\n\n{}", clip(r, TELEGRAM_REPORT_CHARS)));
    }
    if let Some(l) = link(p) {
        s.push_str(&format!("\n\n{l}"));
    }
    clip(&s, 4000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notify::payload::tests::{FixedLookup, event, refused};
    use crate::notify::payload::{EventType, build, build_test};
    use probeward_engine::{EventKind, Trigger};
    use probeward_model::{EventId, UserId};
    use uuid::Uuid;

    #[test]
    fn email_subject_and_bodies() {
        let p = build(&event(EventKind::Opened, false, refused()), &FixedLookup);
        assert_eq!(
            email_subject(&p),
            "[Probeward] DOWN web1 / HTTP — connection refused"
        );
        let text = email_text(&p);
        assert!(text.contains("Device: web1 (192.0.2.10)"), "{text}");
        assert!(text.contains("Last good: Response time 42.5 ms"), "{text}");
        assert!(text.contains("Depends on: web1 / Ping (ok)"), "{text}");
        assert!(text.contains("https://probeward.example/incidents/"));
        let html = email_html(&p);
        assert!(html.contains("<h2"));
        assert!(!html.contains("SIMULATED"));
    }

    #[test]
    fn recovery_states_the_duration() {
        let p = build(&event(EventKind::Recovered, false, refused()), &FixedLookup);
        assert_eq!(
            email_subject(&p),
            "[Probeward] RECOVERED web1 / HTTP — after 10 min"
        );
        assert!(email_text(&p).contains("Duration: 10 min"));
    }

    #[test]
    fn simulated_and_test_are_marked_in_every_form() {
        let sim = build(
            &event(
                EventKind::Opened,
                true,
                Trigger::Simulated {
                    by: UserId(Uuid::from_u128(8)),
                },
            ),
            &FixedLookup,
        );
        let test = build_test(
            EventId(Uuid::from_u128(1)),
            sim.occurred_at,
            "Ops",
            None,
            "http://x",
        );
        for (p, word) in [(&sim, "SIMULATED"), (&test, "TEST")] {
            assert!(email_subject(p).contains(word));
            assert!(email_text(p).starts_with(word));
            assert!(email_html(p).contains(word));
            let d = discord(p);
            assert!(d["embeds"][0]["title"].as_str().unwrap().contains(word));
            assert!(d["content"].as_str().unwrap().contains(word));
            assert_eq!(d["embeds"][0]["color"], 0x8a8f98);
            assert!(telegram(p).starts_with(word));
        }
    }

    /// A lookup whose channel names and labels come from a hostile monitored side.
    struct Hostile;

    const EVIL: &str = "<img src=x onerror=alert(1)> **bold** [click](http://evil.example) @everyone <@123> `code` ||spoiler|| # head";

    impl crate::notify::payload::Lookup for Hostile {
        fn channel(
            &self,
            _kind: &str,
            _key: &probeward_model::ChannelKey,
        ) -> Option<(String, String)> {
            Some((EVIL.into(), "<u>".into()))
        }
        fn value_label(&self, _key: &probeward_model::ChannelKey, _value: f64) -> Option<String> {
            Some("<script>x</script> *label*".into())
        }
        fn device_address(&self, d: probeward_model::DeviceId) -> Option<std::net::IpAddr> {
            FixedLookup.device_address(d)
        }
        fn user_name(&self, u: UserId) -> Option<String> {
            FixedLookup.user_name(u)
        }
        fn public_url(&self) -> &str {
            "https://probeward.example"
        }
    }

    fn limit_event() -> probeward_engine::NotificationEvent {
        event(
            EventKind::Opened,
            false,
            Trigger::Limit {
                channel: probeward_model::ChannelKey::new("response_ms"),
                value: 1.0,
                bound: probeward_engine::LimitBound::ErrorMax,
                limit: 0.5,
                health: probeward_model::Health::Down,
            },
        )
    }

    #[test]
    fn hostile_channel_names_and_labels_are_inert_in_every_form() {
        let p = build(&limit_event(), &Hostile);
        // HTML email: nothing becomes a tag or an attribute.
        let html = email_html(&p);
        for raw in ["<img", "<script", "<u>", "<@123>"] {
            assert!(!html.contains(raw), "{raw} in {html}");
        }
        assert!(
            html.contains("&lt;img src=x onerror=alert(1)&gt;"),
            "{html}"
        );
        // The plain text form is text, and the subject is a single line.
        assert!(email_text(&p).contains(EVIL));
        assert!(!email_subject(&p).contains(['\r', '\n']));
        // Discord: every Markdown trigger is escaped, mentions are switched off.
        let d = discord(&p);
        assert_eq!(d["allowed_mentions"]["parse"], json!([]));
        let mut seen = String::new();
        seen.push_str(d["content"].as_str().unwrap());
        for f in d["embeds"][0]["fields"].as_array().unwrap() {
            seen.push_str(f["value"].as_str().unwrap());
        }
        let mut prev = ' ';
        for c in seen.chars() {
            assert!(
                prev == '\\' || !"*[]()<>`|#@_~:".contains(c),
                "unescaped {c:?} in {seen}"
            );
            prev = c;
        }
        assert!(seen.contains("\\*\\*bold\\*\\*"), "{seen}");
        assert!(seen.contains("\\[click\\]\\(http"), "{seen}");
        assert!(seen.contains("\\@everyone"), "{seen}");
        // Telegram sends plain text with no parse mode, so the text cannot format anything; it
        // is the same name, not a rewritten one.
        assert!(telegram(&p).contains("@everyone"));
    }

    #[test]
    fn a_labelled_value_is_shown_as_its_label_and_the_number_stays_in_the_payload() {
        let p = build(&limit_event(), &Hostile);
        match &p.trigger {
            Some(TriggerInfo::Limit {
                value, value_label, ..
            }) => {
                assert_eq!(*value, 1.0);
                assert_eq!(value_label.as_deref(), Some("<script>x</script> *label*"));
            }
            other => panic!("{other:?}"),
        }
        assert!(
            p.summary.contains("<script>x</script> *label*"),
            "{}",
            p.summary
        );
        assert!(!p.summary.contains("1 <u>"), "{}", p.summary);
        let lg = p.last_good.as_ref().unwrap();
        assert_eq!(lg.channels[0].value, Some(42.5));
        assert!(lg.channels[0].label.is_some());
        // The unknown value has no label.
        assert!(lg.channels[2].label.is_none());
        // A value without a label is the number with its unit, as before.
        let plain = build(&limit_event(), &FixedLookup);
        assert!(
            plain.summary.contains("Response time 1 ms"),
            "{}",
            plain.summary
        );
        let v = serde_json::to_value(&plain).unwrap();
        assert!(v["trigger"].get("value_label").is_none());
        assert!(v["last_good"]["channels"][0].get("label").is_none());
    }

    #[test]
    fn html_is_escaped() {
        let mut p = build(&event(EventKind::Opened, false, refused()), &FixedLookup);
        p.summary = "<script>alert(1)</script>".into();
        assert!(!email_html(&p).contains("<script>"));
    }

    fn warden(event_type: EventType, report: &str) -> Payload {
        use crate::notify::payload::{
            DeviceInfo, Named, SensorInfo, WardenEvent, WardenInfo, WardenProposalInfo,
            build_warden,
        };
        let at = probeward_model::Timestamp::from_timestamp(1_800_000_000, 0).unwrap();
        let proposal = (event_type == EventType::WardenProposal).then(|| WardenProposalInfo {
            action: "restart-app".into(),
            title: Some("Restart the application".into()),
            role: Some("app".into()),
            reason: "shop.service is inactive".into(),
        });
        build_warden(
            &WardenEvent {
                event_id: EventId(Uuid::from_u128(9)),
                event_type,
                at,
                incident: probeward_model::IncidentId(Uuid::from_u128(2)),
                severity: probeward_engine::Severity::Down,
                opened_at: at - chrono::TimeDelta::minutes(3),
                closed_at: None,
                trigger: crate::notify::payload::TriggerInfo::Verdict {
                    health: probeward_model::Health::Down,
                    message: Some("HTTP 502".into()),
                },
                probe: Named {
                    id: Uuid::from_u128(3),
                    name: "Local probe".into(),
                },
                device: DeviceInfo {
                    id: Uuid::from_u128(4),
                    name: "web1".into(),
                    address: None,
                },
                group_path: vec![],
                sensor: SensorInfo {
                    id: Uuid::from_u128(5),
                    name: "Front page".into(),
                    kind: "http_status".into(),
                },
                warden: WardenInfo {
                    session_id: Uuid::from_u128(6),
                    state: match event_type {
                        EventType::WardenProposal => "awaiting_approval",
                        EventType::WardenFailed => "failed",
                        _ => "finished",
                    }
                    .into(),
                    mode: "propose".into(),
                    outcome: (event_type == EventType::WardenReport).then(|| "reported".into()),
                    report: Some(report.to_owned()).filter(|r| !r.is_empty()),
                    reason: (event_type == EventType::WardenFailed)
                        .then(|| "the harness ended without a report".into()),
                    proposal,
                },
            },
            "https://probeward.example",
        )
    }

    #[test]
    fn a_warden_report_reaches_every_form_as_text() {
        let report = format!("# Found\n\n<b>{EVIL}</b>\n");
        let p = warden(EventType::WardenReport, &report);
        assert_eq!(p.summary, "WARDEN web1 / Front page — report");
        assert!(email_text(&p).contains("Report:\n\n# Found"));
        let html = email_html(&p);
        assert!(html.contains("&lt;b&gt;"), "{html}");
        assert!(!html.contains("<b>"), "{html}");
        let d = discord(&p);
        let desc = d["embeds"][0]["description"].as_str().unwrap();
        assert!(desc.contains("\\# Found"), "{desc}");
        assert!(!desc.contains("[click](http"), "{desc}");
        assert_eq!(d["allowed_mentions"]["parse"], json!([]));
        assert_eq!(d["embeds"][0]["color"], 0x3a6fd8);
        assert!(telegram(&p).contains("# Found"));
        assert!(telegram(&p).contains("https://probeward.example/incidents/"));
    }

    #[test]
    fn a_long_report_is_cut_to_what_each_chat_allows() {
        let report = "*_`[]()#@:".repeat(1000);
        let p = warden(EventType::WardenReport, &report);
        let d = discord(&p);
        let embed = &d["embeds"][0];
        let desc = embed["description"].as_str().unwrap();
        assert!(desc.chars().count() <= 4000);
        let mut total = embed["title"].as_str().unwrap().chars().count()
            + desc.chars().count()
            + embed["footer"]["text"].as_str().unwrap().chars().count();
        for f in embed["fields"].as_array().unwrap() {
            total += f["name"].as_str().unwrap().chars().count()
                + f["value"].as_str().unwrap().chars().count();
        }
        assert!(total <= 6000, "{total}");
        assert!(telegram(&p).chars().count() <= 4000);
        // Email and webhook carry it whole.
        assert!(email_text(&p).contains(&report));
    }

    #[test]
    fn a_proposal_and_a_failure_say_what_they_wait_on_or_why() {
        let p = warden(EventType::WardenProposal, "shop.service is stopped");
        assert_eq!(
            p.summary,
            "WARDEN web1 / Front page — proposes `Restart the application`, approval needed"
        );
        let text = email_text(&p);
        assert!(
            text.contains("Proposed action: restart-app (Restart the application) on app"),
            "{text}"
        );
        assert!(text.contains("Why: shop.service is inactive"), "{text}");
        let f = warden(EventType::WardenFailed, "");
        assert_eq!(
            f.summary,
            "WARDEN web1 / Front page — session failed: the harness ended without a report"
        );
        assert!(email_text(&f).contains("Reason: the harness ended without a report"));
        assert!(!email_text(&f).contains("Report:"));
        assert!(discord(&f)["embeds"][0].get("description").is_none());
    }

    /// Every text object of a Slack message, with its type.
    pub(super) fn slack_texts(m: &Value) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut push = |t: &Value| {
            out.push((
                t["type"].as_str().unwrap_or_default().to_owned(),
                t["text"].as_str().unwrap_or_default().to_owned(),
            ));
        };
        for b in m["blocks"].as_array().expect("blocks") {
            if b.get("text").is_some() {
                push(&b["text"]);
            }
            for f in b["fields"].as_array().into_iter().flatten() {
                push(f);
            }
            for e in b["elements"].as_array().into_iter().flatten() {
                push(e);
            }
        }
        out
    }

    /// Slack's limits: 50 blocks, a header of 150 characters, a section of 3,000 and at most 10
    /// fields of 2,000 each, and no empty text.
    pub(super) fn assert_slack_limits(m: &Value) {
        let blocks = m["blocks"].as_array().expect("blocks");
        assert!(blocks.len() <= 50, "{} blocks", blocks.len());
        for b in blocks {
            let len = |v: &Value| v["text"].as_str().map_or(0, |t| t.chars().count());
            match b["type"].as_str() {
                Some("header") => assert!(len(&b["text"]) <= 150, "{b}"),
                Some("section") => {
                    assert!(len(&b["text"]) <= 3000, "{b}");
                    let fields = b["fields"].as_array().cloned().unwrap_or_default();
                    assert!(fields.len() <= 10, "{b}");
                    assert!(fields.iter().all(|f| len(f) <= 2000), "{b}");
                }
                Some("context") => {
                    assert!(b["elements"].as_array().is_some_and(|e| e.len() <= 10));
                }
                other => panic!("an unexpected block {other:?}"),
            }
        }
        for (_, t) in slack_texts(m) {
            assert!(!t.trim().is_empty(), "an empty text in {m}");
            assert!(
                !t.starts_with('\n'),
                "a text starting with a blank line: {t}"
            );
        }
        assert!(
            m["text"]
                .as_str()
                .is_some_and(|t| t.chars().count() <= 4000)
        );
    }

    #[test]
    fn slack_shows_the_summary_device_sensor_status_and_a_link() {
        let p = build(&event(EventKind::Opened, false, refused()), &FixedLookup);
        let m = slack(&p);
        assert_slack_limits(&m);
        assert_eq!(m["text"], p.summary.as_str());
        assert_eq!(m["blocks"][0]["type"], "header");
        assert_eq!(m["blocks"][0]["text"]["text"], p.summary.as_str());
        let texts = slack_texts(&m);
        for want in ["Status: Down", "Device: web1 (192.0.2.10)", "Sensor: HTTP"] {
            assert!(
                texts.iter().any(|(_, t)| t.starts_with(want)),
                "{want} in {texts:?}"
            );
        }
        let link = texts
            .iter()
            .find(|(k, _)| k == "mrkdwn")
            .map(|(_, t)| t.clone())
            .expect("a link");
        assert!(
            link.starts_with("<https://probeward.example/incidents/")
                && link.ends_with("|Open in Probeward>"),
            "{link}"
        );
        assert_eq!(m["unfurl_links"], false);
        let rec = slack(&build(
            &event(EventKind::Recovered, false, refused()),
            &FixedLookup,
        ));
        assert!(
            slack_texts(&rec)
                .iter()
                .any(|(_, t)| t == "Status: Recovered")
        );
    }

    #[test]
    fn slack_marks_simulated_and_test_messages() {
        let sim = build(
            &event(
                EventKind::Opened,
                true,
                Trigger::Simulated {
                    by: UserId(Uuid::from_u128(8)),
                },
            ),
            &FixedLookup,
        );
        let test = build_test(
            EventId(Uuid::from_u128(1)),
            sim.occurred_at,
            "Ops",
            None,
            "http://x",
        );
        for (p, word) in [(&sim, "SIMULATED"), (&test, "TEST")] {
            let m = slack(p);
            assert_slack_limits(&m);
            assert!(m["text"].as_str().unwrap().starts_with(word), "{m}");
            assert!(
                m["blocks"][0]["text"]["text"]
                    .as_str()
                    .unwrap()
                    .starts_with(word)
            );
            assert_eq!(m["blocks"][1]["text"]["text"], banner(p).unwrap());
        }
        assert!(
            slack_texts(&slack(&sim))
                .iter()
                .any(|(_, t)| t == "Status: SIMULATED Down")
        );
    }

    #[test]
    fn slack_keeps_hostile_names_as_text() {
        let p = build(&limit_event(), &Hostile);
        let m = slack(&p);
        assert_slack_limits(&m);
        let texts = slack_texts(&m);
        // The names are only ever in plain_text, which Slack never reads as markup.
        assert!(
            texts
                .iter()
                .any(|(k, t)| k == "plain_text" && t.contains(EVIL)),
            "{texts:?}"
        );
        for (k, t) in &texts {
            if k == "mrkdwn" {
                assert!(!t.contains("evil") && !t.contains("@123"), "{t}");
            } else {
                assert_eq!(k, "plain_text");
            }
        }
        // The notification text is read as markup, so nothing in it opens a link or a mention.
        let text = m["text"].as_str().unwrap();
        assert!(!text.contains('<') && !text.contains('>'), "{text}");
        assert_eq!(
            slack_text("<!channel> & <@U1>"),
            "&lt;!channel&gt; &amp; &lt;@U1&gt;"
        );
        // A link that could break out of `<url|label>` is left out.
        assert_eq!(slack_url("https://x.example/a|b"), None);
        assert_eq!(slack_url("javascript:alert(1)"), None);
        assert_eq!(
            slack_url("https://x.example/?a=1&b=2").as_deref(),
            Some("https://x.example/?a=1&amp;b=2")
        );
    }

    #[test]
    fn slack_stays_within_its_limits() {
        let mut p = warden(EventType::WardenReport, &"*_`[]()#@:<&>".repeat(1000));
        p.summary = "S".repeat(1000);
        let m = slack(&p);
        assert_slack_limits(&m);
        let texts = slack_texts(&m);
        assert!(texts.iter().any(|(_, t)| t.starts_with("*_`[]()#@:<&>")));
        assert!(texts.iter().any(|(_, t)| t == "Status: Warden report"));
        // A summary of characters that grow when escaped, and a fact longer than a field holds.
        let mut many = build(&event(EventKind::Opened, false, refused()), &FixedLookup);
        many.summary = "&".repeat(5000);
        let d = many.dependency_path[0].clone();
        many.dependency_path = vec![d; 500];
        let m = slack(&many);
        assert_slack_limits(&m);
    }
}
