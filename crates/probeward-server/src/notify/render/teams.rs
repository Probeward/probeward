//! The Microsoft Teams message: an Adaptive Card posted to a Teams workflow webhook, for one
//! notification or for a burst of them.
//!
//! The workflow trigger takes a message with the card as its one attachment; the retired Office
//! 365 connector card is not used. The whole body is kept within [`TEAMS_LIMIT`] bytes, which
//! leaves room under the 28 KB Teams accepts for a card. A single card that would be larger drops
//! the report and shortens the facts until it fits; a grouped card lists as many whole lines as
//! fit and counts the rest. Everything is built from the stored payloads alone, so a retry posts
//! the same card.
//!
//! Teams reads a subset of Markdown in text blocks and fact sets, so every name from the
//! monitored side is escaped and shows as it is. Mentions need entities we never send, so
//! nobody is notified by a name that looks like one.

use super::group::{self, GROUP_MAX_LINES, View};
use super::{banner, clip, facts, link, report};
use crate::notify::payload::{EventType, Payload};
use serde_json::{Value, json};

/// The most bytes of the serialised body. Teams refuses a card above about 28 KB, and the
/// workflow wraps what we send in its own envelope.
pub const TEAMS_LIMIT: usize = 27_000;

/// How long each part of a single card may be, from the fullest to the barest. The last step
/// cannot exceed the limit whatever the payload holds: twenty facts of 120 characters, a
/// 400-character summary and no report.
const SHAPES: [Shape; 4] = [
    Shape {
        fact: 1000,
        report: 8000,
    },
    Shape {
        fact: 500,
        report: 3000,
    },
    Shape {
        fact: 250,
        report: 0,
    },
    Shape {
        fact: 120,
        report: 0,
    },
];
const MAX_FACTS: usize = 20;
const SUMMARY_CHARS: usize = 400;

#[derive(Clone, Copy)]
struct Shape {
    fact: usize,
    report: usize,
}

/// Text for a place where Teams reads Markdown: every character that could start formatting, a
/// link or a tag is escaped, and so is a brace, which Adaptive Cards read as the start of a date
/// function. A list marker is escaped only where it could start a list. Control characters,
/// line breaks among them, become spaces, so a name cannot start a new Markdown block.
fn teams_text(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for (i, c) in s.chars().enumerate() {
        if c.is_control() {
            o.push(' ');
            continue;
        }
        if matches!(
            c,
            '\\' | '*' | '_' | '~' | '`' | '<' | '>' | '[' | ']' | '{' | '}' | '#'
        ) || (i == 0 && matches!(c, '-' | '+'))
        {
            o.push('\\');
        }
        o.push(c);
    }
    o
}

/// Only a web address may become a button or a link.
fn web_address(l: &str) -> Option<&str> {
    ((l.starts_with("http://") || l.starts_with("https://"))
        && !l.chars().any(|c| c.is_whitespace() || c.is_control()))
    .then_some(l)
}

/// The colour of the headline: red for down, amber for warning, green for recovery, and the
/// plain colour for tests and simulations so they never look like the real thing.
fn colour(p: &Payload) -> &'static str {
    if p.test || p.simulated {
        return "Default";
    }
    match p.event_type {
        EventType::Recovered => "Good",
        EventType::WardenReport | EventType::WardenProposal => "Accent",
        EventType::WardenFailed => "Default",
        _ => match p.incident.as_ref().map(|i| i.severity) {
            Some(probeward_engine::Severity::Warning) => "Warning",
            _ => "Attention",
        },
    }
}

fn text_block(text: String) -> Value {
    json!({"type": "TextBlock", "text": text, "wrap": true})
}

fn banner_block(text: &str) -> Value {
    json!({
        "type": "Container",
        "style": "warning",
        "items": [{
            "type": "TextBlock",
            "text": teams_text(text),
            "wrap": true,
            "weight": "Bolder",
        }],
    })
}

/// The workflow body around a card.
fn message(body: Vec<Value>, actions: Vec<Value>) -> Value {
    let mut card = json!({
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "msteams": {"width": "Full"},
        "body": body,
    });
    if !actions.is_empty() {
        card["actions"] = Value::Array(actions);
    }
    json!({
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": null,
            "content": card,
        }],
    })
}

fn size(v: &Value) -> usize {
    serde_json::to_vec(v).map_or(usize::MAX, |b| b.len())
}

fn single_shaped(p: &Payload, shape: Shape) -> Value {
    let mut body = Vec::new();
    if let Some(b) = banner(p) {
        body.push(banner_block(b));
    }
    body.push(json!({
        "type": "TextBlock",
        "text": teams_text(&clip(&p.summary, SUMMARY_CHARS)),
        "wrap": true,
        "size": "Large",
        "weight": "Bolder",
        "color": colour(p),
    }));
    let facts: Vec<Value> = facts(p)
        .into_iter()
        .take(MAX_FACTS)
        .map(|(k, v)| {
            json!({
                "title": teams_text(&clip(&k, 60)),
                "value": teams_text(&clip(&v, shape.fact)),
            })
        })
        .collect();
    if !facts.is_empty() {
        body.push(json!({"type": "FactSet", "facts": facts}));
    }
    if shape.report > 0
        && let Some(r) = report(p)
    {
        // Markdown from a model is shown as text, like in every other channel.
        let mut block = text_block(teams_text(&clip(r, shape.report)));
        block["separator"] = json!(true);
        body.push(block);
    }
    body.push(json!({
        "type": "TextBlock",
        "text": format!("Probeward event {}", p.event_id),
        "wrap": true,
        "size": "Small",
        "isSubtle": true,
    }));
    let mut actions = Vec::new();
    if let Some(url) = link(p).and_then(web_address) {
        let title = if p.links.ui_incident.is_some() {
            "Open incident"
        } else {
            "Open sensor"
        };
        actions.push(json!({"type": "Action.OpenUrl", "title": title, "url": url}));
    }
    message(body, actions)
}

/// The workflow body for one notification: the summary, the facts (device, sensor, status and
/// the rest the other channels show) and a button that opens the incident.
pub fn single(p: &Payload) -> Value {
    let mut out = Value::Null;
    for shape in SHAPES {
        out = single_shaped(p, shape);
        if size(&out) <= TEAMS_LIMIT {
            break;
        }
    }
    out
}

/// A link inside Markdown: brackets in the address would end it early.
fn md_link(url: &str) -> String {
    let safe = url.replace('(', "%28").replace(')', "%29");
    format!("[Open]({safe})")
}

fn group_card(v: &View) -> Value {
    let mut body = Vec::new();
    if let Some(b) = &v.banner {
        body.push(banner_block(b));
    }
    body.push(json!({
        "type": "TextBlock",
        "text": teams_text(&v.headline),
        "wrap": true,
        "size": "Large",
        "weight": "Bolder",
    }));
    for (section, total, list) in &v.sections {
        body.push(json!({
            "type": "TextBlock",
            "text": teams_text(&format!("{} ({total})", section.title())),
            "wrap": true,
            "weight": "Bolder",
            "separator": true,
        }));
        for e in list {
            let mut line = teams_text(&e.line);
            if let Some(l) = e.link.as_deref().and_then(web_address) {
                line.push_str(&format!(" {}", md_link(l)));
            }
            let mut block = text_block(line);
            block["spacing"] = json!("Small");
            body.push(block);
        }
    }
    if v.more > 0 {
        let mut block = text_block(teams_text(&group::more_line(v.more)));
        block["separator"] = json!(true);
        body.push(block);
    }
    message(body, Vec::new())
}

/// The workflow body for a burst: the headline with its counts, the notifications under their
/// kinds with a link each, and "and N more" for those that did not fit.
pub fn grouped(ps: &[Payload]) -> Value {
    let all = group::entries(ps);
    let most = all.len().min(GROUP_MAX_LINES);
    for shown in (0..=most).rev() {
        let card = group_card(&group::view(&all, ps, shown));
        if size(&card) <= TEAMS_LIMIT {
            return card;
        }
    }
    // The headline and the banner alone are a few hundred bytes, so this is only reached if
    // serialising failed.
    group_card(&group::view(&all, ps, 0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notify::payload::tests::{FixedLookup, event, refused};
    use crate::notify::payload::{build, build_test};
    use probeward_engine::{EventKind, Severity, Trigger};
    use probeward_model::{EventId, UserId};
    use uuid::Uuid;

    fn card(v: &Value) -> &Value {
        &v["attachments"][0]["content"]
    }

    fn texts(v: &Value) -> String {
        let mut out = String::new();
        collect(card(v), &mut out);
        out
    }

    fn collect(v: &Value, out: &mut String) {
        match v {
            Value::String(s) => {
                out.push_str(s);
                out.push('\n');
            }
            Value::Array(a) => a.iter().for_each(|x| collect(x, out)),
            Value::Object(o) => o.values().for_each(|x| collect(x, out)),
            _ => {}
        }
    }

    #[test]
    fn a_single_card_has_the_summary_facts_and_a_button_to_the_incident() {
        let p = build(&event(EventKind::Opened, false, refused()), &FixedLookup);
        let v = single(&p);
        assert_eq!(v["type"], "message");
        let att = &v["attachments"][0];
        assert_eq!(
            att["contentType"],
            "application/vnd.microsoft.card.adaptive"
        );
        let c = card(&v);
        assert_eq!(c["type"], "AdaptiveCard");
        assert_eq!(c["version"], "1.4");
        let head = &c["body"][0];
        assert_eq!(head["color"], "Attention");
        assert!(
            head["text"].as_str().unwrap().contains("DOWN web1 / HTTP"),
            "{head}"
        );
        let facts = c["body"][1]["facts"].as_array().unwrap();
        assert_eq!(facts[0]["title"], "Device");
        assert_eq!(facts[0]["value"], "web1 (192.0.2.10)");
        assert_eq!(facts[1]["title"], "Sensor");
        let action = &c["actions"][0];
        assert_eq!(action["type"], "Action.OpenUrl");
        assert_eq!(action["title"], "Open incident");
        assert!(
            action["url"]
                .as_str()
                .unwrap()
                .starts_with("https://probeward.example/incidents/")
        );
        // Nothing of the retired connector card.
        assert!(v.get("@type").is_none() && v.get("sections").is_none());
    }

    #[test]
    fn recovery_and_warning_have_their_colours() {
        let r = build(&event(EventKind::Recovered, false, refused()), &FixedLookup);
        assert_eq!(card(&single(&r))["body"][0]["color"], "Good");
        let mut w = build(&event(EventKind::Opened, false, refused()), &FixedLookup);
        if let Some(i) = &mut w.incident {
            i.severity = Severity::Warning;
        }
        assert_eq!(card(&single(&w))["body"][0]["color"], "Warning");
    }

    #[test]
    fn simulated_and_test_cards_say_so_first_and_are_not_coloured() {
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
            let v = single(p);
            let c = card(&v);
            let banner = c["body"][0]["items"][0]["text"].as_str().unwrap();
            assert!(banner.starts_with(word), "{banner}");
            assert!(c["body"][1]["text"].as_str().unwrap().contains(word));
            assert_eq!(c["body"][1]["color"], "Default");
        }
    }

    #[test]
    fn hostile_names_are_escaped() {
        const EVIL: &str =
            "**bold** [click](http://evil.example) <at>everyone</at> {{DATE(x)}} # head\nnext";
        let mut p = build(&event(EventKind::Opened, false, refused()), &FixedLookup);
        if let Some(s) = &mut p.sensor {
            s.name = EVIL.into();
        }
        p.summary = EVIL.into();
        let all = texts(&single(&p));
        assert!(!all.contains("[click](http"), "{all}");
        assert!(all.contains("\\*\\*bold\\*\\*"), "{all}");
        assert!(all.contains("\\{\\{DATE"), "{all}");
        assert!(all.contains("\\<at\\>"), "{all}");
        assert!(!all.contains(" head\nnext"), "{all}");
        // A link that is not a web address gets no button.
        p.links.ui_incident = Some("javascript:alert(1)".into());
        p.links.ui_sensor = None;
        assert!(card(&single(&p)).get("actions").is_none());
    }

    #[test]
    fn a_huge_payload_still_fits() {
        let mut p = build(&event(EventKind::Opened, false, refused()), &FixedLookup);
        p.summary = "é".repeat(10_000);
        if let Some(d) = &mut p.device {
            d.name = "ü\u{1}*".repeat(5000);
        }
        for i in 0..40 {
            p.group_path.push(crate::notify::payload::Named {
                id: Uuid::from_u128(i),
                name: "<".repeat(2000),
            });
        }
        // A backslash is escaped for Markdown and again for JSON: four bytes each.
        p.warden = Some(crate::notify::payload::WardenInfo {
            session_id: Uuid::nil(),
            state: "finished".into(),
            mode: "report".into(),
            outcome: None,
            report: Some("\\".repeat(20_000)),
            reason: None,
            proposal: None,
        });
        assert!(size(&single_shaped(&p, SHAPES[0])) > TEAMS_LIMIT);
        let v = single(&p);
        assert!(size(&v) <= TEAMS_LIMIT, "{}", size(&v));
        assert_eq!(card(&v)["actions"][0]["title"], "Open incident");
        // The summary and the facts stay; the report is what gave way.
        let all = texts(&v);
        assert!(all.contains("ééé"), "{all}");
        assert!(all.contains("Device"), "{all}");
        // Even the barest shape fits whatever the payload holds.
        assert!(size(&single_shaped(&p, SHAPES[3])) <= TEAMS_LIMIT);
    }

    fn many(n: usize, long: bool) -> Vec<Payload> {
        (0..n)
            .map(|i| {
                let mut p = build(&event(EventKind::Opened, false, refused()), &FixedLookup);
                p.event_id = Uuid::from_u128(1000 + i as u128);
                if let Some(s) = &mut p.sensor {
                    s.name = if long {
                        format!("{} {i}", "a very long sensor name ".repeat(40))
                    } else {
                        format!("Sensor {i}")
                    };
                }
                p.links.ui_incident = Some(format!("https://probeward.example/incidents/{i}"));
                p
            })
            .collect()
    }

    #[test]
    fn a_burst_is_one_card_with_a_line_and_link_each() {
        let v = grouped(&many(12, false));
        let all = texts(&v);
        assert!(all.contains("12 notifications: 12 opened"), "{all}");
        assert!(all.contains("Opened, Down (12)"), "{all}");
        assert_eq!(
            all.matches("[Open](https://probeward.example/incidents/")
                .count(),
            12
        );
        assert!(!all.contains("more"), "{all}");
    }

    #[test]
    fn a_burst_that_does_not_fit_is_cut_at_whole_lines_and_counts_the_rest() {
        let ps = many(120, true);
        let v = grouped(&ps);
        assert!(size(&v) <= TEAMS_LIMIT, "{}", size(&v));
        let all = texts(&v);
        let shown = all.matches("[Open](").count();
        assert!(shown > 0 && shown < GROUP_MAX_LINES, "{shown}");
        assert!(all.contains(&format!("and {} more", 120 - shown)), "{all}");
        // Short lines stop at the line limit instead.
        let all = texts(&grouped(&many(80, false)));
        assert_eq!(all.matches("[Open](").count(), GROUP_MAX_LINES);
        assert!(all.contains("and 30 more"), "{all}");
    }

    #[test]
    fn the_same_payloads_give_the_same_card() {
        let ps = many(9, false);
        assert_eq!(grouped(&ps), grouped(&ps));
        assert_eq!(single(&ps[0]), single(&ps[0]));
    }
}
