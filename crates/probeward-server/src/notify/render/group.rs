//! One message for a burst of notifications: the form an email, Telegram, Discord, Slack or Teams
//! destination gets when more than its `group_above` deliveries fall due at once.
//!
//! The message says how many there are, lists them under their kind (opened as Down, opened as
//! Warning, reminder, recovered) with the sensor, the device, the group path and the link the
//! single rendering has, and stops at [`GROUP_MAX_LINES`] lines or at the channel's limit,
//! whichever comes first, with "and N more" for the rest; it never cuts a line in half. It is
//! built from the stored payloads alone, in the order they were claimed, so a retry sends the
//! same message. Simulated and test notifications stay marked on their own line, in the
//! headline and in the banner.

use super::{
    SLACK_HEADER_CHARS, SLACK_MAX_BLOCKS, SLACK_SECTION_CHARS, SLACK_TEXT_CHARS, banner, clip,
    discord_text, esc, link, plain, slack_text, slack_url,
};
use crate::notify::payload::{EventType, Payload, SimulatedEvent, fmt_duration};
use probeward_engine::Severity;
use serde_json::{Value, json};

/// The most notifications listed in one grouped message.
pub const GROUP_MAX_LINES: usize = 50;
/// Telegram allows 4096 characters; the single message stops at 4000, and so does this.
const TELEGRAM_LIMIT: usize = 4000;
/// Discord allows 2000 characters of content; the single message stops at 1900, and so does this.
const DISCORD_LIMIT: usize = 1900;
/// Most characters of one line of a Slack message before escaping, so that a line with its link
/// always fits in a section.
const SLACK_LINE_CHARS: usize = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Section {
    OpenedDown,
    OpenedWarning,
    Reminder,
    Recovered,
    Warden,
    Test,
}

impl Section {
    pub(super) fn title(self) -> &'static str {
        match self {
            Section::OpenedDown => "Opened, Down",
            Section::OpenedWarning => "Opened, Warning",
            Section::Reminder => "Reminder",
            Section::Recovered => "Recovered",
            Section::Test => "Test",
            Section::Warden => "Warden",
        }
    }
}

fn section_of(p: &Payload) -> Section {
    let opened = || match p.incident.as_ref().map(|i| i.severity) {
        Some(Severity::Warning) => Section::OpenedWarning,
        _ => Section::OpenedDown,
    };
    match p.event_type {
        EventType::Opened => opened(),
        EventType::Repeated => Section::Reminder,
        EventType::Recovered => Section::Recovered,
        EventType::Test => Section::Test,
        EventType::WardenReport | EventType::WardenProposal | EventType::WardenFailed => {
            Section::Warden
        }
        EventType::Simulated => match p.simulated_event {
            Some(SimulatedEvent::Repeated) => Section::Reminder,
            Some(SimulatedEvent::Recovered) => Section::Recovered,
            _ => opened(),
        },
    }
}

/// One notification in the list.
pub(super) struct Entry {
    pub(super) section: Section,
    pub(super) line: String,
    pub(super) link: Option<String>,
}

fn entry(p: &Payload) -> Entry {
    let section = section_of(p);
    let mut line = match (&p.device, &p.sensor) {
        (Some(d), Some(s)) => format!("{} / {}", d.name, s.name),
        (Some(d), None) => d.name.clone(),
        (None, Some(s)) => s.name.clone(),
        (None, None) => p.summary.clone(),
    };
    if !p.group_path.is_empty() {
        let path: Vec<&str> = p.group_path.iter().map(|g| g.name.as_str()).collect();
        line.push_str(&format!(" ({})", path.join(" / ")));
    }
    // A Warden line says what the session came to, which the names alone do not.
    if section == Section::Warden {
        line = p.summary.trim_start_matches("WARDEN ").to_owned();
    }
    if section == Section::Recovered
        && let Some(i) = &p.incident
    {
        line.push_str(&format!(" after {}", fmt_duration(i.duration_secs)));
    }
    if p.simulated {
        line.insert_str(0, "SIMULATED ");
    } else if p.test {
        line.insert_str(0, "TEST ");
    }
    // Only a web address goes into a link: the text ends up in HTML and in chat messages.
    let link = link(p)
        .filter(|l| {
            (l.starts_with("http://") || l.starts_with("https://"))
                && !l.chars().any(|c| c.is_whitespace() || c == '<' || c == '>')
        })
        .map(str::to_owned);
    Entry {
        section,
        line,
        link,
    }
}

/// The notifications in the order the message lists them: by kind, and within a kind in the
/// order they were claimed.
pub(super) fn entries(ps: &[Payload]) -> Vec<Entry> {
    let mut v: Vec<Entry> = ps.iter().map(entry).collect();
    v.sort_by_key(|e| e.section);
    v
}

/// "12 notifications: 9 opened, 3 recovered", with `SIMULATED` and `TEST` where they apply.
fn headline(ps: &[Payload]) -> String {
    let count = |s: &[Section]| ps.iter().filter(|p| s.contains(&section_of(p))).count();
    let mut parts = Vec::new();
    let opened = count(&[Section::OpenedDown, Section::OpenedWarning]);
    if opened > 0 {
        parts.push(format!("{opened} opened"));
    }
    let reminders = count(&[Section::Reminder]);
    if reminders > 0 {
        parts.push(format!(
            "{reminders} reminder{}",
            if reminders == 1 { "" } else { "s" }
        ));
    }
    let recovered = count(&[Section::Recovered]);
    if recovered > 0 {
        parts.push(format!("{recovered} recovered"));
    }
    let tests = count(&[Section::Test]);
    if tests > 0 {
        parts.push(format!("{tests} test"));
    }
    let noun = if ps.len() == 1 {
        "notification"
    } else {
        "notifications"
    };
    let mut h = format!("{} {noun}: {}", ps.len(), parts.join(", "));
    let simulated = ps.iter().filter(|p| p.simulated).count();
    if simulated == ps.len() {
        h.insert_str(0, "SIMULATED: ");
    } else if simulated > 0 {
        h.push_str(&format!(", {simulated} of them SIMULATED"));
    }
    h
}

/// What heads the body when some of the notifications are not real. When all of them are of one
/// kind this is the same banner a single one has.
fn group_banner(ps: &[Payload]) -> Option<String> {
    let simulated = ps.iter().filter(|p| p.simulated).count();
    let tests = ps.iter().filter(|p| p.test).count();
    let mut out = Vec::new();
    if simulated == ps.len() || tests == ps.len() {
        out.extend(banner(&ps[0]).map(str::to_owned));
    } else {
        if simulated > 0 {
            out.push(
                "Some of these notifications are SIMULATED, as their lines say. Nothing is wrong \
                 with those; an operator used Simulate Error."
                    .to_owned(),
            );
        }
        if tests > 0 {
            out.push(
                "Some of these notifications are TEST notifications, as their lines say. Nothing \
                 is wrong with those."
                    .to_owned(),
            );
        }
    }
    (!out.is_empty()).then(|| out.join(" "))
}

/// What a message shows: the first `shown` entries under their kinds, and how many were left out.
pub(super) struct View<'a> {
    pub(super) banner: Option<String>,
    pub(super) headline: String,
    pub(super) sections: Vec<(Section, usize, Vec<&'a Entry>)>,
    pub(super) more: usize,
}

pub(super) fn view<'a>(entries: &'a [Entry], ps: &[Payload], shown: usize) -> View<'a> {
    let mut sections: Vec<(Section, usize, Vec<&Entry>)> = Vec::new();
    for e in entries {
        match sections.last_mut() {
            Some((s, total, _)) if *s == e.section => *total += 1,
            _ => sections.push((e.section, 1, Vec::new())),
        }
    }
    for e in entries.iter().take(shown) {
        if let Some((_, _, list)) = sections.iter_mut().find(|(s, _, _)| *s == e.section) {
            list.push(e);
        }
    }
    sections.retain(|(_, _, list)| !list.is_empty());
    View {
        banner: group_banner(ps),
        headline: headline(ps),
        sections,
        more: entries.len().saturating_sub(shown),
    }
}

/// The message with as many entries as fit: at most [`GROUP_MAX_LINES`] and at most `max_chars`
/// characters, counting the "and N more" line that says what was left out.
fn fit(ps: &[Payload], max_chars: usize, render: impl Fn(&View) -> String) -> String {
    let all = entries(ps);
    for shown in (0..=all.len().min(GROUP_MAX_LINES)).rev() {
        let text = render(&view(&all, ps, shown));
        if text.chars().count() <= max_chars {
            return text;
        }
    }
    clip(&render(&view(&all, ps, 0)), max_chars)
}

/// Like [`fit`], for a channel whose limit is not a number of characters: as many entries as
/// `fits` allows, at most [`GROUP_MAX_LINES`].
fn fit_by<T>(ps: &[Payload], render: impl Fn(&View) -> T, fits: impl Fn(&T) -> bool) -> T {
    let all = entries(ps);
    for shown in (1..=all.len().min(GROUP_MAX_LINES)).rev() {
        let out = render(&view(&all, ps, shown));
        if fits(&out) {
            return out;
        }
    }
    render(&view(&all, ps, 0))
}

pub(super) fn more_line(n: usize) -> String {
    format!("and {n} more")
}

/// The subject: one line, like the single message's.
pub fn email_subject(ps: &[Payload]) -> String {
    format!("[Probeward] {}", headline(ps))
}

pub fn email_text(ps: &[Payload]) -> String {
    fit(ps, usize::MAX, |v| {
        let mut s = String::new();
        if let Some(b) = &v.banner {
            s.push_str(b);
            s.push_str("\n\n");
        }
        s.push_str(&v.headline);
        s.push('\n');
        for (section, total, list) in &v.sections {
            s.push_str(&format!("\n{} ({total})\n", section.title()));
            for e in list {
                s.push_str(&format!("  - {}\n", e.line));
                if let Some(l) = &e.link {
                    s.push_str(&format!("    {l}\n"));
                }
            }
        }
        if v.more > 0 {
            s.push_str(&format!("\n{}\n", more_line(v.more)));
        }
        s
    })
}

pub fn email_html(ps: &[Payload]) -> String {
    fit(ps, usize::MAX, |v| {
        let mut s = String::from(
            "<!doctype html><html><body style=\"font-family:sans-serif;font-size:14px;color:#222\">",
        );
        if let Some(b) = &v.banner {
            s.push_str(&format!(
                "<p style=\"background:#fff3cd;border:1px solid #c9a227;padding:8px;font-weight:bold\">{}</p>",
                esc(b)
            ));
        }
        s.push_str(&format!(
            "<h2 style=\"margin:0 0 12px\">{}</h2>",
            esc(&v.headline)
        ));
        for (section, total, list) in &v.sections {
            s.push_str(&format!("<h3>{} ({total})</h3><ul>", esc(section.title())));
            for e in list {
                s.push_str(&format!("<li>{}", esc(&e.line)));
                if let Some(l) = &e.link {
                    s.push_str(&format!(" <a href=\"{}\">Open in Probeward</a>", esc(l)));
                }
                s.push_str("</li>");
            }
            s.push_str("</ul>");
        }
        if v.more > 0 {
            s.push_str(&format!("<p>{}</p>", esc(&more_line(v.more))));
        }
        s.push_str("</body></html>");
        s
    })
}

/// The Telegram text (plain text, no parse mode).
pub fn telegram(ps: &[Payload]) -> String {
    fit(ps, TELEGRAM_LIMIT, |v| {
        let mut s = String::new();
        if let Some(b) = &v.banner {
            s.push_str(b);
            s.push_str("\n\n");
        }
        s.push_str(&v.headline);
        s.push('\n');
        for (section, total, list) in &v.sections {
            s.push_str(&format!("\n{} ({total})", section.title()));
            for e in list {
                s.push_str(&format!("\n- {}", e.line));
                if let Some(l) = &e.link {
                    s.push_str(&format!("\n  {l}"));
                }
            }
            s.push('\n');
        }
        if v.more > 0 {
            s.push_str(&format!("\n{}", more_line(v.more)));
        }
        s.trim_end().to_owned()
    })
}

/// The Discord webhook body: everything in the message content, which has its own, smaller
/// limit than embeds. Names are escaped like the single message's; a link is put in angle
/// brackets, which Discord shows as a link without a preview.
pub fn discord(ps: &[Payload]) -> Value {
    let content = fit(ps, DISCORD_LIMIT, |v| {
        let mut s = String::new();
        if let Some(b) = &v.banner {
            s.push_str(&discord_text(b));
            s.push_str("\n\n");
        }
        s.push_str(&format!("**{}**\n", discord_text(&v.headline)));
        for (section, total, list) in &v.sections {
            s.push_str(&format!(
                "\n__{} ({total})__",
                discord_text(section.title())
            ));
            for e in list {
                s.push_str(&format!("\n- {}", discord_text(&e.line)));
                if let Some(l) = &e.link {
                    s.push_str(&format!(" <{l}>"));
                }
            }
            s.push('\n');
        }
        if v.more > 0 {
            s.push_str(&format!("\n{}", discord_text(&more_line(v.more))));
        }
        s.trim_end().to_owned()
    });
    json!({
        "username": "Probeward",
        "content": content,
        "allowed_mentions": {"parse": []},
    })
}

/// The Slack incoming-webhook body: the headline as the header, the banner, then each kind as a
/// section with one line per notification, linked to its incident. A section holds 3,000
/// characters, so a long kind goes on in the next one; the message stays within Slack's 50
/// blocks, with "and N more" for what does not fit. The lines are `mrkdwn`, so that each can link
/// to its incident, with `&`, `<` and `>` escaped: a name cannot mention anyone or make a link,
/// though it can still use `*` or `_`, which Slack has no escape for. The banner and the count
/// are `plain_text`.
pub fn slack(ps: &[Payload]) -> Value {
    let blocks = fit_by(ps, slack_blocks, |b| b.len() <= SLACK_MAX_BLOCKS);
    json!({
        "text": slack_text(&clip(&headline(ps), SLACK_TEXT_CHARS)),
        "blocks": blocks,
        "unfurl_links": false,
        "unfurl_media": false,
    })
}

fn slack_blocks(v: &View) -> Vec<Value> {
    let mrkdwn = |text: &str| json!({"type": "section", "text": {"type": "mrkdwn", "text": text}});
    let mut blocks = vec![json!({
        "type": "header",
        "text": plain(&clip(&v.headline, SLACK_HEADER_CHARS)),
    })];
    if let Some(b) = &v.banner {
        blocks.push(json!({"type": "section", "text": plain(&clip(b, SLACK_SECTION_CHARS))}));
    }
    for (section, total, list) in &v.sections {
        let mut text = format!("*{} ({total})*", slack_text(section.title()));
        for e in list {
            let name = slack_text(&clip(&e.line, SLACK_LINE_CHARS));
            let line = match e.link.as_deref().and_then(slack_url) {
                Some(u) => format!("\n• <{u}|{name}>"),
                None => format!("\n• {name}"),
            };
            if text.chars().count() + line.chars().count() > SLACK_SECTION_CHARS {
                blocks.push(mrkdwn(text.trim_start()));
                text.clear();
            }
            text.push_str(&line);
        }
        blocks.push(mrkdwn(text.trim_start()));
    }
    if v.more > 0 {
        blocks.push(json!({"type": "context", "elements": [plain(&more_line(v.more))]}));
    }
    blocks
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notify::payload::build;
    use crate::notify::payload::tests::{FixedLookup, event, refused};
    use probeward_engine::{EventKind, Trigger};
    use probeward_model::UserId;
    use uuid::Uuid;

    /// A payload of `kind` for `host{i} / Sensor {i}`, with its own incident link.
    fn payload(i: usize, kind: EventKind) -> Payload {
        let mut p = build(&event(kind, false, refused()), &FixedLookup);
        p.event_id = Uuid::from_u128(1000 + i as u128);
        if let Some(d) = &mut p.device {
            d.name = format!("host{i:03}");
        }
        if let Some(s) = &mut p.sensor {
            s.name = format!("Sensor {i}");
        }
        p.links.ui_incident = Some(format!("https://probeward.example/incidents/{i}"));
        p
    }

    fn many(n: usize, kind: EventKind) -> Vec<Payload> {
        (0..n).map(|i| payload(i, kind)).collect()
    }

    fn simulated(i: usize) -> Payload {
        let mut p = build(
            &event(
                EventKind::Opened,
                true,
                Trigger::Simulated {
                    by: UserId(Uuid::from_u128(8)),
                },
            ),
            &FixedLookup,
        );
        p.event_id = Uuid::from_u128(2000 + i as u128);
        if let Some(d) = &mut p.device {
            d.name = format!("host{i:03}");
        }
        p
    }

    fn mixed() -> Vec<Payload> {
        let mut v = many(9, EventKind::Opened);
        let mut warn = payload(9, EventKind::Opened);
        if let Some(i) = &mut warn.incident {
            i.severity = Severity::Warning;
        }
        v.push(warn);
        v.push(payload(10, EventKind::Repeated));
        v.extend((11..14).map(|i| payload(i, EventKind::Recovered)));
        v
    }

    #[test]
    fn the_headline_counts_by_kind() {
        let v = mixed();
        assert_eq!(
            headline(&v),
            "14 notifications: 10 opened, 1 reminder, 3 recovered"
        );
        assert_eq!(
            email_subject(&v),
            "[Probeward] 14 notifications: 10 opened, 1 reminder, 3 recovered"
        );
        let mut nine = many(9, EventKind::Opened);
        nine.extend(many(3, EventKind::Recovered));
        assert_eq!(headline(&nine), "12 notifications: 9 opened, 3 recovered");
    }

    #[test]
    fn lines_are_grouped_by_kind_with_names_path_and_link() {
        let text = email_text(&mixed());
        let order: Vec<usize> = [
            "Opened, Down (9)",
            "Opened, Warning (1)",
            "Reminder (1)",
            "Recovered (3)",
        ]
        .iter()
        .map(|h| text.find(h).unwrap_or_else(|| panic!("{h} in {text}")))
        .collect();
        assert!(order.windows(2).all(|w| w[0] < w[1]), "{text}");
        assert!(
            text.contains("  - host000 / Sensor 0 (Berlin / Servers)\n    https://probeward.example/incidents/0\n"),
            "{text}"
        );
        assert!(text.contains("host011 / Sensor 11 (Berlin / Servers) after 10 min"));
        assert!(!text.contains("and "), "nothing is left out: {text}");
        let html = email_html(&mixed());
        assert!(html.contains("<h3>Recovered (3)</h3>"));
        assert!(html.contains("<a href=\"https://probeward.example/incidents/13\">"));
    }

    #[test]
    fn a_long_burst_stops_at_fifty_lines_and_says_how_many_more() {
        let v = many(200, EventKind::Opened);
        let text = email_text(&v);
        assert_eq!(text.matches("\n  - ").count(), GROUP_MAX_LINES, "{text}");
        assert!(text.contains("\nand 150 more\n"), "{text}");
        assert!(email_html(&v).contains("<p>and 150 more</p>"));
        assert!(email_subject(&v).contains("200 notifications: 200 opened"));
    }

    #[test]
    fn telegram_and_discord_fit_their_limits_and_never_split_a_line() {
        // Long names make every line expensive, so the character limit bites before 50 lines.
        let mut v = many(120, EventKind::Opened);
        for (i, p) in v.iter_mut().enumerate() {
            if let Some(s) = &mut p.sensor {
                s.name = format!("{} {}", "very long sensor name".repeat(4), i);
            }
        }
        let t = telegram(&v);
        assert!(t.chars().count() <= 4000, "{}", t.chars().count());
        let shown = t.matches("\n- ").count();
        assert!(shown > 5 && shown < GROUP_MAX_LINES, "{shown}");
        assert!(t.ends_with(&format!("and {} more", 120 - shown)), "{t}");
        // Every line shown is a whole one: it ends with its sensor number, then the link.
        for line in t.lines().filter(|l| l.starts_with("- ")) {
            assert!(line.contains("(Berlin / Servers)"), "{line}");
        }
        let d = discord(&v);
        let content = d["content"].as_str().expect("content");
        assert!(
            content.chars().count() <= 2000,
            "{}",
            content.chars().count()
        );
        let shown = content.matches("\n- ").count();
        assert!(shown > 0 && shown < GROUP_MAX_LINES, "{shown}");
        assert!(
            content.ends_with(&format!("and {} more", 120 - shown)),
            "{content}"
        );
        assert_eq!(d["allowed_mentions"]["parse"], json!([]));
        // A burst that fits is shown whole, up to the fifty lines.
        let t = telegram(&many(12, EventKind::Opened));
        assert_eq!(t.matches("\n- ").count(), 12);
        assert!(!t.contains(" more"));
        let t = telegram(&many(60, EventKind::Opened));
        assert!(t.matches("\n- ").count() <= GROUP_MAX_LINES);
        assert!(t.chars().count() <= 4000);
    }

    #[test]
    fn simulated_notifications_stay_marked_in_every_form() {
        let all: Vec<Payload> = (0..7).map(simulated).collect();
        assert!(email_subject(&all).starts_with("[Probeward] SIMULATED: 7 notifications"));
        assert!(email_text(&all).starts_with("SIMULATED."));
        assert!(email_html(&all).contains("SIMULATED."));
        assert!(telegram(&all).starts_with("SIMULATED."));
        let d = discord(&all);
        let content = d["content"].as_str().expect("content");
        assert!(content.starts_with("SIMULATED."), "{content}");
        for text in [email_text(&all), telegram(&all), content.to_owned()] {
            assert_eq!(text.matches("SIMULATED host").count(), 7, "{text}");
        }
        // Among real ones, the simulated ones are marked on their own lines and the headline
        // and banner say some are not real.
        let mut some = many(4, EventKind::Opened);
        some.extend((4..7).map(simulated));
        assert!(email_subject(&some).contains("3 of them SIMULATED"));
        for text in [email_text(&some), telegram(&some)] {
            assert!(
                text.contains("Some of these notifications are SIMULATED"),
                "{text}"
            );
            assert_eq!(text.matches("SIMULATED host").count(), 3, "{text}");
            assert!(!text.contains("SIMULATED host000"), "{text}");
        }
        // A simulated notification that falls past the line limit is still counted in the
        // headline, and the ones shown keep their label.
        let mut long = many(60, EventKind::Opened);
        long.extend((60..70).map(simulated));
        assert!(email_subject(&long).contains("10 of them SIMULATED"));
    }

    #[test]
    fn hostile_names_are_inert_in_every_form() {
        const EVIL: &str = "<img src=x onerror=alert(1)> **bold** [click](http://evil.example) @everyone <@123> `code` ||spoiler|| # head";
        let mut v = many(7, EventKind::Opened);
        for p in &mut v {
            if let Some(s) = &mut p.sensor {
                s.name = EVIL.into();
            }
            p.links.ui_incident = Some("https://probeward.example/x> @everyone <".into());
        }
        let html = email_html(&v);
        assert!(!html.contains("<img") && !html.contains("<@123>"), "{html}");
        // A link that is not a plain web address is left out.
        assert!(!html.contains("@everyone <"), "{html}");
        assert!(!email_subject(&v).contains(['\r', '\n']));
        let d = discord(&v);
        let content = d["content"].as_str().expect("content");
        assert!(content.contains("\\*\\*bold\\*\\*"), "{content}");
        assert!(content.contains("\\@everyone"), "{content}");
        assert!(!content.contains("<https"), "{content}");
        assert_eq!(d["allowed_mentions"]["parse"], json!([]));
    }

    #[test]
    fn the_same_payloads_give_the_same_message_so_a_retry_repeats_it() {
        let v = mixed();
        assert_eq!(telegram(&v), telegram(&v));
        assert_eq!(discord(&v), discord(&v));
        assert_eq!(email_text(&v), email_text(&v));
    }

    #[test]
    fn slack_lists_every_kind_with_linked_lines() {
        use crate::notify::render::tests::{assert_slack_limits, slack_texts};
        let m = slack(&mixed());
        assert_slack_limits(&m);
        assert_eq!(
            m["text"],
            "14 notifications: 10 opened, 1 reminder, 3 recovered"
        );
        assert_eq!(m["blocks"][0]["type"], "header");
        let texts = slack_texts(&m);
        let body: String = texts
            .iter()
            .filter(|(k, _)| k == "mrkdwn")
            .map(|(_, t)| t.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        for h in [
            "*Opened, Down (9)*",
            "*Opened, Warning (1)*",
            "*Reminder (1)*",
            "*Recovered (3)*",
        ] {
            assert!(body.contains(h), "{h} in {body}");
        }
        assert!(
            body.contains(
                "• <https://probeward.example/incidents/0|host000 / Sensor 0 (Berlin / Servers)>"
            ),
            "{body}"
        );
        assert!(!body.contains(" more"), "{body}");
        assert_eq!(slack(&mixed()), m, "a retry sends the same message");
    }

    #[test]
    fn slack_fits_a_long_burst_into_its_blocks_and_counts_the_rest() {
        use crate::notify::render::tests::{assert_slack_limits, slack_texts};
        // Fifty lines fit when names are short: a long kind goes on in the next section.
        let m = slack(&many(200, EventKind::Opened));
        assert_slack_limits(&m);
        let texts = slack_texts(&m);
        let lines: usize = texts.iter().map(|(_, t)| t.matches("• ").count()).sum();
        assert_eq!(lines, GROUP_MAX_LINES);
        assert_eq!(texts.last().map(|(_, t)| t.as_str()), Some("and 150 more"));
        // Lines as long as they may be, one to a section, make the blocks the limit.
        let mut v = many(120, EventKind::Opened);
        for p in &mut v {
            if let Some(s) = &mut p.sensor {
                s.name = "&".repeat(400);
            }
            p.links.ui_incident = Some(format!("https://probeward.example/{}", "i".repeat(900)));
        }
        let m = slack(&v);
        assert_slack_limits(&m);
        let texts = slack_texts(&m);
        let shown: usize = texts.iter().map(|(_, t)| t.matches("• ").count()).sum();
        assert!(shown > 5 && shown < GROUP_MAX_LINES, "{shown}");
        assert_eq!(
            texts.last().map(|(_, t)| t.clone()),
            Some(format!("and {} more", 120 - shown))
        );
    }

    #[test]
    fn slack_keeps_simulated_marked_and_hostile_names_inert() {
        use crate::notify::render::tests::{assert_slack_limits, slack_texts};
        let all: Vec<Payload> = (0..7).map(simulated).collect();
        let m = slack(&all);
        assert_slack_limits(&m);
        assert!(
            m["text"]
                .as_str()
                .is_some_and(|t| t.starts_with("SIMULATED: 7"))
        );
        let texts = slack_texts(&m);
        assert!(texts[0].1.starts_with("SIMULATED: 7 notifications"));
        assert!(texts[1].1.starts_with("SIMULATED."), "{texts:?}");
        let joined: String = texts.iter().map(|(_, t)| t.as_str()).collect();
        assert_eq!(joined.matches("SIMULATED host").count(), 7, "{joined}");

        const EVIL: &str = "<!channel> <@U123> <http://evil.example|click> & more";
        let mut v = many(7, EventKind::Opened);
        for p in &mut v {
            if let Some(s) = &mut p.sensor {
                s.name = EVIL.into();
            }
        }
        v[0].links.ui_incident = Some("https://probeward.example/x|<!here>".into());
        let m = slack(&v);
        assert_slack_limits(&m);
        for (_, t) in slack_texts(&m) {
            assert!(
                !t.contains("<!") && !t.contains("<@") && !t.contains("<http://evil"),
                "{t}"
            );
        }
        let joined: String = slack_texts(&m).into_iter().map(|(_, t)| t).collect();
        assert!(
            joined.contains("&lt;!channel&gt; &lt;@U123&gt;"),
            "{joined}"
        );
        // The line whose link could break out of `<url|label>` is shown without it.
        assert!(joined.contains("• host000 / &lt;!channel&gt;"), "{joined}");
    }
}
