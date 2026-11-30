//! A small, forgiving reader of HTML for the two web sensors that look inside a page: the forms
//! a transaction can submit and the assets a page load fetches.
//!
//! It is not a browser. It splits the text into tags and text, decodes the few entities that
//! occur in attribute values, and leaves scripts and styles alone. Bad markup yields fewer
//! tokens, never an error.

use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Token {
    Open {
        name: String,
        attrs: Vec<(String, String)>,
    },
    Close(String),
    Text(String),
}

impl Token {
    pub(crate) fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
        attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Turn the named and numeric entities that matter in a URL or a form value back into text.
pub(crate) fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let end = rest.char_indices().take(12).find(|(_, c)| *c == ';');
        let decoded = end.and_then(|(e, _)| {
            let name = &rest[1..e];
            let c = match name {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some(' '),
                _ => name.strip_prefix('#').and_then(|n| {
                    let code = match n.strip_prefix(['x', 'X']) {
                        Some(hex) => u32::from_str_radix(hex, 16).ok(),
                        None => n.parse::<u32>().ok(),
                    };
                    code.and_then(char::from_u32)
                }),
            };
            c.map(|c| (c, e + 1))
        });
        match decoded {
            Some((c, used)) => {
                out.push(c);
                rest = &rest[used..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn is_name_char(c: char) -> bool {
    !(c.is_whitespace() || matches!(c, '/' | '>' | '='))
}

/// Split a document into tags and text. The text of scripts and styles is dropped; that of a
/// `textarea` is kept, as a form's value.
pub(crate) fn tokens(html: &str) -> Vec<Token> {
    let mut out = Vec::new();
    let mut i = 0;
    let b = html.as_bytes();
    let mut text_start = 0;
    let flush = |out: &mut Vec<Token>, from: usize, to: usize| {
        if to > from {
            let t = &html[from..to];
            if !t.trim().is_empty() {
                out.push(Token::Text(decode_entities(t)));
            }
        }
    };
    while i < b.len() {
        if b[i] != b'<' {
            i += 1;
            continue;
        }
        let rest = &html[i..];
        if rest.starts_with("<!--") {
            flush(&mut out, text_start, i);
            i = rest.find("-->").map_or(b.len(), |e| i + e + 3);
            text_start = i;
            continue;
        }
        if rest.starts_with("<!") || rest.starts_with("<?") {
            flush(&mut out, text_start, i);
            i = rest.find('>').map_or(b.len(), |e| i + e + 1);
            text_start = i;
            continue;
        }
        if let Some(after) = rest.strip_prefix("</") {
            if !after.starts_with(|c: char| c.is_ascii_alphabetic()) {
                i += 1;
                continue;
            }
            flush(&mut out, text_start, i);
            let end = rest.find('>').map_or(b.len(), |e| i + e + 1);
            let name: String = after
                .chars()
                .take_while(|c| is_name_char(*c))
                .collect::<String>()
                .to_ascii_lowercase();
            out.push(Token::Close(name));
            i = end;
            text_start = i;
            continue;
        }
        if !rest[1..].starts_with(|c: char| c.is_ascii_alphabetic()) {
            i += 1;
            continue;
        }
        flush(&mut out, text_start, i);
        let (name, attrs, end) = read_tag(html, i + 1);
        let raw_text = matches!(name.as_str(), "script" | "style" | "textarea" | "title");
        out.push(Token::Open {
            name: name.clone(),
            attrs,
        });
        i = end;
        if raw_text {
            let close = format!("</{name}");
            let lower = html[i..].to_ascii_lowercase();
            let stop = lower.find(&close).map_or(b.len(), |e| i + e);
            if matches!(name.as_str(), "textarea" | "title") {
                let t = &html[i..stop];
                if !t.is_empty() {
                    out.push(Token::Text(decode_entities(t)));
                }
            }
            i = stop;
        }
        text_start = i;
    }
    flush(&mut out, text_start, b.len());
    out
}

/// The name, attributes and end of the tag whose name starts at `from`.
fn read_tag(html: &str, from: usize) -> (String, Vec<(String, String)>, usize) {
    let mut chars = html[from..].char_indices().peekable();
    let mut name = String::new();
    while let Some(&(_, c)) = chars.peek() {
        if !is_name_char(c) {
            break;
        }
        name.push(c.to_ascii_lowercase());
        chars.next();
    }
    let mut attrs = Vec::new();
    let mut end = html.len();
    'tag: loop {
        while let Some(&(_, c)) = chars.peek() {
            if c.is_whitespace() || c == '/' {
                chars.next();
            } else {
                break;
            }
        }
        let Some(&(at, c)) = chars.peek() else { break };
        if c == '>' {
            end = from + at + 1;
            break;
        }
        let mut key = String::new();
        while let Some(&(_, c)) = chars.peek() {
            if !is_name_char(c) {
                break;
            }
            key.push(c.to_ascii_lowercase());
            chars.next();
        }
        if key.is_empty() {
            // A stray `=`: skip it so the loop moves on.
            chars.next();
            continue;
        }
        while let Some(&(_, c)) = chars.peek() {
            if c.is_whitespace() {
                chars.next();
            } else {
                break;
            }
        }
        let mut value = String::new();
        if chars.peek().is_some_and(|&(_, c)| c == '=') {
            chars.next();
            while let Some(&(_, c)) = chars.peek() {
                if c.is_whitespace() {
                    chars.next();
                } else {
                    break;
                }
            }
            match chars.peek().copied() {
                Some((_, q @ ('"' | '\''))) => {
                    chars.next();
                    for (_, c) in chars.by_ref() {
                        if c == q {
                            break;
                        }
                        value.push(c);
                    }
                }
                Some(_) => {
                    while let Some(&(at, c)) = chars.peek() {
                        if c.is_whitespace() || c == '>' {
                            if c == '>' {
                                end = from + at + 1;
                                attrs.push((key, decode_entities(&value)));
                                break 'tag;
                            }
                            break;
                        }
                        value.push(c);
                        chars.next();
                    }
                }
                None => {}
            }
        }
        attrs.push((key, decode_entities(&value)));
    }
    (name, attrs, end)
}

/// A form of the page with the values a browser would send for it untouched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Form {
    pub id: Option<String>,
    pub name: Option<String>,
    pub action: String,
    /// Lower case; empty means `get`.
    pub method: String,
    pub fields: Vec<(String, String)>,
    pub has_password: bool,
}

/// A menu being read: its name, the value chosen and the value of its first option.
struct Select {
    name: String,
    chosen: Option<String>,
    first: Option<String>,
}

/// The text area or option whose text is still to come.
enum Pending {
    Textarea(String),
    Option {
        value: Option<String>,
        selected: bool,
    },
}

fn settle(
    pending: &mut Option<Pending>,
    text: Option<&str>,
    cur: &mut Option<Form>,
    select: &mut Option<Select>,
) {
    match pending.take() {
        Some(Pending::Textarea(field)) => {
            if let Some(form) = cur.as_mut() {
                form.fields
                    .push((field, text.unwrap_or_default().to_owned()));
            }
        }
        Some(Pending::Option { value, selected }) => {
            if let Some(s) = select.as_mut() {
                let v = value.unwrap_or_else(|| text.unwrap_or_default().trim().to_owned());
                if s.first.is_none() {
                    s.first = Some(v.clone());
                }
                if selected && s.chosen.is_none() {
                    s.chosen = Some(v);
                }
            }
        }
        None => {}
    }
}

/// The forms in a document and the fields a browser would submit for each: text, hidden and
/// password inputs, checked boxes and radios, text areas and the selected option of a menu.
/// Buttons are not included, as a browser sends only the one that was pressed.
pub(crate) fn forms(tokens: &[Token]) -> Vec<Form> {
    let mut out = Vec::new();
    let mut cur: Option<Form> = None;
    let mut select: Option<Select> = None;
    let mut pending: Option<Pending> = None;
    for t in tokens {
        if !matches!(t, Token::Text(_)) {
            // A text area or option with nothing in it.
            settle(&mut pending, None, &mut cur, &mut select);
        }
        match t {
            Token::Open { name, attrs } if name == "form" => {
                out.extend(cur.take());
                cur = Some(Form {
                    id: Token::attr(attrs, "id").map(str::to_owned),
                    name: Token::attr(attrs, "name").map(str::to_owned),
                    action: Token::attr(attrs, "action").unwrap_or_default().to_owned(),
                    method: Token::attr(attrs, "method")
                        .unwrap_or_default()
                        .to_ascii_lowercase(),
                    fields: Vec::new(),
                    has_password: false,
                });
            }
            Token::Close(name) if name == "form" => out.extend(cur.take()),
            Token::Open { name, attrs } => {
                let Some(form) = cur.as_mut() else { continue };
                let field = Token::attr(attrs, "name").filter(|n| !n.is_empty());
                let disabled = attrs.iter().any(|(k, _)| k == "disabled");
                match name.as_str() {
                    "input" => {
                        let kind = Token::attr(attrs, "type")
                            .unwrap_or("text")
                            .to_ascii_lowercase();
                        if kind == "password" {
                            form.has_password = true;
                        }
                        let (Some(field), false) = (field, disabled) else {
                            continue;
                        };
                        let value = Token::attr(attrs, "value");
                        match kind.as_str() {
                            "submit" | "button" | "image" | "reset" | "file" => {}
                            "checkbox" | "radio" => {
                                if attrs.iter().any(|(k, _)| k == "checked") {
                                    form.fields
                                        .push((field.to_owned(), value.unwrap_or("on").to_owned()));
                                }
                            }
                            _ => form
                                .fields
                                .push((field.to_owned(), value.unwrap_or_default().to_owned())),
                        }
                    }
                    "textarea" if !disabled => {
                        if let Some(field) = field {
                            pending = Some(Pending::Textarea(field.to_owned()));
                        }
                    }
                    "select" if !disabled => {
                        select = field.map(|f| Select {
                            name: f.to_owned(),
                            chosen: None,
                            first: None,
                        });
                    }
                    "option" if select.is_some() => {
                        pending = Some(Pending::Option {
                            value: Token::attr(attrs, "value").map(str::to_owned),
                            selected: attrs.iter().any(|(k, _)| k == "selected"),
                        });
                    }
                    _ => {}
                }
            }
            Token::Text(text) => settle(&mut pending, Some(text), &mut cur, &mut select),
            Token::Close(name) if name == "select" => {
                if let (Some(s), Some(form)) = (select.take(), cur.as_mut())
                    && let Some(v) = s.chosen.or(s.first)
                {
                    form.fields.push((s.name, v));
                }
            }
            Token::Close(_) => {}
        }
    }
    out.extend(cur);
    out
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum AssetKind {
    Stylesheet,
    Script,
    Image,
    Frame,
}

impl AssetKind {
    pub(crate) fn label(self) -> &'static str {
        match self {
            AssetKind::Stylesheet => "stylesheet",
            AssetKind::Script => "script",
            AssetKind::Image => "image",
            AssetKind::Frame => "frame",
        }
    }
}

/// What a page asks the browser to load: its `base` address, if it sets one, and the
/// references, in document order without repeats.
pub(crate) struct References {
    pub base: Option<String>,
    pub items: Vec<(AssetKind, String)>,
}

/// Stylesheets, scripts, images (and icons) and frames named by the page. References that are
/// not addresses to fetch (`data:`, `javascript:`, a fragment alone) are left out.
pub(crate) fn references(tokens: &[Token]) -> References {
    let mut base = None;
    let mut items: Vec<(AssetKind, String)> = Vec::new();
    let mut seen = BTreeSet::new();
    for t in tokens {
        let Token::Open { name, attrs } = t else {
            continue;
        };
        let (kind, source) = match name.as_str() {
            "base" => {
                if base.is_none() {
                    base = Token::attr(attrs, "href").map(str::to_owned);
                }
                continue;
            }
            "link" => {
                let rel = Token::attr(attrs, "rel")
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                let rels: Vec<&str> = rel.split_whitespace().collect();
                let kind = if rels.contains(&"stylesheet") {
                    AssetKind::Stylesheet
                } else if rels.contains(&"icon") {
                    AssetKind::Image
                } else {
                    continue;
                };
                (kind, Token::attr(attrs, "href"))
            }
            "script" => (AssetKind::Script, Token::attr(attrs, "src")),
            "img" => (AssetKind::Image, Token::attr(attrs, "src")),
            "iframe" | "frame" => (AssetKind::Frame, Token::attr(attrs, "src")),
            _ => continue,
        };
        let Some(src) = source.map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let lower = src.to_ascii_lowercase();
        if src.starts_with('#')
            || ["data:", "javascript:", "about:", "blob:", "mailto:"]
                .iter()
                .any(|p| lower.starts_with(p))
        {
            continue;
        }
        if seen.insert(src.to_owned()) {
            items.push((kind, src.to_owned()));
        }
    }
    References { base, items }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entities_in_attribute_values_are_decoded() {
        assert_eq!(decode_entities("a=1&amp;b=2"), "a=1&b=2");
        assert_eq!(decode_entities("&#39;x&#x27;&lt;&gt;"), "'x'<>");
        assert_eq!(decode_entities("a & b &unknown; c"), "a & b &unknown; c");
        assert_eq!(decode_entities("tail &amp"), "tail &amp");
    }

    #[test]
    fn a_login_form_gives_the_fields_a_browser_would_send() {
        let html = r#"<html><body>
            <form id="kc-form-login" action="/auth?a=1&amp;b=2" method="POST">
              <input type=hidden name=state value="s&amp;1">
              <input type="text" name="username" value="">
              <input type="password" name="password">
              <input type="checkbox" name="remember">
              <input type="checkbox" name="agree" checked value="yes">
              <input type="submit" name="login" value="Sign in">
              <textarea name="note">hello &amp; bye</textarea>
              <select name="lang"><option value="en">English</option><option value="de" selected>Deutsch</option></select>
              <input name="off" value="x" disabled>
            </form></body></html>"#;
        let forms = forms(&tokens(html));
        assert_eq!(forms.len(), 1);
        let f = &forms[0];
        assert_eq!(f.id.as_deref(), Some("kc-form-login"));
        assert_eq!(f.action, "/auth?a=1&b=2");
        assert_eq!(f.method, "post");
        assert!(f.has_password);
        let fields: Vec<(&str, &str)> = f
            .fields
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            fields,
            [
                ("state", "s&1"),
                ("username", ""),
                ("password", ""),
                ("agree", "yes"),
                ("note", "hello & bye"),
                ("lang", "de"),
            ]
        );
    }

    #[test]
    fn scripts_comments_and_broken_markup_do_not_confuse_the_reader() {
        let html = r#"<!-- <form action="/no"> --><script>var s = "<form action='/also-no'>";</script>
            <p>a < b</p><form action="/yes"><input name=q value=1"#;
        let f = forms(&tokens(html));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].action, "/yes");
    }

    #[test]
    fn references_cover_styles_scripts_images_and_frames() {
        let html = r##"<head><base href="/site/">
            <link rel="stylesheet" href="a.css"><link rel="preload" href="skip.woff">
            <link rel="shortcut icon" href="/fav.ico">
            <script src="app.js" defer></script><script>inline()</script>
            <script src="app.js"></script></head>
            <img src="data:image/png;base64,xx"><img src='logo.png'><img src="#top">
            <iframe src="/slow/1"></iframe><iframe></iframe>"##;
        let r = references(&tokens(html));
        assert_eq!(r.base.as_deref(), Some("/site/"));
        assert_eq!(
            r.items,
            [
                (AssetKind::Stylesheet, "a.css".to_owned()),
                (AssetKind::Image, "/fav.ico".to_owned()),
                (AssetKind::Script, "app.js".to_owned()),
                (AssetKind::Image, "logo.png".to_owned()),
                (AssetKind::Frame, "/slow/1".to_owned()),
            ]
        );
    }
}
