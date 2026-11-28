//! PHP regular expressions (`/pattern/flags`) as patterns for the `regex` crate.
//!
//! The `regex` crate has no backtracking, so look-around and back-references cannot be
//! translated; such patterns are refused with the reason rather than approximated.

use probeward_sensors::templates::compile_bounded;

/// Translate a PHP pattern with its delimiters and flags.
pub fn translate(php: &str) -> Result<String, String> {
    let php = php.trim();
    let mut chars = php.chars();
    let open = chars
        .next()
        .ok_or_else(|| "the pattern is empty".to_owned())?;
    if open.is_ascii_alphanumeric() || open == '\\' || open.is_whitespace() {
        return Err(format!("{php:?} has no delimiters"));
    }
    let close = match open {
        '(' => ')',
        '{' => '}',
        '[' => ']',
        '<' => '>',
        c => c,
    };
    let end = php
        .rfind(close)
        .filter(|&e| e > 0)
        .ok_or_else(|| format!("{php:?} has no closing delimiter"))?;
    let body = &php[open.len_utf8()..end];
    let flags = &php[end + close.len_utf8()..];

    let mut inline = String::new();
    let mut anchored = false;
    for f in flags.chars() {
        match f {
            'i' | 'm' | 's' | 'x' | 'U' => {
                if !inline.contains(f) {
                    inline.push(f);
                }
            }
            // Dollar matching only at the very end: the regex crate's `$` already does that
            // without `m`, apart from a trailing newline, which values never carry.
            'D' => {}
            'A' => anchored = true,
            // UTF-8 mode is how the regex crate works anyway.
            'u' => {}
            other => {
                return Err(format!(
                    "{php:?} uses the flag {other:?}, which has no equivalent"
                ));
            }
        }
    }

    let mut out = String::with_capacity(body.len() + 8);
    if !inline.is_empty() {
        out.push_str(&format!("(?{inline})"));
    }
    if anchored {
        out.push_str(r"\A(?:");
    }
    let b: Vec<char> = body.chars().collect();
    let mut i = 0;
    let mut in_class = false;
    while i < b.len() {
        let c = b[i];
        if c == '\\' {
            let Some(&n) = b.get(i + 1) else {
                return Err(format!("{php:?} ends in a backslash"));
            };
            // An escaped delimiter is the delimiter itself.
            if n == open || n == close {
                if regex_syntax_char(n) {
                    out.push('\\');
                }
                out.push(n);
                i += 2;
                continue;
            }
            match n {
                // PCRE's classes are ASCII; the regex crate's are Unicode unless told. The
                // negated ones are spelled out: as ASCII classes they could match half a
                // character, which the regex crate refuses for text.
                'd' | 'w' | 's' if !in_class => {
                    out.push_str(&format!("(?-u:\\{n})"));
                }
                'D' if !in_class => out.push_str("[^0-9]"),
                'W' if !in_class => out.push_str("[^A-Za-z0-9_]"),
                'S' if !in_class => out.push_str(r"[^\t\n\x0B\x0C\r ]"),
                'd' if in_class => out.push_str("0-9"),
                'w' if in_class => out.push_str("A-Za-z0-9_"),
                's' if in_class => out.push_str(r"\t\n\x0B\x0C\r "),
                'b' | 'B' if !in_class => out.push_str(&format!("(?-u:\\{n})")),
                'Z' | 'z' => out.push_str(r"\z"),
                'A' => out.push_str(r"\A"),
                'h' => out.push_str(r"[\t ]"),
                '/' | '#' | '~' | '@' | '!' | '%' | '\'' | '"' | '`' | '<' | '>' | '=' | ':'
                | '-' | ',' | ';' | '&' => out.push(n),
                c if c.is_ascii_digit() && c != '0' => {
                    return Err(format!("{php:?} uses a back-reference"));
                }
                'K' | 'G' | 'R' | 'X' | 'C' | 'Q' | 'E' => {
                    return Err(format!("{php:?} uses \\{n}, which has no equivalent"));
                }
                _ => {
                    out.push('\\');
                    out.push(n);
                }
            }
            i += 2;
            continue;
        }
        if in_class {
            if c == ']' {
                in_class = false;
            } else if c == '[' {
                out.push('\\');
                i += 1;
                out.push(c);
                continue;
            }
            out.push(c);
            i += 1;
            continue;
        }
        match c {
            '[' => {
                in_class = true;
                out.push('[');
                // A leading `]` (or `^]`) is literal in PCRE.
                if b.get(i + 1) == Some(&'^') {
                    out.push('^');
                    i += 1;
                }
                if b.get(i + 1) == Some(&']') {
                    out.push_str(r"\]");
                    i += 1;
                }
            }
            '(' if b.get(i + 1) == Some(&'?') => {
                let next = b.get(i + 2).copied();
                match next {
                    Some('=') | Some('!') => return Err(format!("{php:?} uses look-ahead")),
                    Some('<') if matches!(b.get(i + 3), Some('=') | Some('!')) => {
                        return Err(format!("{php:?} uses look-behind"));
                    }
                    Some('>') => {
                        return Err(format!("{php:?} uses an atomic group"));
                    }
                    Some('<') | Some('P') | Some(':') | Some('i') | Some('m') | Some('s')
                    | Some('x') | Some('-') => out.push('('),
                    _ => {
                        return Err(format!(
                            "{php:?} uses a group the translation does not know"
                        ));
                    }
                }
            }
            '*' | '+' | '?' | '}' if b.get(i + 1) == Some(&'+') => {
                return Err(format!("{php:?} uses a possessive quantifier"));
            }
            c => out.push(c),
        }
        i += 1;
    }
    if anchored {
        out.push(')');
    }
    compile_bounded(&out).map_err(|e| format!("{php:?} does not translate: {e}"))?;
    Ok(out)
}

fn regex_syntax_char(c: char) -> bool {
    regex::escape(&c.to_string()).len() > 1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(php: &str, text: &str) -> bool {
        let p = translate(php).unwrap_or_else(|e| panic!("{e}"));
        regex::Regex::new(&p).expect("compiles").is_match(text)
    }

    #[test]
    fn common_patterns_translate() {
        assert!(matches("/^Cisco IOS/", "Cisco IOS Software"));
        assert!(matches("/^cisco/i", "Cisco"));
        assert!(matches("#Linux\\s+\\d#", "Linux 6"));
        assert!(!matches(r"/\d/", "٣"));
        assert!(matches(r"/v\.\d+\/x/", "v.12/x"));
        assert!(matches(r"/^$/", ""));
        assert!(matches(r"/[\d.]+/", "1.2"));
        assert!(matches(r"/[]a]/", "]"));
        assert!(matches(r"/ab/A", "abc"));
        assert!(!matches(r"/bc/A", "abc"));
        assert!(matches(r"/(?<name>x)y/", "xy"));
        assert!(matches(r"/^(ArubaOS|AOS-CX).*$/s", "ArubaOS\nmore"));
        // Negated classes compile for text and still mean the ASCII complement.
        assert!(matches(r"/^Linux \S+ [0-9]/", "Linux host 5"));
        assert!(matches(r"/^\S\D\W$/", "éa-"));
        assert!(!matches(r"/^\S/", " x"));
        assert!(!matches(r"/^\D/", "7"));
    }

    #[test]
    fn untranslatable_patterns_are_refused() {
        for bad in [
            "no delimiters",
            "/(?=x)/",
            "/(?<!x)y/",
            r"/(a)\1/",
            "/a++/",
            "/x/e",
            "/open",
            "",
        ] {
            assert!(translate(bad).is_err(), "{bad}");
        }
    }
}
