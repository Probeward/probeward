//! The tokens of an ASN.1 module as SMIv1 and SMIv2 use them.
//!
//! The lexer is the first line against hostile input: it works on bytes it has already been
//! told are few (see [`super::Limits`]), never recurses, and turns anything it does not
//! understand into an error with a line number instead of guessing.

use super::{Limits, MibError};

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Tok {
    /// A name: letters, digits, hyphens and underscores, starting with a letter.
    Ident(String),
    /// An integer, signed because ranges and enumerations may be negative.
    Int(i64),
    /// A quoted string, without the quotes and with `""` folded to `"`.
    Str(String),
    /// A `'0A'H` or `'0101'B` literal. Only skipped, never interpreted.
    Bin,
    Assign,
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Semi,
    Bar,
    DotDot,
    Dot,
    Colon,
    /// A character that has no meaning here. Real MIBs have stray ones outside comments; the
    /// definition that holds one fails and the rest of the module is still read.
    Other,
}

#[derive(Clone, Debug)]
pub(crate) struct Token {
    pub tok: Tok,
    pub line: u32,
}

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic()
}

fn is_ident_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'-' || c == b'_'
}

/// Turn module text into tokens. Comments (`--` to the next `--` or the end of the line) are
/// dropped.
pub(crate) fn tokenize(text: &str, limits: &Limits) -> Result<Vec<Token>, MibError> {
    let b = text.as_bytes();
    let mut out: Vec<Token> = Vec::new();
    let mut i = 0usize;
    let mut line = 1u32;
    let err = |line: u32, m: &str| MibError {
        line,
        message: m.to_owned(),
    };
    while i < b.len() {
        let c = b[i];
        match c {
            b'\n' => {
                line = line.saturating_add(1);
                i += 1;
                continue;
            }
            b' ' | b'\t' | b'\r' | 0x0b | 0x0c => {
                i += 1;
                continue;
            }
            _ => {}
        }
        if out.len() >= limits.max_tokens {
            return Err(err(line, "the module has too many tokens"));
        }
        let start_line = line;
        let tok = match c {
            b'-' if b.get(i + 1) == Some(&b'-') => {
                // A comment ends at the next `--` or at the end of the line.
                i += 2;
                while i < b.len() && b[i] != b'\n' {
                    if b[i] == b'-' && b.get(i + 1) == Some(&b'-') {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            b':' if b.get(i + 1) == Some(&b':') && b.get(i + 2) == Some(&b'=') => {
                i += 3;
                Tok::Assign
            }
            b':' => {
                i += 1;
                Tok::Colon
            }
            b'{' => {
                i += 1;
                Tok::LBrace
            }
            b'}' => {
                i += 1;
                Tok::RBrace
            }
            b'(' => {
                i += 1;
                Tok::LParen
            }
            b')' => {
                i += 1;
                Tok::RParen
            }
            b'[' => {
                i += 1;
                Tok::LBracket
            }
            b']' => {
                i += 1;
                Tok::RBracket
            }
            b',' => {
                i += 1;
                Tok::Comma
            }
            b';' => {
                i += 1;
                Tok::Semi
            }
            b'|' => {
                i += 1;
                Tok::Bar
            }
            b'.' if b.get(i + 1) == Some(&b'.') => {
                i += 2;
                // `...` is an extension marker; treat it as a range dot and one more dot.
                Tok::DotDot
            }
            b'.' => {
                i += 1;
                Tok::Dot
            }
            b'"' => {
                i += 1;
                let mut s: Vec<u8> = Vec::new();
                loop {
                    let Some(&ch) = b.get(i) else {
                        return Err(err(start_line, "a string is not closed"));
                    };
                    i += 1;
                    if ch == b'"' {
                        if b.get(i) == Some(&b'"') {
                            if s.len() < limits.max_string_bytes {
                                s.push(b'"');
                            }
                            i += 1;
                            continue;
                        }
                        break;
                    }
                    if ch == b'\n' {
                        line = line.saturating_add(1);
                    }
                    // Only the start of a long text is kept: descriptions are for people.
                    if s.len() < limits.max_string_bytes {
                        s.push(ch);
                    }
                }
                Tok::Str(String::from_utf8_lossy(&s).into_owned())
            }
            b'\'' => {
                i += 1;
                while i < b.len() && b[i] != b'\'' {
                    if b[i] == b'\n' {
                        return Err(err(start_line, "a hex or binary literal is not closed"));
                    }
                    i += 1;
                }
                if i >= b.len() {
                    return Err(err(start_line, "a hex or binary literal is not closed"));
                }
                i += 1;
                if matches!(b.get(i), Some(b'H' | b'h' | b'B' | b'b')) {
                    i += 1;
                }
                Tok::Bin
            }
            b'-' | b'0'..=b'9' => {
                let neg = c == b'-';
                let mut j = i + usize::from(neg);
                let digits_start = j;
                while j < b.len() && b[j].is_ascii_digit() {
                    j += 1;
                }
                if j == digits_start {
                    i += 1;
                    out.push(Token {
                        tok: Tok::Other,
                        line: start_line,
                    });
                    continue;
                }
                let digits = &text[digits_start..j];
                // A number longer than any SMI value is clamped rather than refused: it can
                // only be a range bound, and nothing here depends on its exact value.
                let v: i64 = if digits.len() > 18 {
                    i64::MAX
                } else {
                    digits.parse().unwrap_or(i64::MAX)
                };
                i = j;
                Tok::Int(if neg { -v } else { v })
            }
            c if is_ident_start(c) => {
                let mut j = i + 1;
                while j < b.len() && is_ident_char(b[j]) {
                    // `--` inside a name starts a comment.
                    if b[j] == b'-' && b.get(j + 1) == Some(&b'-') {
                        break;
                    }
                    j += 1;
                }
                // A trailing hyphen is not part of the name.
                let mut end = j;
                while end > i + 1 && b[end - 1] == b'-' {
                    end -= 1;
                }
                let name = &text[i..end];
                if name.len() > limits.max_ident_bytes {
                    return Err(err(start_line, "a name is too long"));
                }
                i = end;
                Tok::Ident(name.to_owned())
            }
            _ => {
                i += 1;
                Tok::Other
            }
        };
        out.push(Token {
            tok,
            line: start_line,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn toks(s: &str) -> Vec<Tok> {
        tokenize(s, &Limits::default())
            .unwrap()
            .into_iter()
            .map(|t| t.tok)
            .collect()
    }

    #[test]
    fn comments_end_at_a_second_double_hyphen_or_the_line() {
        assert_eq!(
            toks("a -- x -- b -- c\nd"),
            vec![
                Tok::Ident("a".into()),
                Tok::Ident("b".into()),
                Tok::Ident("d".into())
            ]
        );
    }

    #[test]
    fn names_numbers_and_punctuation() {
        assert_eq!(
            toks("x OBJECT-TYPE ::= { a(1) -3 }"),
            vec![
                Tok::Ident("x".into()),
                Tok::Ident("OBJECT-TYPE".into()),
                Tok::Assign,
                Tok::LBrace,
                Tok::Ident("a".into()),
                Tok::LParen,
                Tok::Int(1),
                Tok::RParen,
                Tok::Int(-3),
                Tok::RBrace
            ]
        );
    }

    #[test]
    fn a_doubled_quote_in_a_string_is_one_quote() {
        assert_eq!(toks("\"a\"\"b\""), vec![Tok::Str("a\"b".into())]);
    }

    #[test]
    fn stray_characters_become_tokens_the_parser_can_skip() {
        assert_eq!(
            toks("a ~ - é b"),
            vec![
                Tok::Ident("a".into()),
                Tok::Other,
                Tok::Other,
                Tok::Other,
                Tok::Other,
                Tok::Ident("b".into())
            ]
        );
    }

    #[test]
    fn unclosed_strings_are_errors() {
        assert!(tokenize("\"abc", &Limits::default()).is_err());
        assert!(tokenize("'01", &Limits::default()).is_err());
    }
}
