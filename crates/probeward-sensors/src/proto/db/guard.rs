//! The check every query goes through before it is sent.
//!
//! The real protection is on the server: a read-only transaction where the engine has one, and
//! an account that may only read. This check is the second line. It refuses what a monitoring
//! query never needs and what a read-only transaction does not stop on every engine: more than one
//! statement, statements that write, `SELECT ... INTO`, and for SQL Server (which has no
//! read-only transaction) every statement keyword that changes something, wherever it appears
//! outside a string, a quoted name or a comment.
//!
//! It reads the query the way the engine does, so a keyword inside a string, a quoted name or a
//! comment is not mistaken for code, and a quote that the engine would escape does not end the
//! string early.

use super::Engine;
use std::fmt;

/// The longest query the sensors accept, in characters.
pub const MAX_QUERY_CHARS: usize = 8000;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct QueryError(pub String);

impl fmt::Display for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn refuse<T>(m: impl Into<String>) -> Result<T, QueryError> {
    Err(QueryError(m.into()))
}

#[derive(Debug, PartialEq)]
enum Tok {
    Word(String),
    Semi,
    Punct(char),
}

/// Words that start a statement a monitoring sensor may send, per engine.
fn may_start(engine: Engine, word: &str) -> bool {
    match engine {
        Engine::Postgres => matches!(word, "select" | "with" | "values" | "table"),
        Engine::MySql => matches!(
            word,
            "select" | "with" | "values" | "table" | "show" | "describe" | "desc" | "explain"
        ),
        Engine::MsSql => matches!(word, "select" | "with"),
    }
}

/// Words SQL Server must not see anywhere in the text, because a batch there can run another
/// statement after the first without a separator.
const MSSQL_FORBIDDEN: &[&str] = &[
    "insert",
    "update",
    "delete",
    "merge",
    "drop",
    "alter",
    "create",
    "truncate",
    "grant",
    "revoke",
    "deny",
    "exec",
    "execute",
    "begin",
    "commit",
    "rollback",
    "save",
    "use",
    "set",
    "shutdown",
    "kill",
    "backup",
    "restore",
    "dbcc",
    "reconfigure",
    "waitfor",
    "openrowset",
    "opendatasource",
    "openquery",
    "bulk",
    "readtext",
    "writetext",
    "updatetext",
    "declare",
    "if",
    "while",
    "goto",
    "print",
    "raiserror",
    "throw",
    "checkpoint",
];

/// Check `text` for `engine` and return what is to be sent: the same text without its trailing
/// semicolons. Errors say what is wrong in a sentence a person can act on.
pub fn prepare_query(engine: Engine, text: &str) -> Result<String, QueryError> {
    let text = text.trim();
    if text.is_empty() {
        return refuse("the query is empty");
    }
    if text.chars().count() > MAX_QUERY_CHARS {
        return refuse(format!(
            "the query is longer than {MAX_QUERY_CHARS} characters"
        ));
    }
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return refuse("the query contains a control character");
    }
    let tokens = tokenise(engine, text)?;

    // Trailing semicolons are allowed (and removed); a semicolon anywhere else is a second
    // statement.
    let mut end = tokens.len();
    let mut cut = text.len();
    while end > 0 && tokens[end - 1].1 == Tok::Semi {
        cut = tokens[end - 1].0;
        end -= 1;
    }
    let code = &tokens[..end];
    if code.iter().any(|(_, t)| *t == Tok::Semi) {
        return refuse("only one statement is allowed; remove the `;` between statements");
    }
    let mut words = code.iter().filter_map(|(_, t)| match t {
        Tok::Word(w) => Some(w.as_str()),
        _ => None,
    });
    let Some(first) = words.next() else {
        return refuse("the query has no statement in it");
    };
    // `(select ...) union (select ...)` starts with a parenthesis; the word after it decides.
    if !may_start(engine, first) {
        let allowed = match engine {
            Engine::Postgres => "SELECT, WITH, VALUES or TABLE",
            Engine::MySql => "SELECT, WITH, VALUES, TABLE, SHOW, DESCRIBE or EXPLAIN",
            Engine::MsSql => "SELECT or WITH",
        };
        return refuse(format!(
            "only a read-only statement is accepted: the query must start with {allowed}, not `{}`",
            first.to_ascii_uppercase()
        ));
    }
    for w in std::iter::once(first).chain(words) {
        if w == "into" {
            return refuse(
                "`INTO` is not accepted: it makes the statement write a table or a file",
            );
        }
        if engine == Engine::MsSql && MSSQL_FORBIDDEN.contains(&w) {
            return refuse(format!(
                "`{}` is not accepted in a SQL Server query: SQL Server has no read-only \
                 transaction, so the sensor refuses every statement keyword that changes \
                 something or controls the batch",
                w.to_ascii_uppercase()
            ));
        }
    }
    Ok(text[..cut].trim_end().to_owned())
}

fn is_word_start(c: char) -> bool {
    c.is_alphabetic() || c == '_'
}
fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '$' | '#' | '@')
}

/// The code tokens of `text` with the byte offset each starts at.
fn tokenise(engine: Engine, text: &str) -> Result<Vec<(usize, Tok)>, QueryError> {
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let n = chars.len();
    let at = |i: usize| chars.get(i).map(|(_, c)| *c);
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        let (pos, c) = chars[i];
        match c {
            c if c.is_whitespace() => i += 1,
            '-' if at(i + 1) == Some('-')
                && (engine != Engine::MySql
                    || at(i + 2).is_none_or(|n| n.is_whitespace() || n.is_control())) =>
            {
                while i < n && at(i) != Some('\n') {
                    i += 1;
                }
            }
            '#' if engine == Engine::MySql => {
                while i < n && at(i) != Some('\n') {
                    i += 1;
                }
            }
            '/' if at(i + 1) == Some('*') => {
                // MySQL runs the text of `/*! ... */` as code.
                if engine == Engine::MySql && matches!(at(i + 2), Some('!')) {
                    return refuse("a MySQL executable comment (`/*! ... */`) is not accepted");
                }
                let nested = engine != Engine::MySql;
                let mut depth = 1;
                i += 2;
                loop {
                    match (at(i), at(i + 1)) {
                        (None, _) => return refuse("a comment is not closed"),
                        (Some('*'), Some('/')) => {
                            depth -= 1;
                            i += 2;
                            if depth == 0 {
                                break;
                            }
                        }
                        (Some('/'), Some('*')) if nested => {
                            depth += 1;
                            i += 2;
                        }
                        _ => i += 1,
                    }
                }
            }
            '\'' => {
                let backslash = engine == Engine::MySql
                    || (engine == Engine::Postgres && is_escape_string(&chars, i));
                i = skip_quoted(&chars, i, '\'', backslash, "a string")?;
            }
            '"' => {
                // A string in MySQL, a quoted name elsewhere.
                i = skip_quoted(&chars, i, '"', engine == Engine::MySql, "a quoted name")?;
            }
            '`' if engine == Engine::MySql => {
                i = skip_quoted(&chars, i, '`', false, "a quoted name")?;
            }
            '[' if engine == Engine::MsSql => {
                i = skip_quoted_until(&chars, i, ']')?;
            }
            '$' if engine == Engine::Postgres && !prev_is_word(&chars, i) => {
                match dollar_tag(&chars, i) {
                    Some(tag) => i = skip_dollar(&chars, i, &tag)?,
                    None => {
                        out.push((pos, Tok::Punct('$')));
                        i += 1;
                    }
                }
            }
            ';' => {
                out.push((pos, Tok::Semi));
                i += 1;
            }
            c if is_word_start(c) || (matches!(c, '@' | '#') && engine == Engine::MsSql) => {
                let start = i;
                i += 1;
                while i < n && is_word_char(chars[i].1) {
                    i += 1;
                }
                let word: String = chars[start..i]
                    .iter()
                    .map(|(_, c)| c.to_ascii_lowercase())
                    .collect();
                out.push((pos, Tok::Word(word)));
            }
            c => {
                // Digits and operators. A number glued to letters (`1e5`) is not a word.
                if c.is_alphanumeric() {
                    while i < n && is_word_char(chars[i].1) {
                        i += 1;
                    }
                } else {
                    i += 1;
                }
                out.push((pos, Tok::Punct(c)));
            }
        }
    }
    Ok(out)
}

/// `E'...'`: PostgreSQL's string with backslash escapes. The `E` must stand alone.
fn is_escape_string(chars: &[(usize, char)], quote: usize) -> bool {
    quote > 0
        && matches!(chars[quote - 1].1, 'e' | 'E')
        && (quote < 2 || !is_word_char(chars[quote - 2].1))
}

fn prev_is_word(chars: &[(usize, char)], i: usize) -> bool {
    i > 0 && is_word_char(chars[i - 1].1)
}

/// Step over a quoted run that starts at `open` and return the index after it. The quote is
/// escaped by doubling it, and by a backslash where the engine does that.
fn skip_quoted(
    chars: &[(usize, char)],
    open: usize,
    quote: char,
    backslash: bool,
    what: &str,
) -> Result<usize, QueryError> {
    let mut i = open + 1;
    while i < chars.len() {
        let c = chars[i].1;
        if backslash && c == '\\' {
            i += 2;
        } else if c == quote {
            if chars.get(i + 1).map(|(_, c)| *c) == Some(quote) {
                i += 2;
            } else {
                return Ok(i + 1);
            }
        } else {
            i += 1;
        }
    }
    refuse(format!("{what} is not closed"))
}

/// `[name]` in T-SQL: `]]` is a closing bracket inside the name.
fn skip_quoted_until(
    chars: &[(usize, char)],
    open: usize,
    close: char,
) -> Result<usize, QueryError> {
    skip_quoted(chars, open, close, false, "a bracketed name")
}

/// The tag of a dollar quote that starts at `i` (`$$` or `$tag$`), if there is one.
fn dollar_tag(chars: &[(usize, char)], i: usize) -> Option<String> {
    let mut j = i + 1;
    let mut tag = String::new();
    while let Some((_, c)) = chars.get(j) {
        match *c {
            '$' => return Some(tag),
            c if (c.is_alphabetic() || c == '_') || (!tag.is_empty() && c.is_alphanumeric()) => {
                tag.push(c);
                j += 1;
            }
            _ => return None,
        }
    }
    None
}

fn skip_dollar(chars: &[(usize, char)], open: usize, tag: &str) -> Result<usize, QueryError> {
    let marker: Vec<char> = format!("${tag}$").chars().collect();
    let mut i = open + marker.len();
    while i + marker.len() <= chars.len() {
        if chars[i..i + marker.len()]
            .iter()
            .map(|(_, c)| *c)
            .eq(marker.iter().copied())
        {
            return Ok(i + marker.len());
        }
        i += 1;
    }
    refuse("a dollar-quoted string is not closed")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(e: Engine, q: &str) -> String {
        prepare_query(e, q).unwrap_or_else(|m| panic!("{q:?} was refused: {m}"))
    }
    fn bad(e: Engine, q: &str) -> String {
        match prepare_query(e, q) {
            Ok(r) => panic!("{q:?} was accepted as {r:?}"),
            Err(m) => m.0,
        }
    }

    const ALL: [Engine; 3] = [Engine::Postgres, Engine::MySql, Engine::MsSql];

    #[test]
    fn plain_selects_pass_on_every_engine_and_lose_trailing_semicolons() {
        for e in ALL {
            assert_eq!(ok(e, "SELECT 1"), "SELECT 1");
            assert_eq!(
                ok(e, "  select count(*) from t ;; "),
                "select count(*) from t"
            );
            assert_eq!(
                ok(e, "WITH a AS (SELECT 1 AS x) SELECT x FROM a"),
                "WITH a AS (SELECT 1 AS x) SELECT x FROM a"
            );
            assert_eq!(
                ok(e, "(SELECT 1) UNION (SELECT 2)"),
                "(SELECT 1) UNION (SELECT 2)"
            );
            assert_eq!(ok(e, "select 1 -- note"), "select 1 -- note");
            assert_eq!(ok(e, "select 1; -- note"), "select 1");
        }
    }

    #[test]
    fn other_statements_are_refused() {
        for e in ALL {
            for q in [
                "DELETE FROM t",
                "update t set a = 1",
                "insert into t values (1)",
                "drop table t",
                "create table t (a int)",
                "call p()",
                "set x = 1",
                "begin",
                "commit",
            ] {
                assert!(bad(e, q).contains("must start with"), "{e:?} {q}");
            }
        }
        assert!(bad(Engine::Postgres, "show server_version").contains("must start with"));
        ok(Engine::MySql, "show status like 'Threads_connected'");
        ok(Engine::MySql, "describe t");
        assert!(bad(Engine::MsSql, "exec sp_who").contains("must start with"));
        assert!(bad(Engine::MsSql, "").contains("empty"));
    }

    #[test]
    fn two_statements_and_select_into_are_refused() {
        for e in ALL {
            assert!(bad(e, "select 1; select 2").contains("one statement"));
            assert!(bad(e, "select 1; drop table t").contains("one statement"));
            assert!(bad(e, "select a into b from t").contains("INTO"));
            assert!(bad(e, "select 1 into outfile '/tmp/x'").contains("INTO"));
        }
    }

    #[test]
    fn sql_server_refuses_a_second_statement_without_a_separator() {
        for q in [
            "select 1 delete from t",
            "with x as (select 1 a) delete from x",
            "select 1 update t set a = 1",
            "select 1 exec xp_cmdshell 'dir'",
            "select * from openrowset('x','y','z')",
            "select 1 waitfor delay '00:01'",
            "select 1 declare @x int",
            "select 1 set nocount on",
        ] {
            assert!(bad(Engine::MsSql, q).contains("SQL Server query"), "{q}");
        }
        // The same words are fine as names, text and in comments.
        ok(
            Engine::MsSql,
            "select [update], \"delete\", 'drop table t' from t",
        );
        ok(Engine::MsSql, "select 1 /* delete */ -- drop\n from t");
        ok(
            Engine::MsSql,
            "select update_time, created_at, @@trancount from t",
        );
        // And fine on the engines whose read-only transaction stops them anyway.
        ok(Engine::Postgres, "select a from t for update");
    }

    #[test]
    fn strings_names_and_comments_hide_their_content() {
        for e in ALL {
            ok(e, "select ';' as semi");
            ok(e, "select 'it''s; fine'");
            ok(e, "select 1 /* ; drop table t; */");
        }
        ok(Engine::Postgres, "select \"into\" from t");
        ok(Engine::MySql, "select `into` from t");
        ok(Engine::MsSql, "select [into] from t");
        ok(Engine::Postgres, "select $$ ; drop table t; $$");
        ok(Engine::Postgres, "select $q$ ; into $q$");
        ok(Engine::Postgres, "select /* a /* nested */ ; */ 1");
        ok(Engine::Postgres, "select E'a\\'; b'");
    }

    #[test]
    fn a_backslash_ends_a_string_only_where_the_engine_says_so() {
        // MySQL reads `'a\'' ; drop ...` as one string, then a second statement.
        assert!(bad(Engine::MySql, "select 'a\\''; drop table t").contains("one statement"));
        // PostgreSQL's plain string ends at the second quote: `;` and `drop` are code.
        assert!(bad(Engine::Postgres, "select 'a\\'; drop table t; --").contains("one statement"));
        // T-SQL has no backslash escape either.
        assert!(bad(Engine::MsSql, "select 'a\\'; drop table t; --").contains("one statement"));
    }

    #[test]
    fn unterminated_text_and_odd_characters_are_refused() {
        for e in ALL {
            assert!(bad(e, "select 'abc").contains("not closed"));
            assert!(bad(e, "select 1 /* abc").contains("not closed"));
            assert!(bad(e, "select 1\0").contains("control character"));
        }
        assert!(bad(Engine::MySql, "select 1 /*!50000 into outfile 'x' */").contains("executable"));
        assert!(bad(Engine::MySql, "select 1 #; drop\n; drop table t").contains("one statement"));
        let long = format!("select '{}'", "a".repeat(MAX_QUERY_CHARS));
        assert!(bad(Engine::Postgres, &long).contains("longer than"));
    }
}
