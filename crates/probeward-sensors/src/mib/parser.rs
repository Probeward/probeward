//! A tolerant reader of SMIv2 modules and the SMIv1 constructs still in use.
//!
//! It reads what a sensor needs (object definitions with their syntax, units, access, index
//! and place in the tree; textual conventions with their display hints and enumerations) and
//! skips the rest (compliance statements, notifications, groups, macros). A definition that
//! does not parse is reported and skipped; the rest of the module is still read.
//!
//! Nothing here recurses on input-controlled depth: nested braces and parentheses are skipped
//! with a counter that is capped by [`Limits::max_depth`].

use super::lexer::{Tok, Token, tokenize};
use super::{Limits, MibError};
use std::collections::BTreeMap;

/// One element of `{ parent 3 }`: a name, a number, or both (`iso(1)`).
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct OidElem {
    pub name: Option<String>,
    pub number: Option<u32>,
    /// `Module.name` form.
    pub module: Option<String>,
}

/// What a `SYNTAX` clause or type assignment says, before the type names are looked up.
#[derive(Clone, Debug, PartialEq, Default)]
pub(crate) struct Syntax {
    /// The leading type name: `INTEGER`, `OCTET STRING`, `OBJECT IDENTIFIER`, `BITS`,
    /// `SEQUENCE OF`, `SEQUENCE`, or a type name such as `Gauge32` or `DisplayString`.
    pub base: String,
    /// The row type of a `SEQUENCE OF`.
    pub row_type: Option<String>,
    /// `INTEGER { up(1), down(2) }`.
    pub enums: Vec<(i64, String)>,
    /// The smallest and largest value of a simple range, when there is one.
    pub range: Option<(i64, i64)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Access {
    NotAccessible,
    AccessibleForNotify,
    ReadOnly,
    ReadWrite,
    ReadCreate,
    WriteOnly,
}

impl Access {
    pub fn readable(self) -> bool {
        matches!(
            self,
            Access::ReadOnly | Access::ReadWrite | Access::ReadCreate
        )
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct IndexPart {
    pub name: String,
    pub implied: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct ObjectDef {
    pub syntax: Syntax,
    pub units: Option<String>,
    pub access: Access,
    pub status: String,
    pub description: String,
    pub index: Vec<IndexPart>,
    pub augments: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct TypeDef {
    pub syntax: Syntax,
    pub display_hint: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) enum DefKind {
    /// `name OBJECT IDENTIFIER ::= { ... }`, `MODULE-IDENTITY`, `OBJECT-IDENTITY` and the like.
    Node,
    Object(Box<ObjectDef>),
}

#[derive(Clone, Debug)]
pub(crate) struct Def {
    pub name: String,
    pub kind: DefKind,
    pub oid: Vec<OidElem>,
    pub line: u32,
}

/// A parsed module.
#[derive(Clone, Debug, Default)]
pub struct Module {
    pub name: String,
    /// Imported symbol to the module it comes from. SMIv1 allows one symbol to be imported
    /// twice; the first wins.
    pub(crate) imports: BTreeMap<String, String>,
    pub(crate) defs: Vec<Def>,
    pub(crate) types: BTreeMap<String, TypeDef>,
    /// Problems found while reading, with line numbers.
    pub diagnostics: Vec<MibError>,
}

impl Module {
    /// The modules this one imports from, sorted and without duplicates.
    pub fn imported_modules(&self) -> Vec<String> {
        let mut m: Vec<String> = self.imports.values().cloned().collect();
        m.sort();
        m.dedup();
        m
    }
}

/// Names that open a definition after the defined name.
const DEF_MACROS: &[&str] = &[
    "OBJECT-TYPE",
    "MODULE-IDENTITY",
    "OBJECT-IDENTITY",
    "NOTIFICATION-TYPE",
    "OBJECT-GROUP",
    "NOTIFICATION-GROUP",
    "MODULE-COMPLIANCE",
    "AGENT-CAPABILITIES",
    "TRAP-TYPE",
];

struct P<'a> {
    t: Vec<Token>,
    i: usize,
    limits: &'a Limits,
}

type R<T> = Result<T, MibError>;

impl P<'_> {
    fn line(&self) -> u32 {
        self.t
            .get(self.i)
            .or_else(|| self.t.last())
            .map_or(1, |t| t.line)
    }
    fn err<T>(&self, m: impl Into<String>) -> R<T> {
        Err(MibError {
            line: self.line(),
            message: m.into(),
        })
    }
    fn peek(&self) -> Option<&Tok> {
        self.t.get(self.i).map(|t| &t.tok)
    }
    fn peek_at(&self, n: usize) -> Option<&Tok> {
        self.t.get(self.i + n).map(|t| &t.tok)
    }
    fn next(&mut self) -> Option<Tok> {
        let t = self.t.get(self.i).map(|t| t.tok.clone());
        if t.is_some() {
            self.i += 1;
        }
        t
    }
    fn is_ident(&self, s: &str) -> bool {
        matches!(self.peek(), Some(Tok::Ident(x)) if x == s)
    }
    fn eat_ident(&mut self, s: &str) -> bool {
        if self.is_ident(s) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn eat(&mut self, tok: &Tok) -> bool {
        if self.peek() == Some(tok) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn expect(&mut self, tok: &Tok, what: &str) -> R<()> {
        if self.eat(tok) {
            Ok(())
        } else {
            self.err(format!("expected {what}"))
        }
    }
    fn ident(&mut self, what: &str) -> R<String> {
        match self.next() {
            Some(Tok::Ident(s)) => Ok(s),
            _ => {
                self.i = self.i.saturating_sub(1);
                self.err(format!("expected {what}"))
            }
        }
    }
    fn string(&mut self, what: &str) -> R<String> {
        match self.next() {
            Some(Tok::Str(s)) => Ok(s),
            _ => {
                self.i = self.i.saturating_sub(1);
                self.err(format!("expected {what}"))
            }
        }
    }

    /// Skip a balanced `{ ... }`, `( ... )` or `[ ... ]` group; the opening token is next.
    fn skip_group(&mut self) -> R<()> {
        let mut depth = 0usize;
        loop {
            match self.next() {
                Some(Tok::LBrace | Tok::LParen | Tok::LBracket) => {
                    depth += 1;
                    if depth > self.limits.max_depth {
                        return self.err("brackets are nested too deeply");
                    }
                }
                Some(Tok::RBrace | Tok::RParen | Tok::RBracket) => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Ok(());
                    }
                }
                Some(_) => {}
                None => return self.err("a bracket is not closed"),
            }
        }
    }

    // ------------------------------------------------------------------------ module level

    fn module(&mut self) -> R<Module> {
        let name = self.ident("a module name")?;
        // An optional object identifier after the name: `Name { iso org(3) } DEFINITIONS`.
        if self.peek() == Some(&Tok::LBrace) {
            self.skip_group()?;
        }
        if !self.eat_ident("DEFINITIONS") {
            return self.err("expected DEFINITIONS");
        }
        // Tag defaults.
        while matches!(self.peek(), Some(Tok::Ident(s)) if matches!(s.as_str(), "EXPLICIT" | "IMPLICIT" | "AUTOMATIC" | "TAGS"))
        {
            self.i += 1;
        }
        self.expect(&Tok::Assign, "`::=`")?;
        if !self.eat_ident("BEGIN") {
            return self.err("expected BEGIN");
        }
        let mut m = Module {
            name,
            ..Module::default()
        };
        loop {
            match self.peek() {
                None => {
                    // A module without END is still read as far as it goes.
                    m.diagnostics.push(MibError {
                        line: self.line(),
                        message: "the module has no END".into(),
                    });
                    break;
                }
                Some(Tok::Ident(s)) if s == "END" => {
                    self.i += 1;
                    break;
                }
                Some(Tok::Ident(s)) if s == "EXPORTS" => {
                    self.skip_to_semicolon();
                }
                Some(Tok::Ident(s)) if s == "IMPORTS" => {
                    self.i += 1;
                    if let Err(e) = self.imports(&mut m) {
                        m.diagnostics.push(e);
                        self.skip_to_semicolon();
                    }
                }
                Some(_) => {
                    if m.defs.len() + m.types.len() >= self.limits.max_definitions {
                        return self.err("the module has too many definitions");
                    }
                    let start = self.i;
                    if let Err(e) = self.definition(&mut m) {
                        if m.diagnostics.len() >= self.limits.max_diagnostics {
                            return Err(MibError {
                                line: e.line,
                                message: format!("too many errors, the last: {}", e.message),
                            });
                        }
                        m.diagnostics.push(e);
                        self.resync(start);
                    }
                }
            }
        }
        Ok(m)
    }

    fn skip_to_semicolon(&mut self) {
        while let Some(t) = self.next() {
            if t == Tok::Semi {
                break;
            }
        }
    }

    fn imports(&mut self, m: &mut Module) -> R<()> {
        let mut pending: Vec<String> = Vec::new();
        loop {
            match self.next() {
                Some(Tok::Ident(s)) if s == "FROM" => {
                    let from = self.ident("a module name after FROM")?;
                    // An optional object identifier after the module name.
                    if self.peek() == Some(&Tok::LBrace) {
                        self.skip_group()?;
                    }
                    for sym in pending.drain(..) {
                        if m.imports.len() < self.limits.max_imports {
                            m.imports.entry(sym).or_insert_with(|| from.clone());
                        }
                    }
                }
                Some(Tok::Ident(s)) => pending.push(s),
                Some(Tok::Comma) => {}
                Some(Tok::Semi) => return Ok(()),
                _ => {
                    self.i = self.i.saturating_sub(1);
                    return self.err("unexpected token in IMPORTS");
                }
            }
        }
    }

    /// After a failed definition: move to the next place a definition can start. That is a
    /// name followed by a definition keyword or `::=`, outside any bracket.
    fn resync(&mut self, start: usize) {
        if self.i <= start {
            self.i = start + 1;
        }
        let mut depth = 0usize;
        while let Some(t) = self.peek() {
            match t {
                Tok::LBrace | Tok::LParen | Tok::LBracket => depth += 1,
                Tok::RBrace | Tok::RParen | Tok::RBracket => depth = depth.saturating_sub(1),
                Tok::Ident(s) if depth == 0 => {
                    if s == "END" {
                        return;
                    }
                    let n1 = self.peek_at(1);
                    let starts = match n1 {
                        Some(Tok::Assign) => true,
                        Some(Tok::Ident(k)) => {
                            DEF_MACROS.contains(&k.as_str())
                                || k == "MACRO"
                                || (k == "OBJECT"
                                    && matches!(self.peek_at(2), Some(Tok::Ident(i)) if i == "IDENTIFIER"))
                        }
                        _ => false,
                    };
                    if starts && self.i > start {
                        return;
                    }
                }
                _ => {}
            }
            self.i += 1;
        }
    }

    fn definition(&mut self, m: &mut Module) -> R<()> {
        let line = self.line();
        let name = self.ident("a definition name")?;
        if self.eat(&Tok::Assign) {
            return self.type_assignment(m, name);
        }
        if self.eat_ident("MACRO") {
            return self.skip_macro();
        }
        if self.is_ident("OBJECT")
            && matches!(self.peek_at(1), Some(Tok::Ident(i)) if i == "IDENTIFIER")
        {
            self.i += 2;
            self.expect(&Tok::Assign, "`::=`")?;
            let oid = self.oid_value()?;
            m.defs.push(Def {
                name,
                kind: DefKind::Node,
                oid,
                line,
            });
            return Ok(());
        }
        let macro_name = self.ident("a definition keyword")?;
        match macro_name.as_str() {
            "OBJECT-TYPE" => {
                let obj = self.object_type()?;
                let oid = self.oid_value()?;
                m.defs.push(Def {
                    name,
                    kind: DefKind::Object(Box::new(obj)),
                    oid,
                    line,
                });
                Ok(())
            }
            "TRAP-TYPE" => {
                // SMIv1 trap: ends with a bare number, and has no place in the tree.
                self.skip_to_assign()?;
                match self.next() {
                    Some(Tok::Int(_)) => Ok(()),
                    _ => self.err("expected a trap number"),
                }
            }
            k if DEF_MACROS.contains(&k) => {
                self.skip_to_assign()?;
                let oid = self.oid_value()?;
                m.defs.push(Def {
                    name,
                    kind: DefKind::Node,
                    oid,
                    line,
                });
                Ok(())
            }
            other => self.err(format!("unknown definition keyword `{other}`")),
        }
    }

    /// Skip clauses up to the `::=` of a definition, including bracketed groups.
    fn skip_to_assign(&mut self) -> R<()> {
        loop {
            match self.peek() {
                Some(Tok::Assign) => {
                    self.i += 1;
                    return Ok(());
                }
                Some(Tok::LBrace | Tok::LParen | Tok::LBracket) => self.skip_group()?,
                Some(_) => self.i += 1,
                None => return self.err("a definition has no `::=`"),
            }
        }
    }

    fn skip_macro(&mut self) -> R<()> {
        self.expect(&Tok::Assign, "`::=`")?;
        if !self.eat_ident("BEGIN") {
            return self.err("expected BEGIN in a macro");
        }
        let mut depth = 1usize;
        while let Some(t) = self.next() {
            if let Tok::Ident(s) = t {
                match s.as_str() {
                    "BEGIN" => depth += 1,
                    "END" => {
                        depth -= 1;
                        if depth == 0 {
                            return Ok(());
                        }
                    }
                    _ => {}
                }
            }
        }
        self.err("a macro has no END")
    }

    // ------------------------------------------------------------------------ values

    fn oid_value(&mut self) -> R<Vec<OidElem>> {
        self.expect(&Tok::LBrace, "`{` and an object identifier value")?;
        let mut out = Vec::new();
        loop {
            match self.next() {
                Some(Tok::RBrace) => break,
                Some(Tok::Int(n)) => out.push(OidElem {
                    name: None,
                    number: u32::try_from(n).ok(),
                    module: None,
                }),
                Some(Tok::Ident(first)) => {
                    // `Module.name`
                    let (module, name) = if self.peek() == Some(&Tok::Dot) {
                        self.i += 1;
                        (Some(first), self.ident("a name after `.`")?)
                    } else {
                        (None, first)
                    };
                    let number = if self.peek() == Some(&Tok::LParen) {
                        self.i += 1;
                        let n = match self.next() {
                            Some(Tok::Int(n)) => u32::try_from(n).ok(),
                            _ => return self.err("expected a number in parentheses"),
                        };
                        self.expect(&Tok::RParen, "`)`")?;
                        n
                    } else {
                        None
                    };
                    out.push(OidElem {
                        name: Some(name),
                        number,
                        module,
                    });
                }
                _ => {
                    self.i = self.i.saturating_sub(1);
                    return self.err("unexpected token in an object identifier value");
                }
            }
            if out.len() > self.limits.max_oid_arcs {
                return self.err("an object identifier value is too long");
            }
        }
        if out.is_empty() {
            return self.err("an object identifier value is empty");
        }
        Ok(out)
    }

    // ------------------------------------------------------------------------ syntax

    fn syntax(&mut self) -> R<Syntax> {
        let first = self.ident("a type")?;
        let mut s = Syntax::default();
        match first.as_str() {
            "OCTET" => {
                if !self.eat_ident("STRING") {
                    return self.err("expected STRING after OCTET");
                }
                s.base = "OCTET STRING".into();
            }
            "OBJECT" => {
                if !self.eat_ident("IDENTIFIER") {
                    return self.err("expected IDENTIFIER after OBJECT");
                }
                s.base = "OBJECT IDENTIFIER".into();
            }
            "SEQUENCE" => {
                if self.eat_ident("OF") {
                    s.base = "SEQUENCE OF".into();
                    s.row_type = Some(self.ident("a row type")?);
                } else {
                    s.base = "SEQUENCE".into();
                    if self.peek() == Some(&Tok::LBrace) {
                        self.skip_group()?;
                    }
                }
                return Ok(s);
            }
            "CHOICE" => {
                s.base = "CHOICE".into();
                if self.peek() == Some(&Tok::LBrace) {
                    self.skip_group()?;
                }
                return Ok(s);
            }
            _ => s.base = first,
        }
        // Enumerations or named bits.
        if self.peek() == Some(&Tok::LBrace) {
            s.enums = self.named_numbers()?;
        }
        // A range or size constraint.
        if self.peek() == Some(&Tok::LParen) {
            s.range = self.constraint()?;
        }
        Ok(s)
    }

    fn named_numbers(&mut self) -> R<Vec<(i64, String)>> {
        self.expect(&Tok::LBrace, "`{`")?;
        let mut out = Vec::new();
        loop {
            match self.next() {
                Some(Tok::RBrace) => break,
                Some(Tok::Comma) => {}
                Some(Tok::Ident(name)) => {
                    self.expect(&Tok::LParen, "`(` after a name")?;
                    let n = match self.next() {
                        Some(Tok::Int(n)) => n,
                        _ => return self.err("expected a number"),
                    };
                    self.expect(&Tok::RParen, "`)`")?;
                    if out.len() < self.limits.max_enums {
                        out.push((n, name));
                    }
                }
                _ => {
                    self.i = self.i.saturating_sub(1);
                    return self.err("unexpected token in a list of named numbers");
                }
            }
        }
        Ok(out)
    }

    /// `(0..100)`, `(SIZE (0..255))`, `(1 | 3 | 5..9)`: the overall minimum and maximum of a
    /// plain range. A size constraint gives none.
    fn constraint(&mut self) -> R<Option<(i64, i64)>> {
        let from = self.i;
        self.skip_group()?;
        let toks: Vec<&Tok> = self.t[from..self.i].iter().map(|t| &t.tok).collect();
        if toks.iter().any(|t| matches!(t, Tok::Ident(_))) {
            return Ok(None);
        }
        let nums: Vec<i64> = toks
            .iter()
            .filter_map(|t| match t {
                Tok::Int(n) => Some(*n),
                _ => None,
            })
            .collect();
        Ok(nums.iter().min().copied().zip(nums.iter().max().copied()))
    }

    // ------------------------------------------------------------------------ OBJECT-TYPE

    fn object_type(&mut self) -> R<ObjectDef> {
        let mut syntax: Option<Syntax> = None;
        let mut o = ObjectDef {
            syntax: Syntax::default(),
            units: None,
            access: Access::NotAccessible,
            status: String::new(),
            description: String::new(),
            index: Vec::new(),
            augments: None,
        };
        let mut have_access = false;
        loop {
            if self.peek() == Some(&Tok::Assign) {
                self.i += 1;
                break;
            }
            let kw = self.ident("an OBJECT-TYPE clause")?;
            match kw.as_str() {
                "SYNTAX" => syntax = Some(self.syntax()?),
                "UNITS" => o.units = Some(self.string("a string after UNITS")?),
                "MAX-ACCESS" | "ACCESS" | "MIN-ACCESS" => {
                    let a = self.ident("an access level")?;
                    let acc = match a.as_str() {
                        "not-accessible" => Access::NotAccessible,
                        "accessible-for-notify" => Access::AccessibleForNotify,
                        "read-only" => Access::ReadOnly,
                        "read-write" => Access::ReadWrite,
                        "read-create" => Access::ReadCreate,
                        "write-only" => Access::WriteOnly,
                        _ => return self.err(format!("unknown access `{a}`")),
                    };
                    if kw != "MIN-ACCESS" {
                        o.access = acc;
                        have_access = true;
                    }
                }
                "STATUS" => o.status = self.ident("a status")?,
                "DESCRIPTION" => o.description = clean_text(&self.string("a description")?, 600),
                "REFERENCE" => {
                    self.string("a reference")?;
                }
                "INDEX" => o.index = self.index_list()?,
                "AUGMENTS" => {
                    self.expect(&Tok::LBrace, "`{`")?;
                    o.augments = Some(self.ident("an object name")?);
                    self.expect(&Tok::RBrace, "`}`")?;
                }
                "DEFVAL" => self.skip_group()?,
                other => return self.err(format!("unknown OBJECT-TYPE clause `{other}`")),
            }
        }
        let Some(syntax) = syntax else {
            return self.err("an OBJECT-TYPE has no SYNTAX");
        };
        if !have_access {
            return self.err("an OBJECT-TYPE has no access");
        }
        o.syntax = syntax;
        Ok(o)
    }

    fn index_list(&mut self) -> R<Vec<IndexPart>> {
        self.expect(&Tok::LBrace, "`{` after INDEX")?;
        let mut out = Vec::new();
        let mut implied = false;
        loop {
            match self.next() {
                Some(Tok::RBrace) => break,
                Some(Tok::Comma) => {}
                Some(Tok::Ident(s)) if s == "IMPLIED" => implied = true,
                Some(Tok::Ident(s)) if matches!(s.as_str(), "INTEGER" | "OCTET" | "OBJECT") => {
                    // SMIv1 allows a type in place of an object: `INDEX { INTEGER }`. It names
                    // nothing, so it is skipped with its constraint.
                    if s != "INTEGER" {
                        self.i += 1;
                    }
                    if self.peek() == Some(&Tok::LParen) {
                        self.skip_group()?;
                    }
                }
                Some(Tok::Ident(name)) => {
                    if out.len() < 16 {
                        out.push(IndexPart { name, implied });
                    }
                    implied = false;
                }
                _ => {
                    self.i = self.i.saturating_sub(1);
                    return self.err("unexpected token in INDEX");
                }
            }
        }
        Ok(out)
    }

    // ------------------------------------------------------------------------ types

    fn type_assignment(&mut self, m: &mut Module, name: String) -> R<()> {
        if self.eat_ident("TEXTUAL-CONVENTION") {
            let mut hint = None;
            let syntax = loop {
                let kw = self.ident("a TEXTUAL-CONVENTION clause")?;
                match kw.as_str() {
                    "DISPLAY-HINT" => hint = Some(self.string("a display hint")?),
                    "STATUS" => {
                        self.ident("a status")?;
                    }
                    "DESCRIPTION" | "REFERENCE" => {
                        self.string("a text")?;
                    }
                    "SYNTAX" => break self.syntax()?,
                    other => {
                        return self.err(format!("unknown TEXTUAL-CONVENTION clause `{other}`"));
                    }
                }
            };
            m.types.insert(
                name,
                TypeDef {
                    syntax,
                    display_hint: hint,
                },
            );
            return Ok(());
        }
        // `Counter ::= [APPLICATION 1] IMPLICIT INTEGER (0..4294967295)` and the plain forms.
        if self.peek() == Some(&Tok::LBracket) {
            self.skip_group()?;
        }
        self.eat_ident("IMPLICIT");
        self.eat_ident("EXPLICIT");
        let syntax = self.syntax()?;
        m.types.insert(
            name,
            TypeDef {
                syntax,
                display_hint: None,
            },
        );
        Ok(())
    }
}

/// Collapse white space, drop control characters and keep at most `max` characters.
pub(crate) fn clean_text(s: &str, max: usize) -> String {
    let mut out = String::new();
    let mut space = false;
    for c in s.chars() {
        if c.is_whitespace() {
            space = !out.is_empty();
            continue;
        }
        if c.is_control() {
            continue;
        }
        if space {
            out.push(' ');
            space = false;
        }
        out.push(c);
        if out.chars().count() >= max {
            out.push('…');
            break;
        }
    }
    out
}

/// Read the modules in one text. Files often hold several, one after the other. A lexical
/// error or a missing module header fails the whole text; anything wrong inside a definition
/// is recorded in [`Module::diagnostics`] instead.
pub fn parse_modules(text: &str, limits: &Limits) -> Result<Vec<Module>, MibError> {
    if text.len() > limits.max_module_bytes {
        return Err(MibError {
            line: 0,
            message: format!(
                "the text is {} bytes; the limit is {}",
                text.len(),
                limits.max_module_bytes
            ),
        });
    }
    let t = tokenize(text, limits)?;
    if t.is_empty() {
        return Err(MibError {
            line: 0,
            message: "the text is empty".into(),
        });
    }
    let mut p = P { t, i: 0, limits };
    let mut out = Vec::new();
    while p.i < p.t.len() {
        if out.len() >= limits.max_modules_per_text {
            return p.err("the text holds too many modules");
        }
        out.push(p.module()?);
    }
    Ok(out)
}
