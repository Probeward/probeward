//! Reading MIB files, so that a user can pick objects and have sensors made for them.
//!
//! The pieces:
//!
//! - [`parser`] reads SMIv2 modules and the SMIv1 constructs still in use, tolerating what it
//!   does not need and reporting what it cannot read.
//! - [`MibSet`] holds the modules of one request together with the built-in standard modules
//!   they import from, resolves names to object identifiers, and lists the scalars and tables
//!   as a [`Catalogue`].
//! - [`draft`] turns a choice from the catalogue into the parameters of `snmp_custom_oid` and
//!   `snmp_custom_table` sensors, with names, units, scales and state names filled in.
//!
//! The text comes from a user, so every stage is bounded by [`Limits`]: the size of the text,
//! the number of tokens, definitions, imports and arcs, and the depth of nesting and of name
//! resolution. Nothing here panics on input, recurses on input-controlled depth, or touches
//! the file system.

mod builtin;
pub mod draft;
mod lexer;
mod parser;
mod set;
mod units;

pub use parser::{Module, parse_modules};
pub use set::{
    Catalogue, Column, MibSet, ModuleInfo, ObjectClass, ObjectRef, Scalar, StateName, Table,
};

use serde::{Deserialize, Serialize};
use std::fmt;

/// A problem in a MIB text, with the line it was found on (0 when it is about the whole text).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MibError {
    pub line: u32,
    pub message: String,
}

impl fmt::Display for MibError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            f.write_str(&self.message)
        } else {
            write!(f, "line {}: {}", self.line, self.message)
        }
    }
}

impl std::error::Error for MibError {}

/// How much a MIB text may ask of the reader.
#[derive(Clone, Debug)]
pub struct Limits {
    /// Bytes of one text (a file may hold several modules).
    pub max_module_bytes: usize,
    pub max_tokens: usize,
    /// Bytes kept of one quoted string; the rest is read and dropped.
    pub max_string_bytes: usize,
    pub max_ident_bytes: usize,
    /// Nesting of braces and parentheses.
    pub max_depth: usize,
    /// Object and type definitions per module.
    pub max_definitions: usize,
    /// Errors recorded in one module before the reader gives up on it.
    pub max_diagnostics: usize,
    pub max_imports: usize,
    /// Elements of one object identifier value.
    pub max_oid_arcs: usize,
    /// Entries of one enumeration.
    pub max_enums: usize,
    pub max_modules_per_text: usize,
    /// Modules a [`MibSet`] holds besides the built-in ones.
    pub max_modules: usize,
    /// Names followed while resolving one object identifier.
    pub max_chain: usize,
    /// Bytes of all texts of one request.
    pub max_total_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_module_bytes: 4 * 1024 * 1024,
            max_tokens: 800_000,
            max_string_bytes: 8 * 1024,
            max_ident_bytes: 128,
            max_depth: 32,
            max_definitions: 40_000,
            max_diagnostics: 100,
            max_imports: 4_000,
            max_oid_arcs: 64,
            max_enums: 512,
            max_modules_per_text: 16,
            max_modules: 40,
            max_chain: 200,
            max_total_bytes: 12 * 1024 * 1024,
        }
    }
}
