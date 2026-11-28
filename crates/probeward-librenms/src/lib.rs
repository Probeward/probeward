//! Converts LibreNMS device definitions into Probeward device templates.
//!
//! Nothing from LibreNMS ships with Probeward. The administrator points the importer at their
//! own LibreNMS checkout; the templates are generated on their machine, carry the name and
//! version of what they were made from, and live in the server's template directory, apart
//! from the shipped templates, which they can never replace.
//!
//! The conversion is deliberately strict: whatever cannot be converted with the same meaning
//! (PHP discovery code, a regular expression the `regex` crate cannot run, a MIB name that
//! does not resolve) is left out and reported with the reason, never approximated.

pub mod convert;
pub mod import;
pub mod mib;
pub mod pcre;
pub mod report;

pub use convert::{Checkout, Conversion, convert_all, convert_os};
pub use import::{ImportOptions, ImportPlan, PlannedFile, apply, plan};
pub use report::{ImportReport, Item, OsReport, Status};

/// The template id for a converted operating system.
pub fn template_id(os: &str) -> String {
    format!("device.librenms.{os}")
}
