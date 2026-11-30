//! The standard modules that ship inside the binary.
//!
//! They are condensed rewrites of the object definitions of IETF modules (RFC 1213, 2578, 2579,
//! 2863, 3418, 3433, 3411, 4001, 6933 and 2790), which the IETF allows to be redistributed. They
//! carry the names, numbers, types, units and named values; descriptions and macros are left
//! out. Vendor modules are never bundled: a user supplies them.

/// Each text holds one or more modules.
pub(crate) const SOURCES: &[(&str, &str)] = &[
    ("base", include_str!("../../mibs/base.mib")),
    ("standard", include_str!("../../mibs/standard.mib")),
];
