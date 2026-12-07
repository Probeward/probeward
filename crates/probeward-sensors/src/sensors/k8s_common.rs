//! What the Kubernetes sensors share: the connection parameters, their checks, and the wording of
//! lists of names in messages. The API itself is in [`crate::proto::kube`].

use super::web_common::validate_fingerprint;
use crate::error::ProtoError;
use crate::proto::kube::{self, KubeEndpoint};
use crate::registry::ParamError;
use crate::sensor::PollContext;

pub(crate) fn default_port() -> u16 {
    kube::DEFAULT_PORT
}

pub(crate) fn default_true() -> bool {
    true
}

/// The checks every Kubernetes sensor makes on `port`, `tls_fingerprint` and, when it has one,
/// `namespace`.
pub(crate) fn validate_connection(
    port: u16,
    tls_fingerprint: &Option<String>,
    namespace: Option<&str>,
) -> Result<(), ParamError> {
    if port == 0 {
        return Err(ParamError::field("port", "must be between 1 and 65535"));
    }
    validate_fingerprint("tls_fingerprint", tls_fingerprint)?;
    if let Some(ns) = namespace {
        kube::validate_namespace(ns).map_err(|m| ParamError::field("namespace", m))?;
    }
    Ok(())
}

/// The endpoint of a poll: the device, its inherited `kubernetes` credential and the sensor's
/// connection parameters.
pub(crate) fn endpoint(
    ctx: &PollContext,
    port: u16,
    verify_tls: bool,
    tls_fingerprint: &Option<String>,
) -> Result<KubeEndpoint, ProtoError> {
    KubeEndpoint::for_poll(ctx, port, verify_tls, tls_fingerprint)
}

/// `a, b, c and 4 more`: names for a message, sorted so that the message does not change when
/// the API lists the same things in another order.
pub(crate) fn names(mut items: Vec<String>, max: usize) -> String {
    items.sort_unstable();
    let total = items.len();
    let shown: Vec<String> = items.into_iter().take(max).collect();
    match total.saturating_sub(shown.len()) {
        0 => shown.join(", "),
        rest => format!("{} and {rest} more", shown.join(", ")),
    }
}

/// `1 pod`, `2 pods`.
pub(crate) fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_sorted_and_cut() {
        assert_eq!(names(vec!["b".into(), "a".into()], 5), "a, b");
        assert_eq!(
            names(vec!["d".into(), "c".into(), "b".into(), "a".into()], 2),
            "a, b and 2 more"
        );
        assert_eq!(names(Vec::new(), 3), "");
        assert_eq!(count(1, "node", "nodes"), "1 node");
        assert_eq!(count(0, "node", "nodes"), "0 nodes");
    }

    #[test]
    fn connection_parameters_are_checked() {
        assert!(validate_connection(6443, &None, Some("pwlab")).is_ok());
        assert_eq!(
            validate_connection(0, &None, None)
                .expect_err("port")
                .field
                .as_deref(),
            Some("port")
        );
        assert_eq!(
            validate_connection(6443, &Some("nope".into()), None)
                .expect_err("pin")
                .field
                .as_deref(),
            Some("tls_fingerprint")
        );
        assert_eq!(
            validate_connection(6443, &None, Some("Bad/NS"))
                .expect_err("ns")
                .field
                .as_deref(),
            Some("namespace")
        );
    }
}
