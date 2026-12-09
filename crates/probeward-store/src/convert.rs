//! Conversions between model types and their column representations. Kept in one place so the
//! strings written by one repository are the strings read by another.

use crate::error::{Error, Result};
use ipnetwork::IpNetwork;
use probeward_model::{FailureKind, Freshness, Health};
use std::net::IpAddr;

pub(crate) fn health_str(h: Health) -> &'static str {
    match h {
        Health::Up => "up",
        Health::Warning => "warning",
        Health::Down => "down",
    }
}

pub(crate) fn health_from_str(s: &str) -> Result<Health> {
    Ok(match s {
        "up" => Health::Up,
        "warning" => Health::Warning,
        "down" => Health::Down,
        other => return Err(Error::decode("health", format!("unknown value {other:?}"))),
    })
}

pub(crate) fn health_code(h: Health) -> i16 {
    match h {
        Health::Up => 0,
        Health::Warning => 1,
        Health::Down => 2,
    }
}

pub(crate) fn health_from_code(c: i16) -> Result<Health> {
    Ok(match c {
        0 => Health::Up,
        1 => Health::Warning,
        2 => Health::Down,
        other => return Err(Error::decode("health code", other)),
    })
}

pub(crate) fn freshness_str(f: Freshness) -> &'static str {
    match f {
        Freshness::Fresh => "fresh",
        Freshness::CollectionFailure => "collection_failure",
        Freshness::Unknown => "unknown",
    }
}

pub(crate) fn freshness_from_str(s: &str) -> Result<Freshness> {
    Ok(match s {
        "fresh" => Freshness::Fresh,
        "collection_failure" => Freshness::CollectionFailure,
        "unknown" => Freshness::Unknown,
        other => {
            return Err(Error::decode(
                "freshness",
                format!("unknown value {other:?}"),
            ));
        }
    })
}

/// Outcome codes stored in `scans.outcome`. 0 is success; the rest are failure kinds.
pub(crate) fn failure_code(k: FailureKind) -> i16 {
    match k {
        FailureKind::Timeout => 1,
        FailureKind::Unreachable => 2,
        FailureKind::AuthFailed => 3,
        FailureKind::Protocol => 4,
        FailureKind::Config => 5,
        FailureKind::Internal => 6,
        FailureKind::CredentialUnavailable => 7,
    }
}

pub(crate) fn failure_from_code(c: i16) -> Result<FailureKind> {
    Ok(match c {
        1 => FailureKind::Timeout,
        2 => FailureKind::Unreachable,
        3 => FailureKind::AuthFailed,
        4 => FailureKind::Protocol,
        5 => FailureKind::Config,
        6 => FailureKind::Internal,
        7 => FailureKind::CredentialUnavailable,
        other => return Err(Error::decode("outcome code", other)),
    })
}

pub(crate) fn inet(ip: IpAddr) -> IpNetwork {
    IpNetwork::from(ip)
}

pub(crate) fn ip(net: IpNetwork) -> IpAddr {
    net.ip()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_round_trip() {
        for h in [Health::Up, Health::Warning, Health::Down] {
            assert_eq!(health_from_code(health_code(h)).ok(), Some(h));
            assert_eq!(health_from_str(health_str(h)).ok(), Some(h));
        }
        for f in [
            Freshness::Fresh,
            Freshness::CollectionFailure,
            Freshness::Unknown,
        ] {
            assert_eq!(freshness_from_str(freshness_str(f)).ok(), Some(f));
        }
        for k in [
            FailureKind::Timeout,
            FailureKind::Unreachable,
            FailureKind::AuthFailed,
            FailureKind::Protocol,
            FailureKind::Config,
            FailureKind::Internal,
            FailureKind::CredentialUnavailable,
        ] {
            assert_eq!(failure_from_code(failure_code(k)).ok(), Some(k));
        }
        assert!(failure_from_code(0).is_err());
    }

    #[test]
    fn strings_match_serde_names() {
        let h = serde_json::to_value(Health::Warning).ok();
        assert_eq!(h.as_ref().and_then(|v| v.as_str()), Some("warning"));
        let f = serde_json::to_value(Freshness::CollectionFailure).ok();
        assert_eq!(
            f.as_ref().and_then(|v| v.as_str()),
            Some("collection_failure")
        );
    }
}
