//! Expanding an address range and fingerprinting it with bounded concurrency.

use super::enrich::enrich;
use super::fingerprint::{DiscoveryRequest, Fingerprint, fingerprint};
use super::proposal::{DiscoveryProposal, propose};
use crate::proto::Clients;
use crate::registry::Registry;
use crate::templates::Templates;
use futures::StreamExt;
use ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr};

/// No scan covers more addresses than this, whatever the caller asks for.
pub const HARD_MAX_HOSTS: usize = 65_536;

#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
pub enum RangeError {
    #[error("`{0}` is not an address or a CIDR range such as 192.0.2.0/24")]
    Invalid(String),
    #[error("{0} is an IPv6 range; only IPv4 ranges can be scanned in this release")]
    Ipv6(String),
    #[error("{range} holds {hosts} addresses, more than the limit of {limit}")]
    TooLarge {
        range: String,
        hosts: u64,
        limit: usize,
    },
}

/// The host addresses of a CIDR range (or a single address). The network and broadcast
/// addresses are left out for ranges of /30 and larger. The result is never longer than
/// `max_hosts` (itself capped at [`HARD_MAX_HOSTS`]): a bigger range is an error, not a
/// silently truncated scan.
pub fn expand_range(range: &str, max_hosts: usize) -> Result<Vec<IpAddr>, RangeError> {
    let limit = max_hosts.min(HARD_MAX_HOSTS);
    let range = range.trim();
    let net: IpNet = match range.parse::<IpNet>() {
        Ok(n) => n,
        Err(_) => range
            .parse::<IpAddr>()
            .map(IpNet::from)
            .map_err(|_| RangeError::Invalid(range.to_owned()))?,
    };
    let IpNet::V4(net) = net else {
        return Err(RangeError::Ipv6(range.to_owned()));
    };
    let prefix = net.prefix_len();
    let total: u64 = 1u64 << (32 - u32::from(prefix));
    let hosts = if prefix >= 31 { total } else { total - 2 };
    if hosts > limit as u64 {
        return Err(RangeError::TooLarge {
            range: range.to_owned(),
            hosts,
            limit,
        });
    }
    let base = u32::from(net.network());
    let (first, last) = if prefix >= 31 {
        (base, base + (total as u32 - 1))
    } else {
        (base + 1, base + total as u32 - 2)
    };
    Ok((first..=last)
        .map(|n| IpAddr::V4(Ipv4Addr::from(n)))
        .collect())
}

/// One scanned address.
#[derive(Clone, PartialEq, Debug)]
pub struct ScanResult {
    pub fingerprint: Fingerprint,
    pub proposal: DiscoveryProposal,
}

/// Fingerprint every address with at most `concurrency` probes in flight and hand each
/// result to `sink` as it completes. Results are not ordered.
pub async fn scan_each(
    clients: &Clients,
    templates: &Templates,
    registry: &Registry,
    addresses: Vec<IpAddr>,
    base: &DiscoveryRequest,
    concurrency: usize,
    mut sink: impl FnMut(ScanResult),
) {
    let concurrency = concurrency.clamp(1, 256);
    let mut results = futures::stream::iter(addresses)
        .map(|address| {
            let mut req = base.clone();
            req.address = address;
            async move {
                let mut fp = fingerprint(clients, &req).await;
                enrich(clients, &req, templates, &mut fp).await;
                let proposal = propose(templates, registry, &fp);
                ScanResult {
                    fingerprint: fp,
                    proposal,
                }
            }
        })
        .buffer_unordered(concurrency);
    while let Some(r) = results.next().await {
        sink(r);
    }
}

/// Scan a range and return only the addresses that answered, in address order.
pub async fn scan(
    clients: &Clients,
    templates: &Templates,
    registry: &Registry,
    addresses: Vec<IpAddr>,
    base: &DiscoveryRequest,
    concurrency: usize,
) -> Vec<ScanResult> {
    let mut out = Vec::new();
    scan_each(
        clients,
        templates,
        registry,
        addresses,
        base,
        concurrency,
        |r| {
            if r.fingerprint.responded() {
                out.push(r);
            }
        },
    )
    .await;
    out.sort_by_key(|r| r.fingerprint.address);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slash_30_has_two_hosts() {
        let hosts = expand_range("192.0.2.0/30", 10).unwrap_or_default();
        assert_eq!(
            hosts,
            vec![
                "192.0.2.1"
                    .parse::<IpAddr>()
                    .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                "192.0.2.2"
                    .parse::<IpAddr>()
                    .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ]
        );
    }

    #[test]
    fn single_address_and_point_to_point() {
        assert_eq!(expand_range("192.0.2.9", 1).map(|v| v.len()), Ok(1));
        assert_eq!(expand_range("192.0.2.9/32", 1).map(|v| v.len()), Ok(1));
        assert_eq!(expand_range("192.0.2.8/31", 2).map(|v| v.len()), Ok(2));
    }

    #[test]
    fn upper_bound_is_enforced() {
        assert!(matches!(
            expand_range("10.0.0.0/16", 1000),
            Err(RangeError::TooLarge {
                hosts: 65_534,
                limit: 1000,
                ..
            })
        ));
        // The hard ceiling wins over a larger request.
        assert!(matches!(
            expand_range("10.0.0.0/8", usize::MAX),
            Err(RangeError::TooLarge {
                limit: HARD_MAX_HOSTS,
                ..
            })
        ));
        assert_eq!(expand_range("10.0.0.0/24", 254).map(|v| v.len()), Ok(254));
        assert!(expand_range("10.0.0.0/24", 253).is_err());
    }

    #[test]
    fn bad_input() {
        assert!(matches!(
            expand_range("nonsense", 10),
            Err(RangeError::Invalid(_))
        ));
        assert!(matches!(
            expand_range("2001:db8::/120", 1000),
            Err(RangeError::Ipv6(_))
        ));
        assert!(matches!(
            expand_range("192.0.2.0/33", 10),
            Err(RangeError::Invalid(_))
        ));
    }
}
