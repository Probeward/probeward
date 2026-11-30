use crate::proto::dhcp::DhcpDiscover;
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use probeward_model::{ChannelValue, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

fn default_wait() -> u64 {
    3000
}

/// Parameters of the `dhcp` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DhcpParams {
    /// How long to wait for an offer, in milliseconds. The poll's own timeout is the upper
    /// bound.
    #[serde(default = "default_wait")]
    pub wait_ms: u64,
    /// Present this vendor class (DHCP option 60), for servers that answer only clients that
    /// carry one.
    #[serde(default)]
    pub vendor_class: Option<String>,
    /// The address of the DHCP server an offer is expected from. An offer from another server
    /// makes the sensor Down, which catches a rogue server and a failed-over one.
    #[serde(default)]
    pub expected_server: Option<Ipv4Addr>,
    /// Send and listen on this network interface only (Linux). Without it the system picks the
    /// interface that the broadcast leaves by, which is the one with the default route.
    #[serde(default)]
    pub interface: Option<String>,
}

pub struct Dhcp;

impl KindSpec for Dhcp {
    const KIND: &'static str = "dhcp";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::None;
    type Params = DhcpParams;

    fn validate(p: &DhcpParams) -> Result<(), ParamError> {
        if !(200..=30_000).contains(&p.wait_ms) {
            return Err(ParamError::field(
                "wait_ms",
                "must be between 200 and 30000",
            ));
        }
        if let Some(v) = &p.vendor_class
            && (v.is_empty()
                || v.len() > 64
                || !v.chars().all(|c| c.is_ascii_graphic() || c == ' '))
        {
            return Err(ParamError::field(
                "vendor_class",
                "must be 1 to 64 printable ASCII characters",
            ));
        }
        if let Some(i) = &p.interface
            && (i.is_empty()
                || i.len() > 15
                || !i.chars().all(|c| c.is_ascii_graphic() && c != '/'))
        {
            return Err(ParamError::field(
                "interface",
                "must be an interface name of 1 to 15 characters, such as `eth0`",
            ));
        }
        Ok(())
    }

    fn identity(p: &DhcpParams) -> String {
        format!(
            "dhcp:{}:{}",
            p.interface.as_deref().unwrap_or("any"),
            p.vendor_class.as_deref().unwrap_or("")
        )
    }

    fn build(p: DhcpParams) -> Box<dyn Sensor> {
        Box::new(DhcpSensor(p))
    }
}

struct DhcpSensor(DhcpParams);

/// A hardware address that stays the same for the same device and vendor class, in the
/// locally administered range, so that the server reserves one address for the sensor and not
/// a new one with every poll.
fn client_mac(target: IpAddr, vendor: Option<&str>) -> [u8; 6] {
    // FNV-1a: only needs to spread, not to resist anyone.
    let mut h: u32 = 0x811c_9dc5;
    let mut feed = |b: u8| {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    };
    match target {
        IpAddr::V4(a) => a.octets().into_iter().for_each(&mut feed),
        IpAddr::V6(a) => a.octets().into_iter().for_each(&mut feed),
    }
    vendor.unwrap_or("").bytes().for_each(&mut feed);
    let b = h.to_be_bytes();
    [0x02, 0x50, 0x57, b[1], b[2], b[3]]
}

#[async_trait]
impl Sensor for DhcpSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let wait = Duration::from_millis(p.wait_ms).min(step_timeout(ctx));
        let d = DhcpDiscover {
            interface: p.interface.clone(),
            vendor_class: p.vendor_class.clone(),
            mac: client_mac(ctx.target.address, p.vendor_class.as_deref()),
            expected_server: p.expected_server,
            timeout: wait,
        };
        let offers = match ctx.clients.dhcp.discover(&d).await {
            Ok(o) => o,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let count = offers.len() as f64;
        let Some(first) = offers.first() else {
            return PollOutput::ok(
                vec![
                    ChannelValue::new("offer_received", 0.0),
                    ChannelValue::unknown("response_ms"),
                    ChannelValue::new("offer_count", 0.0),
                ],
                Some(Health::Down),
                Some(format!(
                    "no DHCP offer within {} ms{}",
                    wait.as_millis(),
                    p.vendor_class
                        .as_deref()
                        .map(|_| " (the server may not answer this vendor class)")
                        .unwrap_or("")
                )),
                previous,
            );
        };
        let channels = vec![
            ChannelValue::new("offer_received", 1.0),
            ChannelValue::new("response_ms", ms(first.elapsed)),
            ChannelValue::new("offer_count", count),
        ];
        // With an expected server, the offer that matters is its own.
        let wanted = p
            .expected_server
            .and_then(|s| offers.iter().find(|o| o.server == s));
        let shown = wanted.unwrap_or(first);
        let lease = shown
            .lease_secs
            .map(|s| format!(", lease {s} s"))
            .unwrap_or_default();
        let base = format!(
            "offer of {} from {} in {:.0} ms{lease}",
            shown.address,
            shown.server,
            ms(shown.elapsed)
        );
        let others: Vec<String> = offers
            .iter()
            .filter(|o| o.server != shown.server)
            .map(|o| o.server.to_string())
            .collect();
        if let Some(expected) = p.expected_server
            && wanted.is_none()
        {
            return PollOutput::ok(
                channels,
                Some(Health::Down),
                Some(format!(
                    "no offer from the expected server {expected}; {base}"
                )),
                previous,
            );
        }
        let message = if others.is_empty() {
            base
        } else {
            format!("{base}; also answered: {}", others.join(", "))
        };
        PollOutput::ok(channels, None, Some(message), previous)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hardware_address_is_stable_local_and_depends_on_the_device() {
        let a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let b = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        assert_eq!(client_mac(a, None), client_mac(a, None));
        assert_ne!(client_mac(a, None), client_mac(b, None));
        assert_ne!(client_mac(a, None), client_mac(a, Some("x")));
        // Locally administered, unicast.
        let m = client_mac(a, None);
        assert_eq!(m[0] & 0b11, 0b10);
    }
}
