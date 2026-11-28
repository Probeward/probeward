use crate::error::ProtoError;
use async_trait::async_trait;
use std::net::IpAddr;
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PingRequest {
    pub addr: IpAddr,
    /// Echo requests to send.
    pub count: u16,
    /// Delay between the starts of consecutive requests.
    pub spacing: Duration,
    /// How long each request waits for its reply.
    pub reply_timeout: Duration,
    pub payload_size: usize,
}

#[async_trait]
pub trait IcmpClient: Send + Sync {
    /// One entry per request, in order: the round-trip time, or `None` when no reply came.
    /// An `Err` means the probe itself could not run (no usable socket, no route).
    async fn ping(&self, req: &PingRequest) -> Result<Vec<Option<Duration>>, ProtoError>;
}

/// The operating system's ping. On Linux: ICMP over an unprivileged datagram socket, falling
/// back to a raw socket when the process may open one. On Windows: the system's own ICMP
/// service through WMI's `Win32_PingStatus`, which needs no privilege and no raw socket; its
/// round-trip times have whole milliseconds.
pub struct SystemIcmp;

#[cfg(windows)]
#[async_trait]
impl IcmpClient for SystemIcmp {
    async fn ping(&self, req: &PingRequest) -> Result<Vec<Option<Duration>>, ProtoError> {
        use crate::proto::wmi::{MAX_PER_TARGET, MAX_THREADS, Threads};
        use std::sync::{Arc, OnceLock};
        static THREADS: OnceLock<Arc<Threads>> = OnceLock::new();
        // Echo requests of one sensor run side by side, so the per-target cap is the count.
        let threads = THREADS
            .get_or_init(|| Arc::new(Threads::new(MAX_THREADS, MAX_PER_TARGET.max(16))))
            .clone();
        crate::proto::wmi::ping(&threads, req).await
    }
}

#[cfg(not(any(unix, windows)))]
#[async_trait]
impl IcmpClient for SystemIcmp {
    async fn ping(&self, _req: &PingRequest) -> Result<Vec<Option<Duration>>, ProtoError> {
        Err(ProtoError::config("ping is not available on this platform"))
    }
}

#[cfg(unix)]
const NO_SOCKET_HELP: &str = "cannot open an ICMP socket. Either allow unprivileged ping with \
`sysctl -w net.ipv4.ping_group_range=\"0 2147483647\"` (persist it in /etc/sysctl.d), or grant the \
binary raw sockets with `setcap cap_net_raw+ep <path to probeward>`";

#[cfg(unix)]
#[async_trait]
impl IcmpClient for SystemIcmp {
    async fn ping(&self, req: &PingRequest) -> Result<Vec<Option<Duration>>, ProtoError> {
        use surge_ping::{Client, Config, ICMP, PingIdentifier, PingSequence, SurgeError};

        let kind = if req.addr.is_ipv4() {
            ICMP::V4
        } else {
            ICMP::V6
        };
        let client = Client::new(&Config::builder().kind(kind).build())
            .map_err(|e| ProtoError::unreachable(format!("{NO_SOCKET_HELP} ({e})")))?;

        let payload = vec![0x50u8; req.payload_size.min(1400)];
        let ident_base = std::process::id() as u16;
        let mut tasks = Vec::with_capacity(usize::from(req.count));
        for i in 0..req.count {
            let mut pinger = client
                .pinger(req.addr, PingIdentifier(ident_base.wrapping_add(i)))
                .await;
            pinger.timeout(req.reply_timeout);
            let delay = req.spacing * u32::from(i);
            let payload = payload.clone();
            tasks.push(async move {
                tokio::time::sleep(delay).await;
                pinger.ping(PingSequence(i), &payload).await
            });
        }
        let results = futures::future::join_all(tasks).await;

        let mut out = Vec::with_capacity(results.len());
        let mut first_error: Option<ProtoError> = None;
        for r in results {
            match r {
                Ok((_, rtt)) => out.push(Some(rtt)),
                Err(SurgeError::Timeout { .. }) => out.push(None),
                Err(SurgeError::IOError(e)) => {
                    // Send failures (no route, network unreachable) are not packet loss.
                    first_error.get_or_insert_with(|| {
                        ProtoError::unreachable(format!("cannot send to {}: {e}", req.addr))
                    });
                    out.push(None);
                }
                Err(e) => {
                    first_error.get_or_insert_with(|| {
                        ProtoError::protocol(format!("ICMP error from {}: {e}", req.addr))
                    });
                    out.push(None);
                }
            }
        }
        match first_error {
            Some(e) if out.iter().all(Option::is_none) => Err(e),
            _ => Ok(out),
        }
    }
}
