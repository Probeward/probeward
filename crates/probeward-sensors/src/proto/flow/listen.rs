//! The sockets: one UDP port for NetFlow and IPFIX, one for sFlow, and the process-wide
//! collector the sensors reach through [`FlowClient`].
//!
//! Ingest is a plain function of (kind, exporter, bytes, time) on the store, so the rules
//! (watched exporters only, the rate limit, the budgets) are tested without a socket; the loops
//! here only read datagrams and hand them over.

use super::store::{FlowLimits, Store, WatchError};
use super::{FlowBatch, FlowClient, FlowKind, FlowQuery};
use crate::error::ProtoError;
use async_trait::async_trait;
use chrono::Utc;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

/// Where the collectors listen, and their limits.
#[derive(Clone, Debug)]
pub struct FlowListenConfig {
    /// NetFlow v5, v9 and IPFIX.
    pub netflow: SocketAddr,
    pub sflow: SocketAddr,
    pub limits: FlowLimits,
}

impl Default for FlowListenConfig {
    fn default() -> Self {
        FlowListenConfig {
            netflow: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 2055),
            sflow: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 6343),
            limits: FlowLimits::default(),
        }
    }
}

impl FlowListenConfig {
    /// `PROBEWARD_FLOW_LISTEN` and `PROBEWARD_SFLOW_LISTEN` (an address and port) and the
    /// limits' variables. A value that does not parse is ignored and the default stays.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Self {
        let mut c = FlowListenConfig {
            limits: FlowLimits::from_env(&get),
            ..FlowListenConfig::default()
        };
        if let Some(a) = get("PROBEWARD_FLOW_LISTEN").and_then(|v| v.trim().parse().ok()) {
            c.netflow = a;
        }
        if let Some(a) = get("PROBEWARD_SFLOW_LISTEN").and_then(|v| v.trim().parse().ok()) {
            c.sflow = a;
        }
        c
    }
}

#[derive(Clone)]
enum Slot {
    Idle,
    Up { listening: String },
    Failed { message: String, at: Instant },
}

struct Inner {
    cfg: FlowListenConfig,
    store: Mutex<Store>,
    slots: tokio::sync::Mutex<[Slot; 2]>,
    maintenance: OnceLock<()>,
}

/// The flow collectors of one process. Cheap to clone; clones share everything.
#[derive(Clone)]
pub struct SystemFlows {
    inner: Arc<Inner>,
}

const RETRY_BIND_AFTER: Duration = Duration::from_secs(10);

fn slot_index(k: FlowKind) -> usize {
    match k {
        FlowKind::Netflow => 0,
        FlowKind::Sflow => 1,
    }
}

impl SystemFlows {
    pub fn new(cfg: FlowListenConfig) -> Self {
        let mut b = [0u8; 8];
        // A failure leaves zeros, which only makes the numbers of two runs compare equal.
        let _ = getrandom::fill(&mut b);
        SystemFlows {
            inner: Arc::new(Inner {
                store: Mutex::new(Store::new(cfg.limits.clone(), u64::from_le_bytes(b))),
                cfg,
                slots: tokio::sync::Mutex::new([Slot::Idle, Slot::Idle]),
                maintenance: OnceLock::new(),
            }),
        }
    }

    pub fn from_env() -> Self {
        Self::new(FlowListenConfig::from_env(|k| std::env::var(k).ok()))
    }

    /// Handle one datagram. The one function the socket loops call.
    pub fn ingest(&self, kind: FlowKind, peer: IpAddr, data: &[u8], now: chrono::DateTime<Utc>) {
        if let Ok(mut s) = self.inner.store.lock() {
            s.ingest(kind, peer.to_canonical(), data, now);
        }
    }

    async fn ensure(&self, kind: FlowKind) -> Result<String, ProtoError> {
        let mut slots = self.inner.slots.lock().await;
        let i = slot_index(kind);
        match &slots[i] {
            Slot::Up { listening } => return Ok(listening.clone()),
            Slot::Failed { message, at } if at.elapsed() < RETRY_BIND_AFTER => {
                return Err(ProtoError::config(message.clone()));
            }
            _ => {}
        }
        match self.start(kind) {
            Ok(listening) => {
                slots[i] = Slot::Up {
                    listening: listening.clone(),
                };
                self.start_maintenance();
                Ok(listening)
            }
            Err(e) => {
                slots[i] = Slot::Failed {
                    message: e.message.clone(),
                    at: Instant::now(),
                };
                Err(e)
            }
        }
    }

    fn start(&self, kind: FlowKind) -> Result<String, ProtoError> {
        let (addr, var, standard) = match kind {
            FlowKind::Netflow => (self.inner.cfg.netflow, "PROBEWARD_FLOW_LISTEN", 2055),
            FlowKind::Sflow => (self.inner.cfg.sflow, "PROBEWARD_SFLOW_LISTEN", 6343),
        };
        let socket = bind_udp(addr, kind.label(), var, standard)?;
        let local = socket
            .local_addr()
            .map_err(|e| crate::error::io_error("flow socket", &e))?;
        let me = self.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                    // A receive error on UDP is a refused ICMP echo of an earlier reply or a
                    // dying socket; pause so a dead one cannot spin.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                me.ingest(kind, peer.ip(), &buf[..n], Utc::now());
            }
        });
        Ok(format!("udp {local}"))
    }

    fn start_maintenance(&self) {
        if self.inner.maintenance.set(()).is_err() {
            return;
        }
        let me = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            loop {
                tick.tick().await;
                if let Ok(mut s) = me.inner.store.lock() {
                    s.prune(Utc::now());
                }
            }
        });
    }

    /// What the store holds, for tests and diagnostics.
    pub fn bytes_kept(&self) -> usize {
        self.inner.store.lock().map_or(0, |s| s.bytes_kept())
    }
}

#[async_trait]
impl FlowClient for SystemFlows {
    async fn fetch(&self, q: &FlowQuery) -> Result<FlowBatch, ProtoError> {
        let listening = self.ensure(q.kind).await?;
        let mut store = self
            .inner
            .store
            .lock()
            .map_err(|_| ProtoError::internal("the flow collector's store is unusable"))?;
        let ips: Vec<IpAddr> = q.exporters.iter().map(|ip| ip.to_canonical()).collect();
        for ip in &ips {
            store
                .watch(q.kind, *ip, q.scope, q.sampling, q.now)
                .map_err(|e| match e {
                    WatchError::TooManyExporters { limit } => ProtoError::config(format!(
                        "this probe already watches {limit} flow exporters, the most it keeps \
                         (PROBEWARD_FLOW_EXPORTERS)"
                    )),
                    WatchError::TooManyScopes { limit } => ProtoError::config(format!(
                        "this exporter already has {limit} interfaces watched by sensors, the \
                         most the collector keeps"
                    )),
                })?;
        }
        let limits = store.limits().clone();
        let exporters = store.fetch(q.kind, &ips, q.scope, q.now, q.window_secs);
        Ok(FlowBatch {
            boot: store.boot(),
            exporters,
            interval_secs: limits.interval_secs,
            retention_secs: u32::try_from(limits.retention.num_seconds()).unwrap_or(u32::MAX),
            listening: vec![listening],
            window_cut: i64::from(q.window_secs) > limits.retention.num_seconds(),
        })
    }
}

fn bind_udp(
    addr: SocketAddr,
    what: &str,
    var: &str,
    standard: u16,
) -> Result<UdpSocket, ProtoError> {
    let fail = |e: &std::io::Error| {
        let hint = match e.kind() {
            std::io::ErrorKind::PermissionDenied => format!(
                "Port {} is privileged: give the probe the CAP_NET_BIND_SERVICE capability or \
                 set {var} to a port above 1023 (the default is {standard}) and send the \
                 exporters there",
                addr.port()
            ),
            std::io::ErrorKind::AddrInUse => format!(
                "another program on this host holds it (another collector, perhaps); stop it \
                 or set {var} to another port"
            ),
            _ => format!("check {var}"),
        };
        ProtoError::config(format!(
            "cannot listen for {what} on UDP {addr}: {e}. {hint}"
        ))
    };
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| fail(&e))?;
    // A burst should wait in the kernel's queue and not be lost before the loop reads it.
    let _ = socket.set_recv_buffer_size(4 * 1024 * 1024);
    socket.set_nonblocking(true).map_err(|e| fail(&e))?;
    socket.bind(&addr.into()).map_err(|e| fail(&e))?;
    UdpSocket::from_std(socket.into()).map_err(|e| fail(&e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_environment_changes_ports() {
        let env = |k: &str| match k {
            "PROBEWARD_FLOW_LISTEN" => Some("127.0.0.1:12055".to_owned()),
            "PROBEWARD_SFLOW_LISTEN" => Some("[::]:16343".to_owned()),
            _ => None,
        };
        let c = FlowListenConfig::from_env(env);
        assert_eq!(c.netflow.port(), 12055);
        assert_eq!(c.sflow.port(), 16343);
        let d = FlowListenConfig::from_env(|k| {
            (k == "PROBEWARD_FLOW_LISTEN").then(|| "nonsense".to_owned())
        });
        assert_eq!(
            d.netflow.port(),
            2055,
            "a value that does not parse is ignored"
        );
    }
}
