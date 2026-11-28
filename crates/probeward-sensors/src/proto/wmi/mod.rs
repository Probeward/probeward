//! Native WMI: the WQL the Windows sensors send, answered over COM and DCOM by a Windows probe
//! instead of over WinRM.
//!
//! The client implements [`WinrmClient`], the trait the sensors already talk to, so the sensors
//! do not know which transport answers them. A device chooses the transport
//! ([`probeward_model::WindowsTransport`]); the poller hands the sensor this client in place of
//! the WinRM one when the device says native WMI.
//!
//! How a target is reached is decided by [`plan`], a pure function:
//!
//! - **This machine** (a loopback address or an address of one of its interfaces): a local COM
//!   connection as the service account. WMI refuses explicit credentials on a local
//!   connection, so a credential is not used there.
//! - **Another machine, credential with an account**: DCOM to `\\<address>\root\cimv2` with
//!   that account, NTLM because the target is addressed by IP. The device's host name is never
//!   the server: Windows would resolve it on its own, and the login would go wherever the name
//!   points rather than to the address the credential was allowed for.
//! - **Another machine, credential set to the service account**: DCOM as the probe's own
//!   service identity, which on the network is the probe computer's domain account (or a
//!   managed service account, if the service runs as one).
//!
//! The COM work runs on threads of its own, never on the async runtime. A DCOM call can hang
//! for minutes on a target that accepts the connection and then stops answering; the poll is
//! answered with a timeout at its deadline and the thread is left to finish on its own. How many
//! such threads may exist is capped in total and per target, so one bad target cannot use up the
//! probe.

#[cfg(windows)]
mod windows;

use crate::error::ProtoError;
use crate::proto::winrm::{QueryResults, WinrmClient, WinrmProbe, WinrmTarget, WqlQuery};
use async_trait::async_trait;
use probeward_model::{Credential, WindowsAuth};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Threads that may be busy with WMI calls at once, including abandoned ones.
pub const MAX_THREADS: usize = 64;
/// Of those, how many may be waiting on one target.
pub const MAX_PER_TARGET: usize = 4;

/// Who the connection runs as.
#[derive(Clone, PartialEq, Eq)]
pub enum Identity {
    /// The probe's service account (the process token).
    Service,
    Account {
        /// `user`, `DOMAIN\user` or `user@domain`.
        user: String,
        password: String,
        /// `NTLMDOMAIN:<domain>` when NTLM was asked for with a separate domain.
        authority: Option<String>,
    },
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Identity::Service => f.write_str("Service"),
            Identity::Account { authority, .. } => f
                .debug_struct("Account")
                .field("authority", authority)
                .finish_non_exhaustive(),
        }
    }
}

/// How one target is connected to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// `None` for this machine; otherwise what goes into `\\<server>\<namespace>`.
    pub server: Option<String>,
    pub identity: Identity,
}

impl Plan {
    /// The key used to count threads per target.
    pub fn target_key(&self) -> String {
        self.server.clone().unwrap_or_else(|| ".".to_owned())
    }

    /// The WMI path of `namespace` (`root/cimv2`) on this plan's machine.
    pub fn namespace_path(&self, namespace: &str) -> String {
        let ns = namespace.trim_matches('/').replace('/', "\\");
        match &self.server {
            None => ns,
            Some(s) => format!("\\\\{s}\\{ns}"),
        }
    }
}

/// The name of `ip` in a UNC path: IPv4 as it is, IPv6 in the `ipv6-literal.net` form, because
/// a colon cannot appear in a UNC server name.
pub fn unc_server(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!(
            "{}.ipv6-literal.net",
            v6.to_string().replace(':', "-").replace('%', "s")
        ),
    }
}

/// Work out the connection for a target. `local` says whether the target is this machine.
pub fn plan(target: &WinrmTarget, local: bool) -> Result<Plan, ProtoError> {
    let Credential::Windows {
        username,
        password,
        domain,
        auth,
        ..
    } = &target.credential
    else {
        return Err(ProtoError::config(format!(
            "a {} credential cannot be used for WMI",
            target.credential.kind()
        )));
    };
    if local {
        return Ok(Plan {
            server: None,
            identity: Identity::Service,
        });
    }
    // Always the stored address, never the device's host name: the address is what the core
    // checked against the credential's allowed ranges, and Windows would resolve a name itself
    // (DNS, LLMNR, NetBIOS) and send the login to wherever that points.
    let server = unc_server(target.addr.ip());
    let nonempty = |s: &Option<String>| {
        s.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    let user = username.trim();
    let identity = match auth {
        WindowsAuth::ServiceAccount => Identity::Service,
        WindowsAuth::Basic => {
            return Err(ProtoError::config(
                "Basic is a WinRM login method; native WMI logs in with Windows authentication. \
                 Choose negotiate or NTLM on the credential",
            ));
        }
        _ if user.is_empty() => {
            return Err(ProtoError::config(
                "the Windows credential has no user name; give one, or set it to poll as the \
                 probe's service account",
            ));
        }
        WindowsAuth::Ntlm => match (user.split_once('\\'), nonempty(domain)) {
            (Some((d, u)), _) => Identity::Account {
                user: u.to_owned(),
                password: password.clone(),
                authority: Some(format!("NTLMDOMAIN:{d}")),
            },
            (None, Some(d)) if !user.contains('@') => Identity::Account {
                user: user.to_owned(),
                password: password.clone(),
                authority: Some(format!("NTLMDOMAIN:{d}")),
            },
            _ => Identity::Account {
                user: user.to_owned(),
                password: password.clone(),
                authority: None,
            },
        },
        // The wmi crate sets the DCOM security to NTLM after connecting, whatever the login was;
        // accepting Kerberos would quietly weaken the login the operator chose.
        WindowsAuth::Kerberos => {
            return Err(ProtoError::config(
                "native WMI to another machine logs in with NTLM, and this credential insists on \
                 Kerberos; choose negotiate or NTLM on the credential, or WinRM for the device",
            ));
        }
        WindowsAuth::Negotiate => {
            let user = if user.contains('\\') || user.contains('@') {
                user.to_owned()
            } else if let Some(d) = nonempty(domain) {
                format!("{d}\\{user}")
            } else {
                user.to_owned()
            };
            Identity::Account {
                user,
                password: password.clone(),
                authority: None,
            }
        }
    };
    Ok(Plan {
        server: Some(server),
        identity,
    })
}

/// Whether `target` is this machine: a loopback address, or one this machine can bind to.
/// The device's host name is not consulted: a name that matched this machine's would have the
/// probe read its own machine as the service account and report that as the device.
pub fn is_local(target: &WinrmTarget) -> bool {
    let ip = target.addr.ip();
    if ip.is_loopback() {
        return true;
    }
    // Binding succeeds only for an address of one of this machine's interfaces.
    !ip.is_unspecified() && std::net::UdpSocket::bind(SocketAddr::new(ip, 0)).is_ok()
}

/// What a failed COM call means, from its HRESULT.
pub fn classify_hresult(hresult: u32, server: &str) -> ProtoError {
    let code = format!("HRESULT 0x{hresult:08X}");
    match hresult {
        // DCOM answers a wrong password with this too, not with a logon failure (seen against
        // Windows 11), so both causes are named.
        0x8007_0005 => ProtoError::auth(format!(
            "{server} denied access ({code}): the user name or password is wrong, or the account \
             may not use DCOM or WMI there. It needs to be in Distributed COM Users and to have \
             Remote Enable on the WMI namespace (see docs/setup/windows-wmi.md)"
        )),
        0x8004_1003 => ProtoError::auth(format!(
            "WMI on {server} denied access ({code}): the account needs Enable Account and Remote \
             Enable on the namespace, and for performance counters membership of Performance \
             Monitor Users"
        )),
        0x8007_052E => ProtoError::auth(format!(
            "{server} refused the login ({code}): the user name or password is wrong"
        )),
        0x8007_0532 | 0x8007_0533 | 0x8007_0569 => ProtoError::auth(format!(
            "{server} refused the login ({code}): the account is disabled, expired or not \
             allowed to log on from the network"
        )),
        0x8007_06BA => ProtoError::unreachable(format!(
            "the RPC server on {server} is unavailable ({code}): the machine is down, or TCP 135 \
             and the dynamic RPC ports (49152 to 65535) are blocked between the probe and it"
        )),
        0x8007_06BE | 0x8007_06BF | 0x8007_06D9 => ProtoError::unreachable(format!(
            "the RPC call to {server} failed ({code}): the connection broke or no endpoint answered"
        )),
        0x8004_1010 => ProtoError::protocol(format!("{server} has no such WMI class ({code})")),
        0x8004_100E => ProtoError::protocol(format!("{server} has no such WMI namespace ({code})")),
        0x8004_1017 | 0x8004_1011 => {
            ProtoError::protocol(format!("WMI on {server} did not accept the query ({code})"))
        }
        0x8004_1064 => ProtoError::config(format!(
            "WMI on {server} refuses credentials on a local connection ({code})"
        )),
        0x8008_0005 | 0x8004_1033 | 0x8004_1006 => ProtoError::protocol(format!(
            "the WMI service on {server} is not working ({code}); it may be starting, stopping \
             or out of memory"
        )),
        _ => ProtoError::protocol(format!("the WMI call to {server} failed with {code}")),
    }
}

/// The WQL for one echo request through `Win32_PingStatus`.
pub fn ping_wql(addr: IpAddr, timeout: Duration, payload_size: usize) -> String {
    let ms = timeout.as_millis().clamp(1, 60_000);
    format!(
        "SELECT StatusCode,ResponseTime FROM Win32_PingStatus WHERE Address='{addr}' AND \
         Timeout={ms} AND BufferSize={} AND ResolveAddressNames=FALSE",
        payload_size.min(1400)
    )
}

/// What one `Win32_PingStatus` answer means: a reply with its round trip, no reply, or a
/// failure of the probe itself. `ResponseTime` has whole milliseconds; a reply faster than one
/// millisecond reads 0.
pub fn ping_reply(
    addr: IpAddr,
    status: Option<u64>,
    rtt_ms: Option<u64>,
) -> Result<Option<Duration>, ProtoError> {
    match status {
        Some(0) => Ok(Some(Duration::from_millis(rtt_ms.unwrap_or(0)))),
        // Timed out, TTL expired, destination or network unreachable: the request was sent
        // and nothing usable came back, which is packet loss.
        Some(11002 | 11003 | 11004 | 11005 | 11010 | 11013 | 11014) => Ok(None),
        Some(11050) => Err(ProtoError::unreachable(format!(
            "Windows could not send an echo request to {addr} (general failure 11050)"
        ))),
        Some(other) => Err(ProtoError::protocol(format!(
            "Windows answered the echo request to {addr} with status {other}"
        ))),
        None => Err(ProtoError::unreachable(format!(
            "Windows could not send an echo request to {addr}"
        ))),
    }
}

/// The Windows sensors' WQL over native WMI.
#[derive(Clone)]
pub struct NativeWmi {
    #[cfg_attr(not(windows), allow(dead_code))]
    threads: Arc<Threads>,
}

impl Default for NativeWmi {
    fn default() -> Self {
        NativeWmi {
            threads: Arc::new(Threads::new(MAX_THREADS, MAX_PER_TARGET)),
        }
    }
}

/// Counts of threads busy with WMI calls, in total and per target.
pub struct Threads {
    max: usize,
    per_target: usize,
    busy: Mutex<(usize, HashMap<String, usize>)>,
}

/// One thread's place, given back when the thread ends, however late that is.
pub struct Slot {
    threads: Arc<Threads>,
    key: String,
}

impl Threads {
    pub fn new(max: usize, per_target: usize) -> Self {
        Threads {
            max,
            per_target,
            busy: Mutex::new((0, HashMap::new())),
        }
    }

    /// Take a place for a call to `key`, or say why there is none.
    pub fn take(self: &Arc<Self>, key: &str) -> Result<Slot, ProtoError> {
        let mut g = self.busy.lock().unwrap_or_else(|e| e.into_inner());
        let (total, per) = &mut *g;
        let here = per.get(key).copied().unwrap_or(0);
        if here >= self.per_target {
            return Err(ProtoError::timeout(format!(
                "{here} earlier WMI calls to {key} are still waiting for an answer; not \
                 starting another until one ends"
            )));
        }
        if *total >= self.max {
            return Err(ProtoError::internal(format!(
                "{total} WMI calls are waiting for unresponsive targets; not starting another \
                 until one ends"
            )));
        }
        *total += 1;
        per.insert(key.to_owned(), here + 1);
        Ok(Slot {
            threads: self.clone(),
            key: key.to_owned(),
        })
    }

    pub fn busy(&self) -> usize {
        self.busy.lock().unwrap_or_else(|e| e.into_inner()).0
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut g = self.threads.busy.lock().unwrap_or_else(|e| e.into_inner());
        let (total, per) = &mut *g;
        *total = total.saturating_sub(1);
        if let Some(n) = per.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                per.remove(&self.key);
            }
        }
    }
}

/// Run `work` on a thread of its own and wait for it at most `timeout`. On a timeout the thread
/// keeps its slot until it really ends.
pub async fn on_thread<T: Send + 'static>(
    slot: Slot,
    timeout: Duration,
    what: String,
    work: impl FnOnce() -> Result<T, ProtoError> + Send + 'static,
) -> Result<T, ProtoError> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("probeward-wmi".into())
        .spawn(move || {
            let r = work();
            drop(slot);
            let _ = tx.send(r);
        })
        .map_err(|e| ProtoError::internal(format!("cannot start a thread for WMI: {e}")))?;
    match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(r)) => r,
        Ok(Err(_)) => Err(ProtoError::internal(
            "the WMI thread ended without an answer",
        )),
        Err(_) => Err(ProtoError::timeout(format!(
            "{what} did not answer within {} ms",
            timeout.as_millis()
        ))),
    }
}

/// Said by every native WMI call on a probe that is not on Windows.
pub const NOT_ON_THIS_PLATFORM: &str = "native WMI is only available on a Windows probe, and \
    this device is polled from a probe that is not on Windows; choose WinRM for the device, or \
    move it under a Windows probe";

#[async_trait]
impl WinrmClient for NativeWmi {
    async fn query(
        &self,
        target: &WinrmTarget,
        queries: &[WqlQuery],
    ) -> Result<QueryResults, ProtoError> {
        #[cfg(windows)]
        {
            windows::query(&self.threads, target, queries).await
        }
        #[cfg(not(windows))]
        {
            let _ = (target, queries);
            Err(ProtoError::config(NOT_ON_THIS_PLATFORM))
        }
    }

    async fn probe(
        &self,
        addr: SocketAddr,
        _https: bool,
        _timeout: Duration,
    ) -> Result<WinrmProbe, ProtoError> {
        Err(ProtoError::config(format!(
            "native WMI has no listener to look for on {addr}; discovery looks for WinRM"
        )))
    }
}

/// Echo requests through `Win32_PingStatus` on this machine. Windows only.
#[cfg(windows)]
pub async fn ping(
    threads: &Arc<Threads>,
    req: &crate::proto::icmp::PingRequest,
) -> Result<Vec<Option<Duration>>, ProtoError> {
    windows::ping(threads, req).await
}

impl NativeWmi {
    /// The thread counts, shared with the ping client so both stay under one cap.
    pub fn threads(&self) -> Arc<Threads> {
        self.threads.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn target(host: Option<&str>, credential: Credential) -> WinrmTarget {
        WinrmTarget {
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 5985),
            host: host.map(str::to_owned),
            https: false,
            accept_self_signed: false,
            credential,
            timeout: Duration::from_secs(5),
        }
    }

    fn win(user: &str, auth: WindowsAuth, domain: Option<&str>) -> Credential {
        Credential::Windows {
            username: user.into(),
            password: "pw".into(),
            domain: domain.map(str::to_owned),
            realm: None,
            kdc: None,
            auth,
            tls_accept_self_signed: false,
        }
    }

    fn account(p: &Plan) -> (&str, Option<&str>) {
        match &p.identity {
            Identity::Account {
                user, authority, ..
            } => (user.as_str(), authority.as_deref()),
            Identity::Service => panic!("not an account"),
        }
    }

    #[test]
    fn this_machine_is_reached_locally_without_the_credential() {
        let p = plan(
            &target(None, win("CORP\\mon", WindowsAuth::Negotiate, None)),
            true,
        )
        .unwrap();
        assert_eq!(p.server, None);
        assert_eq!(p.identity, Identity::Service);
        assert_eq!(p.namespace_path("root/cimv2"), "root\\cimv2");
    }

    #[test]
    fn remote_targets_get_the_account_in_the_form_wmi_wants() {
        let p = plan(
            &target(
                Some("srv1.corp.example"),
                win("mon", WindowsAuth::Negotiate, Some("CORP")),
            ),
            false,
        )
        .unwrap();
        assert_eq!(p.server.as_deref(), Some("192.0.2.10"));
        assert_eq!(account(&p), ("CORP\\mon", None));
        assert_eq!(
            p.namespace_path("root/cimv2"),
            "\\\\192.0.2.10\\root\\cimv2"
        );

        let p = plan(
            &target(None, win("CORP\\mon", WindowsAuth::Ntlm, None)),
            false,
        )
        .unwrap();
        assert_eq!(p.server.as_deref(), Some("192.0.2.10"));
        assert_eq!(account(&p), ("mon", Some("NTLMDOMAIN:CORP")));

        let p = plan(
            &target(None, win("mon", WindowsAuth::Ntlm, Some("CORP"))),
            false,
        )
        .unwrap();
        assert_eq!(account(&p), ("mon", Some("NTLMDOMAIN:CORP")));

        let p = plan(&target(None, win("mon", WindowsAuth::Ntlm, None)), false).unwrap();
        assert_eq!(account(&p), ("mon", None));
    }

    #[test]
    fn the_service_account_and_the_methods_wmi_cannot_use() {
        let p = plan(
            &target(None, win("", WindowsAuth::ServiceAccount, None)),
            false,
        )
        .unwrap();
        assert_eq!(p.identity, Identity::Service);
        assert_eq!(p.server.as_deref(), Some("192.0.2.10"));

        let e = plan(&target(None, win("mon", WindowsAuth::Basic, None)), false).unwrap_err();
        assert_eq!(e.kind, probeward_model::FailureKind::Config);
        for host in [None, Some("srv1.corp.example")] {
            let e = plan(
                &target(host, win("mon", WindowsAuth::Kerberos, Some("CORP"))),
                false,
            )
            .unwrap_err();
            assert_eq!(e.kind, probeward_model::FailureKind::Config);
            assert!(e.message.contains("NTLM"), "{e}");
        }
        // On the probe's own machine there is no login at all, so the method does not matter.
        let p = plan(&target(None, win("mon", WindowsAuth::Kerberos, None)), true).unwrap();
        assert_eq!(p.identity, Identity::Service);
        let e = plan(&target(None, win(" ", WindowsAuth::Negotiate, None)), false).unwrap_err();
        assert!(e.message.contains("no user name"), "{e}");
        let e = plan(
            &target(None, Credential::Secret { value: "x".into() }),
            false,
        )
        .unwrap_err();
        assert_eq!(e.kind, probeward_model::FailureKind::Config);
    }

    #[test]
    fn the_password_never_shows_in_debug_output() {
        let p = plan(
            &target(None, win("mon", WindowsAuth::Negotiate, None)),
            false,
        )
        .unwrap();
        let s = format!("{p:?}");
        assert!(!s.contains("pw") && !s.contains("mon"), "{s}");
    }

    #[test]
    fn ipv6_targets_use_the_literal_form() {
        assert_eq!(
            unc_server("fe80::1".parse().unwrap()),
            "fe80--1.ipv6-literal.net"
        );
        assert_eq!(unc_server("10.1.2.3".parse().unwrap()), "10.1.2.3");
    }

    // The device's host name is set by whoever may configure the device, and the credential
    // check on the core vets only the address; DCOM to the name would send the NTLM login to
    // wherever Windows resolves it.
    #[test]
    fn the_host_name_never_becomes_the_connection_target() {
        for host in ["attacker.example", "198.51.100.7", "PROBE01"] {
            for auth in [WindowsAuth::Negotiate, WindowsAuth::Ntlm] {
                let p = plan(&target(Some(host), win("CORP\\mon", auth, None)), false).unwrap();
                assert_eq!(p.server.as_deref(), Some("192.0.2.10"), "{host}");
                assert_eq!(
                    p.namespace_path("root/cimv2"),
                    "\\\\192.0.2.10\\root\\cimv2"
                );
                assert_eq!(p.target_key(), "192.0.2.10");
            }
            let p = plan(
                &target(Some(host), win("", WindowsAuth::ServiceAccount, None)),
                false,
            )
            .unwrap();
            assert_eq!(p.server.as_deref(), Some("192.0.2.10"), "{host}");

            let mut t = target(Some(host), win("mon", WindowsAuth::Negotiate, Some("CORP")));
            t.addr = "[2001:db8::10]:5985".parse().unwrap();
            let p = plan(&t, false).unwrap();
            assert_eq!(p.server.as_deref(), Some("2001-db8--10.ipv6-literal.net"));
            assert_eq!(
                p.namespace_path("root/cimv2"),
                "\\\\2001-db8--10.ipv6-literal.net\\root\\cimv2"
            );
        }
    }

    // A name matching the probe's own would otherwise poll the probe's machine as the service
    // account and report what it reads there as the device.
    #[test]
    fn only_the_address_makes_a_target_local() {
        // 192.0.2.10 is a documentation address no test machine has.
        let mut t = target(None, win("mon", WindowsAuth::Negotiate, None));
        assert!(!is_local(&t));
        let host = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "PROBE01".into());
        for name in [host.as_str(), "localhost", "127.0.0.1"] {
            t.host = Some(name.into());
            assert!(!is_local(&t), "{name}");
        }
        t.addr = "127.0.0.1:5985".parse().unwrap();
        t.host = Some("srv1.corp.example".into());
        assert!(is_local(&t));
        t.addr = "[::1]:5985".parse().unwrap();
        t.host = None;
        assert!(is_local(&t));
    }

    #[test]
    fn hresults_are_classified_for_the_operator() {
        use probeward_model::FailureKind as K;
        let k = |h: u32| classify_hresult(h, "srv1").kind;
        assert_eq!(k(0x8007_0005), K::AuthFailed);
        assert_eq!(k(0x8007_052E), K::AuthFailed);
        assert_eq!(k(0x8004_1003), K::AuthFailed);
        assert_eq!(k(0x8007_06BA), K::Unreachable);
        assert_eq!(k(0x8004_1010), K::Protocol);
        assert_eq!(k(0x1234_5678), K::Protocol);
        let e = classify_hresult(0x8007_0005, "srv1");
        assert!(
            e.message.contains("password is wrong") && e.message.contains("Distributed COM Users"),
            "{e}"
        );
        let e = classify_hresult(0x8007_06BA, "srv1");
        assert!(e.message.contains("TCP 135"), "{e}");
        assert!(e.message.contains("0x800706BA"), "{e}");
    }

    #[test]
    fn ping_status_codes_become_replies_losses_or_failures() {
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(
            ping_reply(a, Some(0), Some(3)).unwrap(),
            Some(Duration::from_millis(3))
        );
        assert_eq!(ping_reply(a, Some(11010), None).unwrap(), None);
        assert_eq!(ping_reply(a, Some(11003), None).unwrap(), None);
        assert!(ping_reply(a, Some(11050), None).is_err());
        assert!(ping_reply(a, None, None).is_err());
        let q = ping_wql(a, Duration::from_millis(1500), 32);
        assert!(
            q.contains("Address='192.0.2.1'") && q.contains("Timeout=1500"),
            "{q}"
        );
    }

    #[tokio::test]
    async fn a_hung_call_times_out_and_keeps_its_slot_until_it_ends() {
        let threads = Arc::new(Threads::new(3, 2));
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let slot = threads.take("srv1").unwrap();
        let hung = on_thread(slot, Duration::from_millis(50), "srv1".into(), move || {
            let _ = release_rx.recv();
            Ok(1)
        });
        let e = hung.await.unwrap_err();
        assert_eq!(e.kind, probeward_model::FailureKind::Timeout);
        // The abandoned thread still counts against its target and the total.
        assert_eq!(threads.busy(), 1);
        let _second = threads.take("srv1").unwrap();
        let e = threads.take("srv1").err().expect("per-target cap");
        assert!(e.message.contains("still waiting"), "{e}");
        // Other targets are not held up by it.
        let other = threads.take("srv2").unwrap();
        let r = on_thread(other, Duration::from_secs(5), "srv2".into(), || Ok(7)).await;
        assert_eq!(r.unwrap(), 7);
        let _ = release_tx.send(());
        for _ in 0..100 {
            if threads.busy() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(threads.busy(), 1, "only the slot held here is left");
    }

    #[cfg(not(windows))]
    #[tokio::test]
    async fn elsewhere_than_windows_it_says_so() {
        let c = NativeWmi::default();
        let e = c
            .query(
                &target(None, win("mon", WindowsAuth::Negotiate, None)),
                &[WqlQuery::cimv2("SELECT Name FROM Win32_Service")],
            )
            .await
            .unwrap_err();
        assert_eq!(e.kind, probeward_model::FailureKind::Config);
        assert!(e.message.contains("Windows probe"), "{e}");
    }
}
