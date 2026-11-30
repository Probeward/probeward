//! Real `snmpd` and `sshd` processes, started as the current user on random free ports and
//! killed when the handle is dropped.
//!
//! A missing binary fails the test with what to install, unless `PROBEWARD_SKIP_DAEMON_TESTS=1`
//! is set, in which case the test prints a loud notice and returns.

use std::net::{TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

pub fn skip_requested() -> bool {
    std::env::var("PROBEWARD_SKIP_DAEMON_TESTS").is_ok_and(|v| v == "1")
}

/// Fail the test, or (only when asked to) announce that it is being skipped.
/// Returns `true` when the caller must return early.
pub fn unavailable(what: &str, how_to_fix: &str) -> bool {
    if skip_requested() {
        eprintln!(
            "\n*** SKIPPED (PROBEWARD_SKIP_DAEMON_TESTS=1): {what} is not available. {how_to_fix}\n"
        );
        return true;
    }
    panic!(
        "{what} is not available, so this test cannot run. {how_to_fix} \
         Set PROBEWARD_SKIP_DAEMON_TESTS=1 to skip the daemon tests explicitly."
    );
}

pub fn find_binary(name: &str) -> Option<PathBuf> {
    // Lets a test pretend a binary is missing, to check what happens on a machine without it.
    if std::env::var("PROBEWARD_TEST_HIDE_BINARY").is_ok_and(|h| h == name) {
        return None;
    }
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    for extra in [
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
        "/usr/local/sbin",
        "/usr/local/bin",
    ] {
        dirs.push(PathBuf::from(extra));
    }
    dirs.into_iter().map(|d| d.join(name)).find(|p| p.is_file())
}

pub fn free_tcp_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .expect("a free TCP port")
}

pub fn free_udp_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .and_then(|s| s.local_addr())
        .map(|a| a.port())
        .expect("a free UDP port")
}

/// A child process that is killed and reaped when dropped, whatever the test did.
pub struct Daemon {
    child: Child,
    pub dir: TempDir,
}

impl Daemon {
    fn spawn(mut cmd: Command, dir: TempDir) -> std::io::Result<Daemon> {
        let log = std::fs::File::create(dir.path().join("daemon.log"))?;
        cmd.stdout(Stdio::from(log.try_clone()?))
            .stderr(Stdio::from(log))
            .stdin(Stdio::null());
        Ok(Daemon {
            child: cmd.spawn()?,
            dir,
        })
    }

    /// `Some(log)` if the process has already exited.
    fn exited(&mut self) -> Option<String> {
        match self.child.try_wait() {
            Ok(Some(status)) => Some(format!(
                "exited with {status}: {}",
                std::fs::read_to_string(self.dir.path().join("daemon.log")).unwrap_or_default()
            )),
            _ => None,
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Run `probe` until it succeeds, the daemon dies, or the deadline passes.
async fn wait_ready<F, Fut>(daemon: &mut Daemon, what: &str, mut probe: F) -> Result<(), String>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(why) = daemon.exited() {
            return Err(format!("{what} {why}"));
        }
        if probe().await {
            return Ok(());
        }
        if Instant::now() > deadline {
            return Err(format!("{what} was not ready within 15 s"));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

// ------------------------------------------------------------------ snmpd

pub const COMMUNITY: &str = "probeward-test-ro";
pub const V3_USER: &str = "pwtestuser";
pub const V3_AUTH_PASS: &str = "auth-pass-for-tests";
pub const V3_PRIV_PASS: &str = "priv-pass-for-tests";

pub struct SnmpDaemon {
    pub port: u16,
    _daemon: Daemon,
}

pub async fn start_snmpd() -> Option<SnmpDaemon> {
    start_snmpd_with("").await
}

/// Like [`start_snmpd`], with more lines for `snmpd.conf` (for example `pass` extensions).
pub async fn start_snmpd_with(extra_conf: &str) -> Option<SnmpDaemon> {
    let Some(bin) = find_binary("snmpd") else {
        unavailable(
            "snmpd",
            "Install net-snmp (the `snmpd` binary), for example `apt install snmpd` or `pacman -S net-snmp`.",
        );
        return None;
    };
    let mut last = String::new();
    for _ in 0..3 {
        let dir = TempDir::new().expect("temp dir");
        let persist = dir.path().join("persist");
        std::fs::create_dir(&persist).expect("persist dir");
        let conf = dir.path().join("snmpd.conf");
        std::fs::write(
            &conf,
            format!(
                "rocommunity {COMMUNITY} default\n\
                 view all included .1\n\
                 createUser {V3_USER} SHA {V3_AUTH_PASS} AES {V3_PRIV_PASS}\n\
                 rouser {V3_USER} authPriv .1\n\
                 syslocation Test lab\n\
                 syscontact ops@example.invalid\n\
                 {extra_conf}\n"
            ),
        )
        .expect("write snmpd.conf");
        let port = free_udp_port();
        let mut cmd = Command::new(&bin);
        cmd.args(["-C", "-c"])
            .arg(&conf)
            .args(["-f", "-Lo"])
            .arg(format!("udp:127.0.0.1:{port}"))
            .env("SNMP_PERSISTENT_DIR", &persist);
        let mut daemon = Daemon::spawn(cmd, dir).expect("spawn snmpd");
        let ready = wait_ready(&mut daemon, "snmpd", || async {
            use probeward_model::Credential;
            use probeward_sensors::proto::snmp::{Oid, SnmpClient, SystemSnmp};
            let cred = Credential::SnmpV2c {
                community: COMMUNITY.into(),
            };
            let addr = format!("127.0.0.1:{port}").parse().expect("addr");
            match SystemSnmp
                .open(addr, &cred, Duration::from_millis(400))
                .await
            {
                Ok(s) => s
                    .get(&[Oid::new(&[1, 3, 6, 1, 2, 1, 1, 1, 0])])
                    .await
                    .is_ok(),
                Err(_) => false,
            }
        })
        .await;
        match ready {
            Ok(()) => {
                return Some(SnmpDaemon {
                    port,
                    _daemon: daemon,
                });
            }
            Err(e) => last = e,
        }
    }
    panic!("could not start snmpd: {last}");
}

// ------------------------------------------------------------------ sshd

pub struct SshDaemon {
    pub port: u16,
    pub user: String,
    /// OpenSSH private key the daemon accepts.
    pub good_key: String,
    /// OpenSSH private key the daemon rejects.
    pub bad_key: String,
    /// The host key directory, reusable to restart a daemon with the same identity.
    pub host_key: PathBuf,
    _daemon: Daemon,
}

fn run_ok(cmd: &mut Command) {
    let out = cmd.output().expect("run command");
    assert!(
        out.status.success(),
        "{cmd:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn keygen(bin: &Path, path: &Path) {
    run_ok(
        Command::new(bin)
            .args([
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "probeward-test",
                "-f",
            ])
            .arg(path),
    );
}

pub fn current_user() -> String {
    let out = Command::new("id").arg("-un").output().expect("run id");
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// Start sshd. `host_key` reuses an existing host key file, `port` a fixed port (to bring a
/// daemon back under another identity on the same address).
pub async fn start_sshd(host_key: Option<&Path>, port: Option<u16>) -> Option<SshDaemon> {
    let Some(sshd) = find_binary("sshd") else {
        unavailable(
            "sshd",
            "Install OpenSSH server (the `sshd` binary), for example `apt install openssh-server` or `pacman -S openssh`.",
        );
        return None;
    };
    let Some(keygen_bin) = find_binary("ssh-keygen") else {
        unavailable(
            "ssh-keygen",
            "Install the OpenSSH client tools (`ssh-keygen`).",
        );
        return None;
    };
    let mut last = String::new();
    for _ in 0..3 {
        let dir = TempDir::new().expect("temp dir");
        let p = dir.path();
        let host = match host_key {
            Some(h) => h.to_path_buf(),
            None => {
                let h = p.join("host_key");
                keygen(&keygen_bin, &h);
                h
            }
        };
        let good = p.join("good_key");
        let bad = p.join("bad_key");
        keygen(&keygen_bin, &good);
        keygen(&keygen_bin, &bad);
        std::fs::copy(p.join("good_key.pub"), p.join("authorized_keys")).expect("authorized_keys");
        let port = port.unwrap_or_else(free_tcp_port);
        let conf = p.join("sshd_config");
        std::fs::write(
            &conf,
            format!(
                "Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nPidFile {}\nAuthorizedKeysFile {}\n\
                 UsePAM no\nStrictModes no\nPubkeyAuthentication yes\nPasswordAuthentication no\n\
                 KbdInteractiveAuthentication no\n",
                host.display(),
                p.join("sshd.pid").display(),
                p.join("authorized_keys").display(),
            ),
        )
        .expect("write sshd_config");
        let mut cmd = Command::new(&sshd);
        cmd.arg("-f").arg(&conf).args(["-D", "-e"]);
        let good_pem = std::fs::read_to_string(&good).expect("good key");
        let bad_pem = std::fs::read_to_string(&bad).expect("bad key");
        let mut daemon = Daemon::spawn(cmd, dir).expect("spawn sshd");
        let ready = wait_ready(&mut daemon, "sshd", || async {
            use tokio::io::AsyncReadExt;
            let Ok(mut s) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await else {
                return false;
            };
            let mut buf = [0u8; 8];
            matches!(
                tokio::time::timeout(Duration::from_millis(500), s.read(&mut buf)).await,
                Ok(Ok(n)) if n >= 4 && buf.starts_with(b"SSH-")
            )
        })
        .await;
        match ready {
            Ok(()) => {
                return Some(SshDaemon {
                    port,
                    user: current_user(),
                    good_key: good_pem,
                    bad_key: bad_pem,
                    host_key: host,
                    _daemon: daemon,
                });
            }
            Err(e) => last = e,
        }
    }
    panic!("could not start sshd: {last}");
}

// --------------------------------------------------------------------------- dnsmasq

pub struct DnsDaemon {
    pub port: u16,
    _daemon: Daemon,
}

/// A real `dnsmasq` as a DNS server on a random port, answering for the zone `test.local` and
/// nothing else: names under it that are not defined are NXDOMAIN, names outside it are
/// REFUSED (no upstream resolver).
pub async fn start_dnsmasq() -> Option<DnsDaemon> {
    let Some(bin) = find_binary("dnsmasq") else {
        unavailable(
            "dnsmasq",
            "Install dnsmasq, for example `apt install dnsmasq-base` or `pacman -S dnsmasq`.",
        );
        return None;
    };
    let mut last = String::new();
    for _ in 0..3 {
        let dir = TempDir::new().expect("temp dir");
        let port = free_udp_port();
        // Two addresses for one name come from a hosts file; --host-record takes only one.
        let hosts = dir.path().join("hosts");
        std::fs::write(
            &hosts,
            "192.0.2.5 www.test.local\n192.0.2.6 www.test.local\n",
        )
        .expect("write hosts");
        let mut cmd = Command::new(&bin);
        cmd.arg(format!("--addn-hosts={}", hosts.display()));
        cmd.args([
            "--keep-in-foreground",
            "--conf-file=/dev/null",
            "--no-resolv",
            "--no-hosts",
            "--bind-interfaces",
            "--listen-address=127.0.0.1",
            "--cache-size=0",
            "--local=/test.local/",
            "--host-record=v6.test.local,2001:db8::5",
            "--txt-record=txt.test.local,probeward says hello",
            "--mx-host=test.local,mail.test.local,10",
            "--cname=alias.test.local,www.test.local",
        ])
        .arg(format!("--port={port}"))
        .arg(format!(
            "--pid-file={}",
            dir.path().join("dnsmasq.pid").display()
        ))
        .arg(format!("--user={}", current_user()));
        let mut daemon = Daemon::spawn(cmd, dir).expect("spawn dnsmasq");
        let ready = wait_ready(&mut daemon, "dnsmasq", || async {
            use probeward_sensors::proto::dns::{DnsClient, DnsQuery, RecordType, SystemDns};
            let q = DnsQuery {
                name: "www.test.local".into(),
                rtype: RecordType::A,
                server: std::net::SocketAddr::from(([127, 0, 0, 1], port)),
                timeout: Duration::from_millis(300),
            };
            SystemDns.query(&q).await.is_ok()
        })
        .await;
        match ready {
            Ok(()) => {
                return Some(DnsDaemon {
                    port,
                    _daemon: daemon,
                });
            }
            Err(e) => last = e,
        }
    }
    panic!("could not start dnsmasq: {last}");
}
