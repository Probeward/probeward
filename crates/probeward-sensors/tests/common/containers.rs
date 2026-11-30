//! Containers for targets that cannot run as a plain process: the DMTF Redfish mockup server,
//! and a source of the Monitoring Plugins binaries. Both need Docker; without it the test
//! fails with what to do, unless PROBEWARD_SKIP_DAEMON_TESTS=1.

use super::daemons::{find_binary, free_tcp_port, unavailable};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const REDFISH_IMAGE: &str = "probeward-redfish-mockup:test";

fn docker() -> Option<PathBuf> {
    find_binary("docker")
}

fn dockerfile_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/containers/redfish-mockup")
}

/// A running container, removed when dropped.
pub struct Container {
    name: String,
    pub port: u16,
}

impl Drop for Container {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// The DMTF Redfish mockup server (their `public-rackmount1` mockup) on a random local port.
/// The image is built once from `tests/containers/redfish-mockup/Dockerfile`, which downloads
/// the server from DMTF's repository, so the first run needs network access.
pub async fn start_redfish_mockup() -> Option<Container> {
    let Some(docker) = docker() else {
        unavailable(
            "docker",
            "Install Docker to run the Redfish mockup server container.",
        );
        return None;
    };
    let have = Command::new(&docker)
        .args(["image", "inspect", REDFISH_IMAGE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !have {
        let out = Command::new(&docker)
            .args(["build", "-q", "-t", REDFISH_IMAGE])
            .arg(dockerfile_dir())
            .output()
            .expect("run docker build");
        if !out.status.success() {
            unavailable(
                "the Redfish mockup image",
                &format!(
                    "`docker build` failed (it downloads the mockup server): {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            );
            return None;
        }
    }
    let port = free_tcp_port();
    let name = format!("probeward-redfish-{port}");
    let run = Command::new(&docker)
        .args(["run", "-d", "--rm", "--name", &name, "-p"])
        .arg(format!("127.0.0.1:{port}:8000"))
        .arg(REDFISH_IMAGE)
        .output()
        .expect("run docker");
    assert!(
        run.status.success(),
        "docker run failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    let c = Container { name, port };
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(mut s) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let _ = s
                .write_all(b"GET /redfish/v1 HTTP/1.0\r\nHost: x\r\n\r\n")
                .await;
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf).await;
            if buf.starts_with(b"HTTP/1.0 200") || buf.starts_with(b"HTTP/1.1 200") {
                return Some(c);
            }
        }
        assert!(
            Instant::now() < deadline,
            "the Redfish mockup server did not come up within 30 s"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// The vSphere simulator image, pinned to an exact release. The tests need it pulled once.
pub const VCSIM_IMAGE: &str = "vmware/vcsim:v0.56.2";

/// A running vSphere simulator and the account it accepts.
pub struct Vcsim {
    pub container: Container,
    pub user: String,
    pub password: String,
}

impl Vcsim {
    pub fn port(&self) -> u16 {
        self.container.port
    }
}

/// The govmomi vSphere simulator on a random local port, with a user and password made for this
/// run. `esx` starts it as a single ESXi host, otherwise it is a vCenter with a cluster, a
/// standalone host, datastores and virtual machines. Needs Docker and the pinned image; the
/// image is pulled if it is missing, so the first run needs network access.
pub async fn start_vcsim(esx: bool) -> Option<Vcsim> {
    let Some(docker) = docker() else {
        unavailable(
            "docker",
            "Install Docker to run the vSphere simulator container.",
        );
        return None;
    };
    let have = Command::new(&docker)
        .args(["image", "inspect", VCSIM_IMAGE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !have {
        let out = Command::new(&docker)
            .args(["pull", "-q", VCSIM_IMAGE])
            .output()
            .expect("run docker pull");
        if !out.status.success() {
            unavailable(
                "the vSphere simulator image",
                &format!(
                    "`docker pull {VCSIM_IMAGE}` failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            );
            return None;
        }
    }
    let port = free_tcp_port();
    let name = format!("pwtest-vcsim-{port}");
    // A password for this container only, so no credential is written into the repository.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let user = "monitor".to_owned();
    let password = format!("pw{nanos:x}{port:x}");
    let mut cmd = Command::new(&docker);
    cmd.args(["run", "-d", "--rm", "--name", &name, "-p"])
        .arg(format!("127.0.0.1:{port}:8989"))
        .arg(VCSIM_IMAGE)
        .args([
            "-l",
            "0.0.0.0:8989",
            "-username",
            &user,
            "-password",
            &password,
        ]);
    if esx {
        cmd.arg("-esx");
    }
    let run = cmd.output().expect("run docker");
    assert!(
        run.status.success(),
        "docker run failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    let c = Vcsim {
        container: Container { name, port },
        user,
        password,
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        // The simulator serves TLS only, and answers a plain HTTP request with a refusal; any
        // answer means it is up. The sensors then say more.
        if let Ok(mut s) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let _ = s.write_all(b"GET / HTTP/1.0\r\n\r\n").await;
            let mut buf = [0u8; 16];
            if matches!(
                tokio::time::timeout(Duration::from_millis(500), s.read(&mut buf)).await,
                Ok(Ok(n)) if n > 0
            ) {
                return Some(c);
            }
        }
        assert!(
            Instant::now() < deadline,
            "the vSphere simulator did not come up within 30 s"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// A directory with real Monitoring Plugins binaries. Looks at `PROBEWARD_TEST_PLUGIN_DIR`, the
/// system locations, and a copy cached under the target directory; failing those it extracts
/// them from the Debian package in a container (network access needed once).
pub fn monitoring_plugins_dir() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(p) = std::env::var_os("PROBEWARD_TEST_PLUGIN_DIR") {
        candidates.push(PathBuf::from(p));
    }
    candidates.push("/usr/lib/nagios/plugins".into());
    candidates.push("/usr/lib/monitoring-plugins".into());
    candidates.push("/usr/lib64/nagios/plugins".into());
    let cache = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("monitoring-plugins");
    candidates.push(cache.clone());
    if let Some(found) = candidates
        .into_iter()
        .find(|d| d.join("check_dummy").is_file())
    {
        return Some(found);
    }
    let Some(docker) = docker() else {
        unavailable(
            "the Monitoring Plugins",
            "Install the `monitoring-plugins` package, point PROBEWARD_TEST_PLUGIN_DIR at a directory that holds them, or install Docker so they can be extracted from a Debian image.",
        );
        return None;
    };
    std::fs::create_dir_all(&cache).expect("cache dir");
    let out = Command::new(docker)
        .args(["run", "--rm", "-v"])
        .arg(format!("{}:/out", cache.display()))
        .args([
            "debian:bookworm-slim",
            "sh",
            "-c",
            "apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq --no-install-recommends monitoring-plugins-basic >/dev/null 2>&1 && cp -a /usr/lib/nagios/plugins/. /out/ && chmod -R a+rX /out",
        ])
        .output()
        .expect("run docker");
    if !out.status.success() || !cache.join("check_dummy").is_file() {
        unavailable(
            "the Monitoring Plugins",
            &format!(
                "extracting them from a Debian container failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        );
        return None;
    }
    Some(cache)
}
