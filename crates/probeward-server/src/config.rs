//! Process configuration from `PROBEWARD_*` environment variables. See the crate documentation
//! for the full list.

use chrono::TimeDelta;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

/// Argon2id cost parameters. The defaults follow the OWASP recommendation for Argon2id
/// (19 MiB, two passes, one lane); tests use cheaper ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasswordCost {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for PasswordCost {
    fn default() -> Self {
        PasswordCost {
            memory_kib: 19 * 1024,
            iterations: 2,
            parallelism: 1,
        }
    }
}

impl PasswordCost {
    /// Fast parameters for tests only.
    pub fn for_tests() -> Self {
        PasswordCost {
            memory_kib: 256,
            iterations: 1,
            parallelism: 1,
        }
    }
}

/// An IPv4 or IPv6 network, for the trusted proxy list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpNet {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl IpNet {
    pub fn parse(s: &str) -> Result<IpNet, String> {
        let s = s.trim();
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = addr
            .parse()
            .map_err(|_| format!("{s:?} is not an IP address or network"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(p) => p
                .parse::<u8>()
                .ok()
                .filter(|p| *p <= max)
                .ok_or_else(|| format!("{s:?} has an invalid prefix length"))?,
            None => max,
        };
        Ok(IpNet { addr, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        // Treat IPv4-mapped IPv6 peers as IPv4.
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            v4 => v4,
        };
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(self.prefix))
                };
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(self.prefix))
                };
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

/// Everything the server needs to know before it touches the database.
#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub database_url: String,
    pub listen: SocketAddr,
    pub vault_key_file: PathBuf,
    /// Base URL of the UI as seen by browsers. `https` turns on the `Secure` cookie flag.
    pub public_url: String,
    pub log_filter: String,
    pub log_json: bool,
    /// Peers whose `X-Forwarded-For` header is believed. Default: loopback only.
    pub trusted_proxies: Vec<IpNet>,
    /// A session expires after this much inactivity.
    pub session_idle: TimeDelta,
    /// A session never lives longer than this, however active.
    pub session_max: TimeDelta,
    /// A path on the database's volume, used to measure free space for the disk estimate.
    pub db_volume_path: Option<PathBuf>,
    pub local_probe_name: String,
    pub password_cost: PasswordCost,
    /// Run the monitoring runtime in this process. Off serves the API and UI only.
    pub run_runtime: bool,
    /// Accept an `http` single sign-on issuer on a loopback address. For tests against a local
    /// provider only; real providers must use https.
    pub oidc_allow_http_loopback: bool,
    /// Device templates kept on this server (site templates and imported definitions), read
    /// at the start of every discovery job.
    pub template_dir: Option<PathBuf>,
}

impl ServerConfig {
    pub const DEFAULT_LISTEN: &'static str = "127.0.0.1:8080";
    pub const DEFAULT_VAULT_KEY_FILE: &'static str = "./data/vault.key";
    pub const DEFAULT_PUBLIC_URL: &'static str = "http://localhost:8080";
    pub const DEFAULT_SESSION_IDLE_MINUTES: i64 = 12 * 60;
    pub const DEFAULT_SESSION_MAX_HOURS: i64 = 7 * 24;

    /// Defaults for everything except the database URL.
    pub fn with_database_url(url: impl Into<String>) -> Self {
        ServerConfig {
            database_url: url.into(),
            listen: SocketAddr::from(([127, 0, 0, 1], 8080)),
            vault_key_file: PathBuf::from(Self::DEFAULT_VAULT_KEY_FILE),
            public_url: Self::DEFAULT_PUBLIC_URL.to_owned(),
            // PostgreSQL notices ("relation already exists, skipping") are not news.
            log_filter: "info,sqlx::postgres::notice=warn".to_owned(),
            log_json: false,
            trusted_proxies: default_trusted_proxies(),
            session_idle: TimeDelta::minutes(Self::DEFAULT_SESSION_IDLE_MINUTES),
            session_max: TimeDelta::hours(Self::DEFAULT_SESSION_MAX_HOURS),
            db_volume_path: None,
            local_probe_name: "Local probe".to_owned(),
            password_cost: PasswordCost::default(),
            run_runtime: true,
            oidc_allow_http_loopback: false,
            template_dir: None,
        }
    }

    pub fn from_env() -> Result<Self, String> {
        let vars: HashMap<String, String> = std::env::vars()
            .filter(|(k, _)| k.starts_with("PROBEWARD_"))
            .collect();
        Self::from_vars(&vars)
    }

    /// Parse from a map of variables, so it can be tested without touching the environment.
    pub fn from_vars(vars: &HashMap<String, String>) -> Result<Self, String> {
        let get = |k: &str| vars.get(k).map(|v| v.trim()).filter(|v| !v.is_empty());
        let url = get("PROBEWARD_DATABASE_URL")
            .ok_or("PROBEWARD_DATABASE_URL is required (a PostgreSQL connection string)")?;
        let mut c = ServerConfig::with_database_url(url);
        if let Some(v) = get("PROBEWARD_LISTEN") {
            c.listen = v.parse().map_err(|_| {
                format!("PROBEWARD_LISTEN: {v:?} is not an address like 127.0.0.1:8080")
            })?;
        }
        if let Some(v) = get("PROBEWARD_VAULT_KEY_FILE") {
            c.vault_key_file = PathBuf::from(v);
        }
        if let Some(v) = get("PROBEWARD_PUBLIC_URL") {
            let u = url::Url::parse(v)
                .map_err(|_| format!("PROBEWARD_PUBLIC_URL: {v:?} is not a URL"))?;
            if !matches!(u.scheme(), "http" | "https") {
                return Err("PROBEWARD_PUBLIC_URL must be an http or https URL".into());
            }
            c.public_url = v.trim_end_matches('/').to_owned();
        }
        if let Some(v) = get("PROBEWARD_OIDC_ALLOW_HTTP_LOOPBACK") {
            c.oidc_allow_http_loopback = match v {
                "1" | "true" | "yes" => true,
                "0" | "false" | "no" => false,
                other => {
                    return Err(format!(
                        "PROBEWARD_OIDC_ALLOW_HTTP_LOOPBACK must be true or false, not {other:?}"
                    ));
                }
            };
        }
        if let Some(v) = get("PROBEWARD_LOG") {
            c.log_filter = v.to_owned();
        }
        if let Some(v) = get("PROBEWARD_LOG_FORMAT") {
            c.log_json = match v {
                "json" => true,
                "text" => false,
                other => {
                    return Err(format!(
                        "PROBEWARD_LOG_FORMAT must be json or text, not {other:?}"
                    ));
                }
            };
        }
        if let Some(v) = get("PROBEWARD_TRUSTED_PROXIES") {
            c.trusted_proxies = if v == "none" {
                Vec::new()
            } else {
                v.split(',')
                    .filter(|s| !s.trim().is_empty())
                    .map(IpNet::parse)
                    .collect::<Result<_, _>>()
                    .map_err(|e| format!("PROBEWARD_TRUSTED_PROXIES: {e}"))?
            };
        }
        if let Some(v) = get("PROBEWARD_SESSION_IDLE_MINUTES") {
            let m: i64 = v
                .parse()
                .ok()
                .filter(|m| (5..=60 * 24 * 30).contains(m))
                .ok_or("PROBEWARD_SESSION_IDLE_MINUTES must be between 5 and 43200")?;
            c.session_idle = TimeDelta::minutes(m);
        }
        if let Some(v) = get("PROBEWARD_SESSION_MAX_HOURS") {
            let h: i64 = v
                .parse()
                .ok()
                .filter(|h| (1..=24 * 90).contains(h))
                .ok_or("PROBEWARD_SESSION_MAX_HOURS must be between 1 and 2160")?;
            c.session_max = TimeDelta::hours(h);
        }
        if let Some(v) = get("PROBEWARD_DB_VOLUME_PATH") {
            c.db_volume_path = Some(PathBuf::from(v));
        }
        if let Some(v) = get("PROBEWARD_LOCAL_PROBE_NAME") {
            c.local_probe_name = v.to_owned();
        }
        if let Some(v) = get("PROBEWARD_TEMPLATE_DIR").filter(|v| !v.trim().is_empty()) {
            c.template_dir = Some(PathBuf::from(v));
        }
        if let Some(v) = get("PROBEWARD_NO_RUNTIME") {
            c.run_runtime = match v.trim() {
                "1" | "true" | "yes" => false,
                "0" | "false" | "no" | "" => true,
                other => {
                    return Err(format!(
                        "PROBEWARD_NO_RUNTIME must be true or false, not {other:?}"
                    ));
                }
            };
        }
        Ok(c)
    }

    /// Whether cookies get the `Secure` flag.
    pub fn secure_cookies(&self) -> bool {
        self.public_url.starts_with("https://")
    }
}

fn default_trusted_proxies() -> Vec<IpNet> {
    vec![
        IpNet {
            addr: IpAddr::from([127, 0, 0, 0]),
            prefix: 8,
        },
        IpNet {
            addr: IpAddr::from([0u16, 0, 0, 0, 0, 0, 0, 1]),
            prefix: 128,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn database_url_is_required_and_defaults_apply() {
        assert!(ServerConfig::from_vars(&vars(&[])).is_err());
        let c = ServerConfig::from_vars(&vars(&[("PROBEWARD_DATABASE_URL", "postgres://x/y")]))
            .unwrap();
        assert_eq!(c.listen.to_string(), "127.0.0.1:8080");
        assert!(!c.secure_cookies());
        assert!(
            c.trusted_proxies
                .iter()
                .any(|n| n.contains("127.0.0.1".parse().unwrap()))
        );
        assert!(
            !c.trusted_proxies
                .iter()
                .any(|n| n.contains("10.0.0.1".parse().unwrap()))
        );
    }

    #[test]
    fn values_are_parsed_and_checked() {
        let c = ServerConfig::from_vars(&vars(&[
            ("PROBEWARD_DATABASE_URL", "postgres://x/y"),
            ("PROBEWARD_PUBLIC_URL", "https://mon.example.org/"),
            ("PROBEWARD_TRUSTED_PROXIES", "10.0.0.0/8, 192.0.2.7"),
            ("PROBEWARD_LOG_FORMAT", "json"),
        ]))
        .unwrap();
        assert!(c.secure_cookies());
        assert_eq!(c.public_url, "https://mon.example.org");
        assert!(c.log_json);
        assert!(c.trusted_proxies[0].contains("10.20.30.40".parse().unwrap()));
        assert!(c.trusted_proxies[1].contains("192.0.2.7".parse().unwrap()));
        assert!(!c.trusted_proxies[1].contains("192.0.2.8".parse().unwrap()));
        for bad in [
            ("PROBEWARD_LISTEN", "nope"),
            ("PROBEWARD_PUBLIC_URL", "ftp://x"),
            ("PROBEWARD_TRUSTED_PROXIES", "10.0.0.0/33"),
            ("PROBEWARD_SESSION_IDLE_MINUTES", "1"),
        ] {
            let r = ServerConfig::from_vars(&vars(&[("PROBEWARD_DATABASE_URL", "x"), bad]));
            assert!(r.is_err(), "{bad:?} should be refused");
        }
    }
}
