//! The OpenBao settings, read from the same `PROBEWARD_OPENBAO_*` variables by the core and by a
//! remote probe. The integration is off unless `PROBEWARD_OPENBAO_ADDR` is set.

use async_trait::async_trait;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use url::Url;
use zeroize::Zeroizing;

pub const DEFAULT_REFRESH: Duration = Duration::from_secs(60);
pub const DEFAULT_LIFETIME: Duration = Duration::from_secs(15 * 60);
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// Where the AppRole secret id comes from. It is read at every login, so a rotated secret id is
/// picked up without a restart.
#[async_trait]
pub trait SecretIdSource: Send + Sync {
    async fn secret_id(&self) -> Result<Zeroizing<String>, String>;
}

/// A file holding only the secret id, readable by its owner only.
pub struct SecretIdFile(pub PathBuf);

#[async_trait]
impl SecretIdSource for SecretIdFile {
    async fn secret_id(&self) -> Result<Zeroizing<String>, String> {
        read_private_text(&self.0)
    }
}

/// Read a small file that holds a secret: it must not be readable by group or others, and its
/// content is trimmed. Errors name the file, never what is in it.
pub fn read_private_text(path: &Path) -> Result<Zeroizing<String>, String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = f
            .metadata()
            .map_err(|e| format!("{}: {e}", path.display()))?
            .permissions()
            .mode()
            & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "{} is readable by group or others (mode {mode:o}); run `chmod 600` on it",
                path.display()
            ));
        }
    }
    let mut buf = Zeroizing::new(String::new());
    (&mut f)
        .take(64 * 1024)
        .read_to_string(&mut buf)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let trimmed = Zeroizing::new(buf.trim().to_owned());
    if trimmed.is_empty() {
        return Err(format!("{} is empty", path.display()));
    }
    Ok(trimmed)
}

/// How Probeward logs in to OpenBao.
#[derive(Clone)]
pub enum AuthConfig {
    /// AppRole: a role id (not secret) and a secret id.
    AppRole {
        mount: String,
        role_id: String,
        secret_id: Arc<dyn SecretIdSource>,
    },
    /// TLS certificate auth: the client certificate presented on every connection, and
    /// optionally the name of the certificate role to log in as.
    Cert {
        mount: String,
        role: Option<String>,
        cert_file: PathBuf,
        key_file: PathBuf,
    },
    /// A token kept in a file by something else, such as OpenBao Agent's file sink. Read again
    /// whenever the store refuses the one in memory. Probeward does not renew it.
    TokenFile { path: PathBuf },
}

impl fmt::Debug for AuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthConfig::AppRole { mount, .. } => write!(f, "AppRole(auth/{mount})"),
            AuthConfig::Cert { mount, role, .. } => write!(f, "Cert(auth/{mount}, {role:?})"),
            AuthConfig::TokenFile { path } => write!(f, "TokenFile({})", path.display()),
        }
    }
}

/// Everything needed to talk to one OpenBao server.
#[derive(Clone, Debug)]
pub struct OpenBaoConfig {
    /// Base address, such as `https://bao.example.org:8200`.
    pub addr: Url,
    /// The authority to trust for the store's certificate, instead of the system store.
    pub ca_file: Option<PathBuf>,
    /// An OpenBao namespace, sent as `X-Vault-Namespace`.
    pub namespace: Option<String>,
    pub auth: AuthConfig,
    /// A value read is used for this long before it is read again.
    pub refresh: Duration,
    /// How long the last value read is still used while the store cannot be read.
    pub lifetime: Duration,
    /// For one request to the store.
    pub timeout: Duration,
}

/// The variables, for the documentation and for error messages.
pub const VARS: &[&str] = &[
    "PROBEWARD_OPENBAO_ADDR",
    "PROBEWARD_OPENBAO_CA_FILE",
    "PROBEWARD_OPENBAO_NAMESPACE",
    "PROBEWARD_OPENBAO_AUTH",
    "PROBEWARD_OPENBAO_AUTH_MOUNT",
    "PROBEWARD_OPENBAO_ROLE_ID",
    "PROBEWARD_OPENBAO_SECRET_ID_FILE",
    "PROBEWARD_OPENBAO_SECRET_ID_CREDENTIAL",
    "PROBEWARD_OPENBAO_CLIENT_CERT_FILE",
    "PROBEWARD_OPENBAO_CLIENT_KEY_FILE",
    "PROBEWARD_OPENBAO_CERT_ROLE",
    "PROBEWARD_OPENBAO_TOKEN_FILE",
    "PROBEWARD_OPENBAO_REFRESH_SECS",
    "PROBEWARD_OPENBAO_LIFETIME_SECS",
    "PROBEWARD_OPENBAO_TIMEOUT_SECS",
];

/// Whether an address may be used over plain HTTP: only to this machine, as a development
/// server does. Anything else must be HTTPS, so a token never crosses a network in the clear.
fn loopback(u: &Url) -> bool {
    match u.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(a)) => a.is_loopback(),
        Some(url::Host::Ipv6(a)) => a.is_loopback(),
        None => false,
    }
}

fn secs(
    get: &dyn Fn(&str) -> Option<String>,
    key: &str,
    default: Duration,
    range: (u64, u64),
) -> Result<Duration, String> {
    match get(key) {
        None => Ok(default),
        Some(v) => match v.parse::<u64>() {
            Ok(n) if n >= range.0 && n <= range.1 => Ok(Duration::from_secs(n)),
            _ => Err(format!(
                "{key}: {v:?} is not a number of seconds from {} to {}",
                range.0, range.1
            )),
        },
    }
}

impl OpenBaoConfig {
    /// Read the settings. `None` when `PROBEWARD_OPENBAO_ADDR` is not set: the integration is
    /// off. `credential_secret_id` turns `PROBEWARD_OPENBAO_SECRET_ID_CREDENTIAL` into a source;
    /// only the core has a vault to read it from, so a probe passes `None` and the variable is
    /// refused there.
    pub fn from_lookup(
        get: &dyn Fn(&str) -> Option<String>,
        credential_secret_id: Option<&dyn Fn(String) -> Arc<dyn SecretIdSource>>,
    ) -> Result<Option<OpenBaoConfig>, String> {
        let get = |k: &str| {
            get(k)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let Some(addr) = get("PROBEWARD_OPENBAO_ADDR") else {
            if let Some(k) = VARS[1..].iter().find(|k| get(k).is_some()) {
                return Err(format!(
                    "{k} is set but PROBEWARD_OPENBAO_ADDR is not; set the store's address too"
                ));
            }
            return Ok(None);
        };
        let addr = Url::parse(&addr)
            .map_err(|_| format!("PROBEWARD_OPENBAO_ADDR: {addr:?} is not a URL"))?;
        match addr.scheme() {
            "https" => {}
            "http" if loopback(&addr) => {}
            "http" => {
                return Err(
                    "PROBEWARD_OPENBAO_ADDR: plain http is only accepted to this machine \
                     (localhost); use https"
                        .into(),
                );
            }
            _ => return Err("PROBEWARD_OPENBAO_ADDR: must be an https URL".into()),
        }
        if !addr.username().is_empty() || addr.password().is_some() || addr.query().is_some() {
            return Err("PROBEWARD_OPENBAO_ADDR: give only the scheme, host, port and path".into());
        }
        let mount = |default: &str| -> Result<String, String> {
            let m = get("PROBEWARD_OPENBAO_AUTH_MOUNT").unwrap_or_else(|| default.to_owned());
            probeward_model::check_store_path(&m)
                .map_err(|e| format!("PROBEWARD_OPENBAO_AUTH_MOUNT: {e}"))?;
            Ok(m)
        };
        let path = |k: &str| get(k).map(PathBuf::from);
        let method = get("PROBEWARD_OPENBAO_AUTH").unwrap_or_else(|| "approle".into());
        let auth = match method.as_str() {
            "approle" => {
                let role_id = get("PROBEWARD_OPENBAO_ROLE_ID")
                    .ok_or("PROBEWARD_OPENBAO_ROLE_ID is required for AppRole")?;
                let secret_id: Arc<dyn SecretIdSource> = match (
                    path("PROBEWARD_OPENBAO_SECRET_ID_FILE"),
                    get("PROBEWARD_OPENBAO_SECRET_ID_CREDENTIAL"),
                ) {
                    (Some(p), None) => Arc::new(SecretIdFile(p)),
                    (None, Some(name)) => match credential_secret_id {
                        Some(f) => f(name),
                        None => {
                            return Err(
                                "PROBEWARD_OPENBAO_SECRET_ID_CREDENTIAL is for the core; a probe \
                                 reads its secret id from PROBEWARD_OPENBAO_SECRET_ID_FILE"
                                    .into(),
                            );
                        }
                    },
                    (Some(_), Some(_)) => {
                        return Err("set PROBEWARD_OPENBAO_SECRET_ID_FILE or \
                                    PROBEWARD_OPENBAO_SECRET_ID_CREDENTIAL, not both"
                            .into());
                    }
                    (None, None) => {
                        return Err("AppRole needs PROBEWARD_OPENBAO_SECRET_ID_FILE or \
                                    PROBEWARD_OPENBAO_SECRET_ID_CREDENTIAL"
                            .into());
                    }
                };
                AuthConfig::AppRole {
                    mount: mount("approle")?,
                    role_id,
                    secret_id,
                }
            }
            "cert" => {
                if addr.scheme() != "https" {
                    return Err("certificate auth needs an https PROBEWARD_OPENBAO_ADDR".into());
                }
                AuthConfig::Cert {
                    mount: mount("cert")?,
                    role: get("PROBEWARD_OPENBAO_CERT_ROLE"),
                    cert_file: path("PROBEWARD_OPENBAO_CLIENT_CERT_FILE")
                        .ok_or("PROBEWARD_OPENBAO_CLIENT_CERT_FILE is required for cert auth")?,
                    key_file: path("PROBEWARD_OPENBAO_CLIENT_KEY_FILE")
                        .ok_or("PROBEWARD_OPENBAO_CLIENT_KEY_FILE is required for cert auth")?,
                }
            }
            "token_file" => AuthConfig::TokenFile {
                path: path("PROBEWARD_OPENBAO_TOKEN_FILE")
                    .ok_or("PROBEWARD_OPENBAO_TOKEN_FILE is required for token_file auth")?,
            },
            other => {
                return Err(format!(
                    "PROBEWARD_OPENBAO_AUTH: {other:?} is not approle, cert or token_file"
                ));
            }
        };
        let refresh = secs(
            &get,
            "PROBEWARD_OPENBAO_REFRESH_SECS",
            DEFAULT_REFRESH,
            (5, 86_400),
        )?;
        let lifetime = secs(
            &get,
            "PROBEWARD_OPENBAO_LIFETIME_SECS",
            DEFAULT_LIFETIME,
            (0, 7 * 86_400),
        )?;
        if lifetime < refresh {
            return Err("PROBEWARD_OPENBAO_LIFETIME_SECS must not be shorter than \
                 PROBEWARD_OPENBAO_REFRESH_SECS"
                .into());
        }
        Ok(Some(OpenBaoConfig {
            addr,
            ca_file: path("PROBEWARD_OPENBAO_CA_FILE"),
            namespace: get("PROBEWARD_OPENBAO_NAMESPACE"),
            auth,
            refresh,
            lifetime,
            timeout: secs(
                &get,
                "PROBEWARD_OPENBAO_TIMEOUT_SECS",
                DEFAULT_TIMEOUT,
                (1, 120),
            )?,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn parse(vars: &[(&str, &str)]) -> Result<Option<OpenBaoConfig>, String> {
        let m: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        OpenBaoConfig::from_lookup(&|k| m.get(k).cloned(), None)
    }

    #[test]
    fn off_unless_the_address_is_set_and_a_stray_setting_is_reported() {
        assert!(parse(&[]).unwrap().is_none());
        let e = parse(&[("PROBEWARD_OPENBAO_ROLE_ID", "r")]).unwrap_err();
        assert!(e.contains("PROBEWARD_OPENBAO_ADDR"), "{e}");
    }

    #[test]
    fn plain_http_only_to_this_machine() {
        let base = [
            ("PROBEWARD_OPENBAO_ROLE_ID", "r"),
            ("PROBEWARD_OPENBAO_SECRET_ID_FILE", "/x"),
        ];
        for ok in [
            "http://127.0.0.1:8200",
            "http://localhost:8200",
            "http://[::1]:8200",
            "https://bao.example.org",
        ] {
            let mut v = base.to_vec();
            v.push(("PROBEWARD_OPENBAO_ADDR", ok));
            assert!(parse(&v).unwrap().is_some(), "{ok}");
        }
        for bad in [
            "http://bao.example.org:8200",
            "http://10.0.0.5:8200",
            "ftp://bao",
            "https://user:pw@bao.example.org",
            "https://bao.example.org/?x=1",
            "not a url",
        ] {
            let mut v = base.to_vec();
            v.push(("PROBEWARD_OPENBAO_ADDR", bad));
            assert!(parse(&v).is_err(), "{bad} was accepted");
        }
    }

    #[test]
    fn each_auth_method_needs_its_settings() {
        let a = ("PROBEWARD_OPENBAO_ADDR", "https://bao.example.org");
        assert!(parse(&[a]).unwrap_err().contains("ROLE_ID"));
        assert!(
            parse(&[a, ("PROBEWARD_OPENBAO_ROLE_ID", "r")])
                .unwrap_err()
                .contains("SECRET_ID")
        );
        let e = parse(&[
            a,
            ("PROBEWARD_OPENBAO_ROLE_ID", "r"),
            ("PROBEWARD_OPENBAO_SECRET_ID_CREDENTIAL", "bao"),
        ])
        .unwrap_err();
        assert!(e.contains("for the core"), "{e}");
        let c = parse(&[
            a,
            ("PROBEWARD_OPENBAO_AUTH", "cert"),
            ("PROBEWARD_OPENBAO_CLIENT_CERT_FILE", "/c.pem"),
            ("PROBEWARD_OPENBAO_CLIENT_KEY_FILE", "/k.pem"),
        ])
        .unwrap()
        .unwrap();
        assert!(matches!(c.auth, AuthConfig::Cert { ref mount, .. } if mount == "cert"));
        let e = parse(&[
            ("PROBEWARD_OPENBAO_ADDR", "http://127.0.0.1:8200"),
            ("PROBEWARD_OPENBAO_AUTH", "cert"),
        ])
        .unwrap_err();
        assert!(e.contains("https"), "{e}");
        assert!(parse(&[a, ("PROBEWARD_OPENBAO_AUTH", "userpass")]).is_err());
        assert!(
            parse(&[
                a,
                ("PROBEWARD_OPENBAO_AUTH", "token_file"),
                ("PROBEWARD_OPENBAO_AUTH_MOUNT", "../sys"),
            ])
            .is_err()
        );
    }

    #[test]
    fn the_lifetime_is_at_least_the_refresh_time() {
        let v = [
            ("PROBEWARD_OPENBAO_ADDR", "https://bao.example.org"),
            ("PROBEWARD_OPENBAO_AUTH", "token_file"),
            ("PROBEWARD_OPENBAO_TOKEN_FILE", "/t"),
        ];
        let c = parse(&v).unwrap().unwrap();
        assert_eq!((c.refresh, c.lifetime), (DEFAULT_REFRESH, DEFAULT_LIFETIME));
        let mut w = v.to_vec();
        w.push(("PROBEWARD_OPENBAO_REFRESH_SECS", "600"));
        w.push(("PROBEWARD_OPENBAO_LIFETIME_SECS", "300"));
        assert!(parse(&w).is_err());
        let mut w = v.to_vec();
        w.push(("PROBEWARD_OPENBAO_REFRESH_SECS", "1"));
        assert!(parse(&w).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_secret_id_file_must_be_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("secret-id");
        std::fs::write(&p, "  abc-123\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let e = read_private_text(&p).unwrap_err();
        assert!(e.contains("chmod 600") && !e.contains("abc-123"), "{e}");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_private_text(&p).unwrap().as_str(), "abc-123");
    }
}
