use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnmpV3Level {
    NoAuthNoPriv,
    AuthNoPriv,
    AuthPriv,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnmpAuthProtocol {
    Md5,
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnmpPrivProtocol {
    Des,
    Aes128,
    Aes256,
}

/// How a Windows credential authenticates to WinRM.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsAuth {
    /// Kerberos when a realm is set, NTLM when none is. Never one after the other: the
    /// method chosen is the method used, and its failure is reported as it is.
    #[default]
    Negotiate,
    Kerberos,
    Ntlm,
    /// Only over HTTPS, and only when chosen explicitly.
    Basic,
    /// No account of its own: a Windows probe polling over native WMI connects as its own
    /// service account. User name and password stay empty. WinRM refuses it.
    ServiceAccount,
}

impl WindowsAuth {
    pub fn as_str(self) -> &'static str {
        match self {
            WindowsAuth::Negotiate => "negotiate",
            WindowsAuth::Kerberos => "kerberos",
            WindowsAuth::Ntlm => "ntlm",
            WindowsAuth::Basic => "basic",
            WindowsAuth::ServiceAccount => "service_account",
        }
    }
}

/// How the Windows sensors of a device reach it. A device setting, sent to the probe with each
/// sensor; the sensors themselves are the same either way.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsTransport {
    /// WS-Management over HTTP 5985 or HTTPS 5986, from any probe.
    #[default]
    Winrm,
    /// DCOM to the target, or COM on the probe's own machine. Only a Windows probe has it.
    Wmi,
}

impl WindowsTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            WindowsTransport::Winrm => "winrm",
            WindowsTransport::Wmi => "wmi",
        }
    }

    pub fn parse(s: &str) -> Option<WindowsTransport> {
        match s {
            "winrm" => Some(WindowsTransport::Winrm),
            "wmi" => Some(WindowsTransport::Wmi),
            _ => None,
        }
    }
}

/// A secret used to poll a target or deliver a notification.
///
/// The whole value is encrypted in the vault. It must never be serialised into an API
/// response, export, event, log line or notification payload: `Debug` is redacted, and
/// anything outward-facing uses the vault's metadata view (id, name, kind) instead.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Credential {
    SnmpV2c {
        community: String,
    },
    SnmpV3 {
        username: String,
        level: SnmpV3Level,
        #[serde(default)]
        auth_protocol: Option<SnmpAuthProtocol>,
        #[serde(default)]
        auth_password: Option<String>,
        #[serde(default)]
        priv_protocol: Option<SnmpPrivProtocol>,
        #[serde(default)]
        priv_password: Option<String>,
    },
    SshPassword {
        username: String,
        password: String,
    },
    SshKey {
        username: String,
        /// OpenSSH-format private key.
        private_key: String,
        #[serde(default)]
        passphrase: Option<String>,
    },
    /// SMTP login for the email channel.
    Smtp {
        username: String,
        password: String,
    },
    /// A user name and password for a mail or file transfer service (SMTP, IMAP, POP3, FTP).
    /// Kept apart from `smtp`, which is only for sending notification email.
    Login {
        username: String,
        password: String,
    },
    /// A secret URL or token for a notification channel (webhook URL, Discord or Slack webhook
    /// URL, Teams workflow URL, Telegram bot token) or a bearer token for an HTTP check.
    Secret {
        value: String,
    },
    /// A Windows account for WinRM (WS-Management).
    Windows {
        /// `user`, `DOMAIN\user` or `user@realm`.
        username: String,
        password: String,
        /// NetBIOS or DNS domain for NTLM. Empty for a local account.
        #[serde(default)]
        domain: Option<String>,
        /// Kerberos realm, normally the DNS name of the Active Directory domain.
        #[serde(default)]
        realm: Option<String>,
        /// KDC as `host` or `host:port`. Defaults to the realm's name, which in Active
        /// Directory resolves to the domain controllers.
        #[serde(default)]
        kdc: Option<String>,
        #[serde(default)]
        auth: WindowsAuth,
        /// Accept a self-signed or otherwise untrusted HTTPS certificate.
        #[serde(default)]
        tls_accept_self_signed: bool,
    },
    /// What a RADIUS server needs to be asked: the secret it shares with the probe, and the
    /// account and password of the login to try.
    Radius {
        shared_secret: String,
        username: String,
        password: String,
    },
    /// A VMware vSphere account for ESXi or vCenter: a local ESXi user or `user@domain` in
    /// vCenter. A read-only role is enough.
    Vsphere {
        username: String,
        password: String,
    },
    /// A TLS client certificate for a service that authenticates the client by certificate (the
    /// Docker Engine API on its TLS port), and optionally the authority that issued the
    /// server's certificate.
    TlsClient {
        /// PEM: the client certificate, then any intermediate certificates.
        certificate: String,
        /// PEM: the private key of the certificate, unencrypted.
        private_key: String,
        /// PEM: the authority to trust for the server's certificate, instead of the system store.
        #[serde(default)]
        ca_certificate: Option<String>,
    },
    /// A Kubernetes service account token for the API server, and optionally the authority that
    /// issued the API server's certificate. The account should only be able to read.
    Kubernetes {
        /// The bearer token, as `kubectl create token` or a service account token secret gives it.
        token: String,
        /// PEM: the cluster's authority, to trust for the API server's certificate instead of the
        /// system store. Usually `certificate-authority-data` of a kubeconfig, decoded.
        #[serde(default)]
        ca_certificate: Option<String>,
    },
    /// An AWS access key for signing API requests (CloudWatch). The session token is only set
    /// for temporary credentials. The IAM user needs `cloudwatch:GetMetricData` and
    /// `cloudwatch:ListMetrics` and nothing else.
    Aws {
        access_key_id: String,
        secret_access_key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_token: Option<String>,
    },
}

impl Credential {
    /// The kind tag, safe to show.
    pub fn kind(&self) -> &'static str {
        match self {
            Credential::SnmpV2c { .. } => "snmp_v2c",
            Credential::SnmpV3 { .. } => "snmp_v3",
            Credential::SshPassword { .. } => "ssh_password",
            Credential::SshKey { .. } => "ssh_key",
            Credential::Smtp { .. } => "smtp",
            Credential::Login { .. } => "login",
            Credential::Secret { .. } => "secret",
            Credential::Windows { .. } => "windows",
            Credential::Radius { .. } => "radius",
            Credential::Vsphere { .. } => "vsphere",
            Credential::TlsClient { .. } => "tls_client",
            Credential::Kubernetes { .. } => "kubernetes",
            Credential::Aws { .. } => "aws",
        }
    }
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Credential({}, <redacted>)", self.kind())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_prints_secret_material() {
        let c = Credential::SshPassword {
            username: "mon".into(),
            password: "hunter2".into(),
        };
        let s = format!("{c:?}");
        assert!(!s.contains("hunter2") && !s.contains("mon"), "{s}");
    }

    #[test]
    fn windows_debug_is_redacted_and_defaults_apply() {
        let c: Credential = serde_json::from_value(serde_json::json!({
            "kind": "windows", "username": "CORP\\mon", "password": "hunter2"
        }))
        .unwrap();
        let s = format!("{c:?}");
        assert!(!s.contains("hunter2") && !s.contains("mon"), "{s}");
        let Credential::Windows {
            auth,
            realm,
            tls_accept_self_signed,
            ..
        } = c
        else {
            panic!("not a Windows credential");
        };
        assert_eq!(auth, WindowsAuth::Negotiate);
        assert!(realm.is_none() && !tls_accept_self_signed);
    }

    #[test]
    fn radius_debug_is_redacted_and_the_tag_matches() {
        let c = Credential::Radius {
            shared_secret: "s3cret-value".into(),
            username: "alice".into(),
            password: "hunter2".into(),
        };
        let s = format!("{c:?}");
        for hidden in ["s3cret-value", "alice", "hunter2"] {
            assert!(!s.contains(hidden), "{s}");
        }
        let v = serde_json::to_value(&c).unwrap();
        assert_eq!(v["kind"], "radius");
        assert_eq!(c.kind(), "radius");
    }

    #[test]
    fn aws_debug_is_redacted_and_the_tag_matches() {
        let c = Credential::Aws {
            access_key_id: "AKIDEXAMPLE".into(),
            secret_access_key: "wJalrXUt-secret".into(),
            session_token: Some("token-value".into()),
        };
        let s = format!("{c:?}");
        for hidden in ["AKIDEXAMPLE", "wJalrXUt-secret", "token-value"] {
            assert!(!s.contains(hidden), "{s}");
        }
        assert_eq!(serde_json::to_value(&c).unwrap()["kind"], "aws");
        assert_eq!(c.kind(), "aws");
    }

    #[test]
    fn kubernetes_debug_is_redacted_and_the_tag_matches() {
        let c = Credential::Kubernetes {
            token: "eyJhbGciOiJSUzI1NiJ9.test-token".into(),
            ca_certificate: Some(
                "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----".into(),
            ),
        };
        let s = format!("{c:?}");
        for hidden in ["eyJhbGci", "test-token", "MIIB"] {
            assert!(!s.contains(hidden), "{s}");
        }
        assert_eq!(serde_json::to_value(&c).unwrap()["kind"], "kubernetes");
        assert_eq!(c.kind(), "kubernetes");
        let without: Credential =
            serde_json::from_value(serde_json::json!({"kind": "kubernetes", "token": "t"}))
                .unwrap();
        assert_eq!(
            without,
            Credential::Kubernetes {
                token: "t".into(),
                ca_certificate: None
            }
        );
    }

    #[test]
    fn kind_tag_matches_serde_tag() {
        let c = Credential::SnmpV2c {
            community: "public".into(),
        };
        let v = serde_json::to_value(&c).unwrap();
        assert_eq!(v["kind"], c.kind());
    }
}
