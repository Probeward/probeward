use super::web_common::{certificate_check, validate_fingerprint};
use crate::proto::ldap::{LdapBind, LdapRequest, LdapScope, LdapSecurity};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use probeward_model::{ChannelValue, Credential, FailureKind, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// How the connection is protected.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Security {
    /// Clear text (`ldap` on port 389). A bind password crosses the network as it is.
    None,
    /// `ldap` on port 389, upgraded with StartTLS before anything is bound.
    Starttls,
    /// `ldaps`, TLS from the first byte, on port 636.
    Ldaps,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// Only the base entry itself.
    Base,
    /// The entries directly below the base.
    One,
    /// The base and everything below it.
    Sub,
}

fn default_security() -> Security {
    Security::None
}
fn default_scope() -> Scope {
    Scope::Sub
}
fn default_filter() -> String {
    "(objectClass=*)".into()
}
fn default_size_limit() -> u32 {
    1000
}
fn default_true() -> bool {
    true
}

/// Parameters of the `ldap` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LdapParams {
    /// `none`, `starttls` or `ldaps`.
    #[serde(default = "default_security")]
    pub security: Security,
    /// TCP port. Defaults to 389, or 636 with `ldaps`.
    #[serde(default)]
    pub port: Option<u16>,
    /// Where the search starts, as a distinguished name such as `dc=example,dc=org`. May be
    /// empty with scope `base`, which reads the server's root entry.
    pub base: String,
    /// `base`, `one` or `sub`.
    #[serde(default = "default_scope")]
    pub scope: Scope,
    /// The search filter, as RFC 4515 writes it.
    #[serde(default = "default_filter")]
    pub filter: String,
    /// The most entries the server is asked to return (1 to 1000). A search that reaches it
    /// reports the limit as the count.
    #[serde(default = "default_size_limit")]
    pub size_limit: u32,
    /// An attribute to read from the entries found, for the check of `expected_value`.
    #[serde(default)]
    pub attribute: Option<String>,
    /// A value that at least one of the entries must have in `attribute`, compared without
    /// regard to case. Without it nothing is checked beyond the count.
    #[serde(default)]
    pub expected_value: Option<String>,
    /// The name the server's certificate has to be valid for, and that is sent for SNI.
    /// Defaults to the device's host name when it has one, else its address. Used with
    /// `starttls` and `ldaps`.
    #[serde(default)]
    pub server_name: Option<String>,
    /// Verify the server certificate against the system trust store. Turn off only for
    /// internal certificate authorities that the probe host does not trust.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// Trust exactly the one certificate with this SHA-256 fingerprint (64 hexadecimal digits,
    /// with or without colons), whatever its chain, dates or name say; then `verify_tls` is not
    /// needed. See `openssl x509 -noout -fingerprint -sha256`.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
    /// With `starttls` or `ldaps`, also report how many days the server's certificate, and the
    /// earliest certificate in the chain it sent, remain valid. Read from the same connection,
    /// also when `verify_tls` is off or a pin is set.
    #[serde(default = "default_true")]
    pub check_certificate: bool,
}

pub struct Ldap;

fn scope_of(s: Scope) -> LdapScope {
    match s {
        Scope::Base => LdapScope::Base,
        Scope::One => LdapScope::OneLevel,
        Scope::Sub => LdapScope::Subtree,
    }
}

fn port_of(p: &LdapParams) -> u16 {
    p.port.unwrap_or(match p.security {
        Security::Ldaps => 636,
        _ => 389,
    })
}

/// The check of a filter's parentheses: balanced and not empty. The server does the real
/// parsing; this catches a missing bracket before a poll does.
fn filter_balanced(f: &str) -> bool {
    let mut depth = 0i32;
    let mut escaped = false;
    for c in f.chars() {
        match c {
            '\\' => escaped = !escaped,
            '(' if !escaped => depth += 1,
            ')' if !escaped => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => escaped = false,
        }
    }
    depth == 0 && f.starts_with('(') && f.ends_with(')')
}

impl KindSpec for Ldap {
    const KIND: &'static str = "ldap";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::OptionalSecret;
    type Params = LdapParams;

    fn validate(p: &LdapParams) -> Result<(), ParamError> {
        if p.port == Some(0) {
            return Err(ParamError::field("port", "must be between 1 and 65535"));
        }
        validate_fingerprint("tls_fingerprint", &p.tls_fingerprint)?;
        if p.base.len() > 1024 || p.base.chars().any(char::is_control) {
            return Err(ParamError::field(
                "base",
                "must be a distinguished name of at most 1024 characters",
            ));
        }
        if p.base.is_empty() && p.scope != Scope::Base {
            return Err(ParamError::field(
                "base",
                "may only be empty with scope `base`: searching below the root entry reads everything",
            ));
        }
        if p.filter.len() > 2048
            || p.filter.chars().any(char::is_control)
            || !filter_balanced(&p.filter)
        {
            return Err(ParamError::field(
                "filter",
                "must be a filter in parentheses, such as `(objectClass=person)`",
            ));
        }
        if !(1..=1000).contains(&p.size_limit) {
            return Err(ParamError::field(
                "size_limit",
                "must be between 1 and 1000",
            ));
        }
        match (&p.attribute, &p.expected_value) {
            (Some(a), Some(v)) => {
                if a.is_empty()
                    || a.len() > 128
                    || !a
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == ';' || c == '.')
                {
                    return Err(ParamError::field(
                        "attribute",
                        "must be an attribute name such as `mail` or `memberOf`",
                    ));
                }
                if v.is_empty() || v.len() > 1024 {
                    return Err(ParamError::field(
                        "expected_value",
                        "must be 1 to 1024 characters",
                    ));
                }
            }
            (None, None) => {}
            (Some(_), None) => {
                return Err(ParamError::field(
                    "expected_value",
                    "is needed with `attribute`: give the value to look for",
                ));
            }
            (None, Some(_)) => {
                return Err(ParamError::field(
                    "attribute",
                    "is needed with `expected_value`: name the attribute to read",
                ));
            }
        }
        if let Some(n) = &p.server_name
            && (n.is_empty() || n.contains(char::is_whitespace))
        {
            return Err(ParamError::field(
                "server_name",
                "must be a host name without spaces",
            ));
        }
        Ok(())
    }

    fn identity(p: &LdapParams) -> String {
        format!(
            "ldap:{}:{}:{}",
            port_of(p),
            p.base.to_ascii_lowercase(),
            p.filter
        )
    }

    fn build(p: LdapParams) -> Box<dyn Sensor> {
        Box::new(LdapSensor(p))
    }
}

struct LdapSensor(LdapParams);

/// `user:password`, split at the first colon: a distinguished name hardly ever has one, and a
/// password may.
fn split_login(secret: &str) -> Option<(&str, &str)> {
    secret
        .split_once(':')
        .filter(|(user, pass)| !user.is_empty() && !pass.is_empty())
}

#[async_trait]
impl Sensor for LdapSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let bind = match &ctx.credential {
            None => None,
            Some(Credential::Secret { value }) => match split_login(value) {
                Some((dn, pw)) => Some(LdapBind {
                    dn: dn.to_owned(),
                    password: pw.to_owned(),
                }),
                None => {
                    return PollOutput::failed(
                        FailureKind::Config,
                        "the secret must be in the form <bind name>:<password>, for example \
                         uid=monitor,ou=people,dc=example,dc=org:password",
                        previous,
                    );
                }
            },
            Some(_) => {
                return PollOutput::failed(
                    FailureKind::Config,
                    "the LDAP sensor takes a secret credential holding <bind name>:<password>",
                    previous,
                );
            }
        };
        let tls = p.security != Security::None;
        let req = LdapRequest {
            server: ctx.socket(port_of(p)),
            security: match p.security {
                Security::None => LdapSecurity::None,
                Security::Starttls => LdapSecurity::StartTls,
                Security::Ldaps => LdapSecurity::Ldaps,
            },
            server_name: p
                .server_name
                .clone()
                .or_else(|| ctx.target.hostname.clone())
                .filter(|n| !n.is_empty()),
            verify_tls: p.verify_tls,
            tls_fingerprint: p
                .tls_fingerprint
                .as_deref()
                .and_then(|f| crate::proto::pin::normalise_fingerprint(f).ok()),
            bind,
            base: p.base.clone(),
            scope: scope_of(p.scope),
            filter: p.filter.clone(),
            attributes: p.attribute.iter().cloned().collect(),
            size_limit: p.size_limit,
            timeout: step_timeout(ctx),
        };
        let r = match ctx.clients.ldap.search(&req).await {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };

        let shown_base = if p.base.is_empty() {
            "the root entry"
        } else {
            &p.base
        };
        let mut channels = vec![
            ChannelValue::new("response_ms", ms(r.total)),
            ChannelValue::new("entry_count", r.entries as f64),
        ];
        let mut verdict: Option<Health> = None;
        let mut message = if r.base_missing {
            verdict = Some(Health::Down);
            format!("the search base {shown_base} does not exist on the server")
        } else if r.size_limit_hit {
            format!(
                "at least {} entries below {shown_base} in {:.0} ms (the size limit stopped the search)",
                r.entries,
                ms(r.total)
            )
        } else {
            format!(
                "{} {} below {shown_base} in {:.0} ms",
                r.entries,
                if r.entries == 1 { "entry" } else { "entries" },
                ms(r.total)
            )
        };

        if let (Some(attr), Some(want)) = (&p.attribute, &p.expected_value) {
            let mut seen: Vec<&str> = Vec::new();
            let mut found = false;
            for entry in &r.sample {
                for (name, values) in &entry.attributes {
                    if !name.eq_ignore_ascii_case(attr) {
                        continue;
                    }
                    for v in values {
                        if v.eq_ignore_ascii_case(want) {
                            found = true;
                        } else if seen.len() < 3 && !seen.contains(&v.as_str()) {
                            seen.push(v);
                        }
                    }
                }
            }
            channels.push(ChannelValue::new(
                "value_found",
                if found { 1.0 } else { 0.0 },
            ));
            if found {
                message = format!("{message}; {attr} has the value {want:?}");
            } else if r.entries > 0 {
                verdict = Some(Health::Down);
                let have = if seen.is_empty() {
                    "no entry has that attribute".to_owned()
                } else {
                    format!("values seen: {}", seen.join(", "))
                };
                message = format!("{message}; no entry has {attr} = {want:?} ({have})");
            }
        }

        if tls && p.check_certificate {
            let c = certificate_check(&r.peer_chain, ctx.now.timestamp());
            channels.extend(c.channels);
            if verdict.is_none() || c.verdict.is_some() {
                message = format!("{message}; {}", c.message);
            }
            verdict = verdict.max(c.verdict);
        }
        PollOutput::ok(channels, verdict, Some(message), previous)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_are_checked_for_brackets() {
        for ok in [
            "(objectClass=*)",
            "(&(uid=a)(|(cn=b)(cn=c)))",
            r"(cn=a\(b\))",
        ] {
            assert!(filter_balanced(ok), "{ok}");
        }
        for bad in ["", "objectClass=*", "(uid=a", "uid=a)", "(a=b))(", "((a=b)"] {
            assert!(!filter_balanced(bad), "{bad}");
        }
    }

    #[test]
    fn a_login_is_split_at_the_first_colon() {
        assert_eq!(
            split_login("uid=m,dc=x:pa:ss"),
            Some(("uid=m,dc=x", "pa:ss"))
        );
        assert_eq!(split_login("nocolon"), None);
        assert_eq!(split_login(":pw"), None);
        assert_eq!(split_login("dn:"), None);
    }
}
