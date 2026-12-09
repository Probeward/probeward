//! A credential kept in an external secret store, referred to instead of held.
//!
//! The reference says where the secret is (store, mount, path) and which key of the secret fills
//! each field of the credential. Fields that are neither secret nor an account name (an SNMPv3
//! level, a Windows realm) may be given as plain settings instead. The reference is configuration,
//! not a secret: it is stored in the clear, shown on the credential's page and exported. What the
//! store returns is assembled into an ordinary [`Credential`] at poll time and never kept.

use crate::Credential;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fmt;

/// The longest mount or path accepted, in bytes.
pub const MAX_STORE_PATH: usize = 512;
/// The longest key of a secret accepted, in bytes.
pub const MAX_STORE_KEY: usize = 256;

/// Which external store holds the secret. One today; the reference names it so that others can
/// be added behind the same trait.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalStore {
    /// OpenBao, or anything else that speaks the Vault HTTP API, through its KV version 2
    /// secrets engine.
    Openbao,
}

impl ExternalStore {
    pub fn as_str(self) -> &'static str {
        match self {
            ExternalStore::Openbao => "openbao",
        }
    }
}

/// Where a credential's values are read from.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialReference {
    /// The credential kind the values make up: `ssh_password`, `snmp_v3` and so on.
    pub kind: String,
    pub store: ExternalStore,
    /// The KV version 2 mount, such as `secret` or `kv/site-a`.
    pub mount: String,
    /// The secret's path below the mount, such as `probeward/core-switches`.
    pub path: String,
    /// Credential field to the key of the secret that holds its value.
    pub fields: BTreeMap<String, String>,
    /// Credential fields that are plain settings, given here rather than read from the store.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub settings: BTreeMap<String, Value>,
}

impl fmt::Debug for CredentialReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Nothing here is secret, but it is kept short: the location is what matters in a log.
        write!(
            f,
            "CredentialReference({}, {}:{}/{})",
            self.kind,
            self.store.as_str(),
            self.mount,
            self.path
        )
    }
}

/// A problem with a reference, naming the field of the reference it is in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReferenceError {
    pub field: String,
    pub message: String,
}

impl fmt::Display for ReferenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

/// Why the store's answer could not be made into a credential. The messages name fields and keys,
/// never a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AssembleError {
    /// The secret has no such key.
    MissingKey { field: String, key: String },
    /// The value under the key is not text, a number or a boolean.
    NotText { field: String, key: String },
    /// The values do not make a credential of the kind, for example an unknown SNMPv3 level.
    Invalid { kind: String },
}

impl fmt::Display for AssembleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AssembleError::MissingKey { field, key } => {
                write!(f, "the secret has no key {key:?} (for {field})")
            }
            AssembleError::NotText { field, key } => {
                write!(
                    f,
                    "the secret's key {key:?} (for {field}) is not text, a number or a boolean"
                )
            }
            AssembleError::Invalid { kind } => {
                write!(
                    f,
                    "the secret's values do not make a valid {kind} credential"
                )
            }
        }
    }
}

/// Fields of each kind that may be given as plain settings: the same ones the export treats as
/// not secret. Everything else, account names included, has to come from the store, so that the
/// reference itself never holds anything an export must not show.
fn setting_fields(kind: &str) -> Option<&'static [&'static str]> {
    Some(match kind {
        "snmp_v2c" | "ssh_password" | "ssh_key" | "smtp" | "login" | "secret" | "radius"
        | "vsphere" | "tls_client" | "aws" | "kubernetes" => &[],
        "snmp_v3" => &["level", "auth_protocol", "priv_protocol"],
        "windows" => &["domain", "realm", "kdc", "auth", "tls_accept_self_signed"],
        _ => return None,
    })
}

/// Every field of each kind that can be read from the store.
fn store_fields(kind: &str) -> &'static [&'static str] {
    match kind {
        "snmp_v2c" => &["community"],
        "snmp_v3" => &[
            "username",
            "level",
            "auth_protocol",
            "auth_password",
            "priv_protocol",
            "priv_password",
        ],
        "ssh_password" | "smtp" | "login" | "vsphere" => &["username", "password"],
        "ssh_key" => &["username", "private_key", "passphrase"],
        "secret" => &["value"],
        "windows" => &[
            "username",
            "password",
            "domain",
            "realm",
            "kdc",
            "auth",
            "tls_accept_self_signed",
        ],
        "radius" => &["shared_secret", "username", "password"],
        "tls_client" => &["certificate", "private_key", "ca_certificate"],
        "aws" => &["access_key_id", "secret_access_key", "session_token"],
        "kubernetes" => &["token", "ca_certificate"],
        _ => &[],
    }
}

/// Fields whose value is a boolean, so text read from the store is converted.
fn is_bool_field(field: &str) -> bool {
    field == "tls_accept_self_signed"
}

/// A mount or path: segments of letters, digits and `._-@+=:,~`, separated by single slashes.
/// Anything else (`..`, `?`, `%`, a space, an empty segment) is refused rather than escaped, so a
/// reference cannot reach outside the mount it names or into another API.
pub fn check_store_path(s: &str) -> Result<(), &'static str> {
    if s.is_empty() {
        return Err("must not be empty");
    }
    if s.len() > MAX_STORE_PATH {
        return Err("is too long");
    }
    for seg in s.split('/') {
        if seg.is_empty() {
            return Err("must not start or end with a slash or have two in a row");
        }
        if seg == "." || seg == ".." {
            return Err("must not contain . or .. segments");
        }
        if !seg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-@+=:,~".contains(c))
        {
            return Err("may only contain letters, digits, slashes and ._-@+=:,~");
        }
    }
    Ok(())
}

impl CredentialReference {
    /// Every problem with the reference, before anything is read from a store.
    pub fn problems(&self) -> Vec<ReferenceError> {
        let mut out = Vec::new();
        fn push(out: &mut Vec<ReferenceError>, field: String, message: &str) {
            out.push(ReferenceError {
                field,
                message: message.to_owned(),
            });
        }
        macro_rules! err {
            ($f:expr, $m:expr $(,)?) => {
                push(&mut out, $f, $m)
            };
        }
        let Some(settable) = setting_fields(&self.kind) else {
            err!("kind".into(), "is not a credential kind");
            return out;
        };
        if let Err(m) = check_store_path(&self.mount) {
            err!("mount".into(), m);
        }
        if let Err(m) = check_store_path(&self.path) {
            err!("path".into(), m);
        }
        let readable = store_fields(&self.kind);
        if self.fields.is_empty() {
            err!("fields".into(), "name at least one key of the secret");
        }
        for (field, key) in &self.fields {
            if !readable.contains(&field.as_str()) {
                err!(
                    format!("fields.{field}"),
                    "is not a field of this kind of credential",
                );
            }
            if key.is_empty() || key.len() > MAX_STORE_KEY || key.chars().any(char::is_control) {
                err!(
                    format!("fields.{field}"),
                    "must be the key of the secret, at most 256 characters",
                );
            }
        }
        for field in self.settings.keys() {
            if self.fields.contains_key(field) {
                err!(
                    format!("settings.{field}"),
                    "is also read from the store; give it one way only",
                );
            } else if !settable.contains(&field.as_str()) {
                err!(
                    format!("settings.{field}"),
                    "is secret or an account name, or not a field of this kind; read it from the store",
                );
            }
        }
        if out.is_empty() {
            // Fill every key with a placeholder and see whether that makes a credential: this
            // finds a required field that is neither read nor set, and a setting of the wrong
            // type. The placeholders are not secret, so the message can be passed on.
            let dummy: BTreeMap<&str, Value> = self
                .fields
                .iter()
                .map(|(f, k)| {
                    let v = if is_bool_field(f) {
                        Value::Bool(false)
                    } else {
                        Value::String(placeholder(f).to_owned())
                    };
                    (k.as_str(), v)
                })
                .collect();
            if let Err(e) = self.assemble_from(&dummy) {
                let detail = match e {
                    AssembleError::Invalid { .. } => self.missing_hint(),
                    other => other.to_string(),
                };
                err!("fields".into(), &detail);
            }
        }
        out
    }

    fn missing_hint(&self) -> String {
        let mut probe = Map::new();
        probe.insert("kind".into(), Value::String(self.kind.clone()));
        for (k, v) in &self.settings {
            probe.insert(k.clone(), v.clone());
        }
        for f in self.fields.keys() {
            let v = if is_bool_field(f) {
                Value::Bool(false)
            } else {
                Value::String(placeholder(f).to_owned())
            };
            probe.insert(f.clone(), v);
        }
        match serde_json::from_value::<Credential>(Value::Object(probe)) {
            // Only placeholders and settings went in, so serde's message holds no secret.
            Err(e) => format!("these do not make a {} credential: {e}", self.kind),
            Ok(_) => format!("these do not make a {} credential", self.kind),
        }
    }

    /// Build the credential from the secret's key-value pairs as the store returned them.
    pub fn assemble(&self, secret: &Map<String, Value>) -> Result<Credential, AssembleError> {
        let view: BTreeMap<&str, Value> = secret
            .iter()
            .map(|(k, v)| (k.as_str(), v.clone()))
            .collect();
        let mut view = view;
        let r = self.assemble_from(&view);
        for v in view.values_mut() {
            wipe_value(v);
        }
        r
    }

    fn assemble_from(&self, secret: &BTreeMap<&str, Value>) -> Result<Credential, AssembleError> {
        let mut obj = Map::new();
        obj.insert("kind".into(), Value::String(self.kind.clone()));
        for (k, v) in &self.settings {
            obj.insert(k.clone(), v.clone());
        }
        for (field, key) in &self.fields {
            let Some(v) = secret.get(key.as_str()) else {
                wipe_map(&mut obj);
                return Err(AssembleError::MissingKey {
                    field: field.clone(),
                    key: key.clone(),
                });
            };
            let v = match v {
                Value::String(s) if is_bool_field(field) => match s.trim() {
                    "true" => Value::Bool(true),
                    "false" | "" => Value::Bool(false),
                    _ => {
                        wipe_map(&mut obj);
                        return Err(AssembleError::NotText {
                            field: field.clone(),
                            key: key.clone(),
                        });
                    }
                },
                Value::Bool(b) if is_bool_field(field) => Value::Bool(*b),
                Value::String(s) => Value::String(s.clone()),
                Value::Number(n) => Value::String(n.to_string()),
                Value::Bool(b) => Value::String(b.to_string()),
                _ => {
                    wipe_map(&mut obj);
                    return Err(AssembleError::NotText {
                        field: field.clone(),
                        key: key.clone(),
                    });
                }
            };
            obj.insert(field.clone(), v);
        }
        let mut value = Value::Object(obj);
        // The error could quote a value, so only the kind is kept.
        let r = Credential::deserialize(&value).map_err(|_| AssembleError::Invalid {
            kind: self.kind.clone(),
        });
        wipe_value(&mut value);
        r
    }

    /// The part of the reference an export or an API answer shows: all of it.
    pub fn describe(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
}

/// A placeholder that the kind accepts, for checking a reference's shape.
fn placeholder(field: &str) -> &'static str {
    match field {
        "level" => "auth_priv",
        "auth_protocol" => "sha256",
        "priv_protocol" => "aes128",
        "auth" => "negotiate",
        _ => "x",
    }
}

/// Overwrite the strings in a JSON value before it is dropped. `serde_json` gives no way to
/// zero the buffers in place, so their bytes are replaced with zeros through a fresh string of
/// the same length; this is best effort, like the rest of the in-memory handling.
fn wipe_value(v: &mut Value) {
    match v {
        Value::String(s) => {
            let n = s.len();
            s.clear();
            s.extend(std::iter::repeat_n('\0', n));
        }
        Value::Array(a) => a.iter_mut().for_each(wipe_value),
        Value::Object(m) => wipe_map(m),
        _ => {}
    }
}

fn wipe_map(m: &mut Map<String, Value>) {
    for v in m.values_mut() {
        wipe_value(v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn r(kind: &str, fields: &[(&str, &str)], settings: Value) -> CredentialReference {
        CredentialReference {
            kind: kind.into(),
            store: ExternalStore::Openbao,
            mount: "secret".into(),
            path: "probeward/site-a".into(),
            fields: fields
                .iter()
                .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
                .collect(),
            settings: serde_json::from_value(settings).unwrap(),
        }
    }

    #[test]
    fn an_ssh_password_reference_assembles_from_the_secret() {
        let r = r(
            "ssh_password",
            &[("username", "user"), ("password", "pw")],
            json!({}),
        );
        assert!(r.problems().is_empty(), "{:?}", r.problems());
        let secret = json!({"user": "mon", "pw": "hunter2", "other": {"nested": 1}});
        let c = r.assemble(secret.as_object().unwrap()).unwrap();
        assert_eq!(
            c,
            Credential::SshPassword {
                username: "mon".into(),
                password: "hunter2".into()
            }
        );
    }

    #[test]
    fn snmp_v3_takes_its_level_and_protocols_as_settings() {
        let r = r(
            "snmp_v3",
            &[
                ("username", "u"),
                ("auth_password", "a"),
                ("priv_password", "p"),
            ],
            json!({"level": "auth_priv", "auth_protocol": "sha256", "priv_protocol": "aes128"}),
        );
        assert!(r.problems().is_empty(), "{:?}", r.problems());
        let c = r
            .assemble(
                json!({"u": "mon", "a": "secret-a", "p": "secret-p"})
                    .as_object()
                    .unwrap(),
            )
            .unwrap();
        assert_eq!(c.kind(), "snmp_v3");
    }

    #[test]
    fn secrets_and_account_names_cannot_be_settings() {
        let r = r(
            "ssh_password",
            &[("password", "pw")],
            json!({"username": "mon"}),
        );
        let p = r.problems();
        assert!(p.iter().any(|e| e.field == "settings.username"), "{p:?}");
        let r2 = r2_with_password_setting();
        assert!(r2.problems().iter().any(|e| e.field == "settings.password"));
    }

    fn r2_with_password_setting() -> CredentialReference {
        r(
            "ssh_password",
            &[("username", "u")],
            json!({"password": "hunter2"}),
        )
    }

    #[test]
    fn a_required_field_that_is_neither_read_nor_set_is_named() {
        let r = r("ssh_password", &[("username", "u")], json!({}));
        let p = r.problems();
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].message.contains("password"), "{p:?}");
    }

    #[test]
    fn unknown_fields_kinds_and_bad_paths_are_refused() {
        let mut x = r(
            "ssh_password",
            &[("username", "u"), ("pasword", "p")],
            json!({}),
        );
        assert!(x.problems().iter().any(|e| e.field == "fields.pasword"));
        x.kind = "telnet".into();
        assert_eq!(x.problems()[0].field, "kind");
        for bad in [
            "",
            "/secret",
            "secret/",
            "a//b",
            "a/../b",
            "a/./b",
            "a b",
            "a?x=1",
            "a%2fb",
            "a#b",
            "sys/../auth",
        ] {
            assert!(check_store_path(bad).is_err(), "{bad:?} was accepted");
        }
        for good in [
            "secret",
            "kv/site-a",
            "probeward/core_switches.v2",
            "a@b:c,d~e+f=g",
        ] {
            assert!(check_store_path(good).is_ok(), "{good:?} was refused");
        }
        assert!(check_store_path(&"a".repeat(MAX_STORE_PATH + 1)).is_err());
    }

    #[test]
    fn a_missing_key_or_a_value_that_is_not_text_is_named_without_the_value() {
        let r = r(
            "ssh_password",
            &[("username", "user"), ("password", "pw")],
            json!({}),
        );
        let e = r
            .assemble(json!({"user": "mon"}).as_object().unwrap())
            .unwrap_err();
        assert_eq!(
            e,
            AssembleError::MissingKey {
                field: "password".into(),
                key: "pw".into()
            }
        );
        let e = r
            .assemble(
                json!({"user": "mon", "pw": ["hunter2"]})
                    .as_object()
                    .unwrap(),
            )
            .unwrap_err();
        assert!(matches!(e, AssembleError::NotText { .. }));
        assert!(!e.to_string().contains("hunter2"));
    }

    #[test]
    fn numbers_and_booleans_are_read_as_text_and_flags_as_booleans() {
        let w = r(
            "windows",
            &[
                ("username", "u"),
                ("password", "p"),
                ("tls_accept_self_signed", "tls"),
            ],
            json!({"realm": "EXAMPLE.ORG"}),
        );
        assert!(w.problems().is_empty(), "{:?}", w.problems());
        let c = w
            .assemble(
                json!({"u": "mon", "p": 1234, "tls": "true"})
                    .as_object()
                    .unwrap(),
            )
            .unwrap();
        let Credential::Windows {
            password,
            tls_accept_self_signed,
            realm,
            ..
        } = c
        else {
            panic!("not windows")
        };
        assert_eq!(password, "1234");
        assert!(tls_accept_self_signed);
        assert_eq!(realm.as_deref(), Some("EXAMPLE.ORG"));
    }

    #[test]
    fn an_invalid_value_is_reported_by_kind_only() {
        let r = r("snmp_v3", &[("username", "u"), ("level", "lvl")], json!({}));
        assert!(r.problems().is_empty(), "{:?}", r.problems());
        let e = r
            .assemble(
                json!({"u": "mon", "lvl": "hunter2-level"})
                    .as_object()
                    .unwrap(),
            )
            .unwrap_err();
        assert_eq!(
            e,
            AssembleError::Invalid {
                kind: "snmp_v3".into()
            }
        );
        assert!(!e.to_string().contains("hunter2"));
    }

    #[test]
    fn the_reference_round_trips_and_its_debug_names_the_location() {
        let r = r("secret", &[("value", "token")], json!({}));
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["store"], "openbao");
        let back: CredentialReference = serde_json::from_value(v).unwrap();
        assert_eq!(back, r);
        assert_eq!(
            format!("{r:?}"),
            "CredentialReference(secret, openbao:secret/probeward/site-a)"
        );
    }
}
