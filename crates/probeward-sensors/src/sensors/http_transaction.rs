//! The `http_transaction` sensor: a sequence of HTTP steps with cookies kept and values carried
//! from one step to the next, timed step by step.
//!
//! One poll is one run through the steps. The cookie jar and the extracted values live for that
//! run only. Every request goes to the device the sensor is on (any port of it): a redirect or a
//! form that points to another host is not followed and not submitted, so the sign-in and the
//! cookies never reach a place the device's credential was not meant for.

use super::http_content::compile;
use super::mail_common::login_of;
use super::rest_json::{parse_path, resolve};
use super::web_common::{
    Header, Scheme, apply_tls, base64, header_looks_secret, request_for, validate_fingerprint,
    validate_header_name, validate_path,
};
use super::web_cookies::CookieJar;
use super::web_html::{self, Token};
use crate::proto::login::Login;
use crate::proto::web::{WebBody, WebMethod, WebRequest, WebResponse};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use probeward_model::{ChannelDescriptor, ChannelValue, FailureKind, Health, ValueLabel};
use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::RangeInclusive;
use std::time::Duration;
use url::Url;

const MAX_STEPS: usize = 20;
const MAX_FIELDS: usize = 50;
const MAX_BODY: u32 = 10 * 1024 * 1024;
const MAX_PATTERN: usize = 1000;
const MAX_VALUE: usize = 8192;
const RESERVED: &[&str] = &["username", "password"];

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "UPPERCASE")]
pub enum StepMethod {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
}

impl StepMethod {
    fn web(self) -> WebMethod {
        match self {
            StepMethod::Get => WebMethod::Get,
            StepMethod::Head => WebMethod::Head,
            StepMethod::Post => WebMethod::Post,
            StepMethod::Put => WebMethod::Put,
            StepMethod::Patch => WebMethod::Patch,
            StepMethod::Delete => WebMethod::Delete,
        }
    }
    fn carries_body(self) -> bool {
        matches!(self, StepMethod::Post | StepMethod::Put | StepMethod::Patch)
    }
}

/// A form field: a name and a value that may use `{{variable}}`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FormField {
    pub name: String,
    pub value: String,
}

/// Send the form found in the page the previous step returned: its address, its method and the
/// fields a browser would send, with the fields given here set on top.
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SubmitForm {
    /// The `id` or `name` of the form. Without it, the first form that has a password field,
    /// or else the first form.
    #[serde(default)]
    pub form: Option<String>,
    /// Fields to set or add, for example `username` and `password` as `{{username}}` and
    /// `{{password}}`, which are read from the credential.
    #[serde(default)]
    pub fields: Vec<FormField>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExtractFrom {
    /// A capture group of a regular expression run over the body. `key` is the expression.
    BodyRegex,
    /// A value in a JSON body. `key` is a JSON Pointer or a simple path, as for `rest_json`.
    Json,
    /// A response header. `key` is its name.
    Header,
    /// A query (or fragment) parameter of the `Location` header, such as the `code` an
    /// authorisation server redirects with. `key` is the parameter's name.
    LocationQuery,
    /// The value of the input (or `meta` tag) with this name in an HTML page, such as a
    /// forgery token. `key` is its name.
    HtmlInput,
}

fn one() -> u8 {
    1
}
fn default_true() -> bool {
    true
}

/// A value taken from a step's response, to be used as `{{name}}` in later steps.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Extract {
    /// The variable's name: lower case letters, digits and `_`, starting with a letter, at most
    /// 32 characters. `username` and `password` are the credential's and cannot be used.
    pub name: String,
    pub from: ExtractFrom,
    /// Where to look; see `from`.
    pub key: String,
    /// For `body_regex`: the capture group (0 is the whole match).
    #[serde(default = "one")]
    pub group: u8,
    /// Not finding it makes the step fail. With `false` the variable is left unset.
    #[serde(default = "default_true")]
    pub required: bool,
}

fn default_expected() -> Vec<String> {
    vec!["200-299".into()]
}
fn default_redirects() -> u8 {
    5
}

/// One request of the transaction.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// Shown in messages and on the step's channel. Defaults to `step N`.
    #[serde(default)]
    pub name: Option<String>,
    /// Path and query, starting with `/`, on the device the sensor is on. `{{variable}}` is
    /// replaced by a value from an earlier step (encoded for a URL; `{{variable|raw}}` inserts
    /// it as it is). Exactly one of `path` and `submit_form` is needed.
    #[serde(default)]
    pub path: Option<String>,
    /// Send a form of the previous page instead.
    #[serde(default)]
    pub submit_form: Option<SubmitForm>,
    /// Defaults to `GET`; a submitted form uses its own method.
    #[serde(default)]
    pub method: Option<StepMethod>,
    /// Extra request headers. A header that carries a credential may only take its value from a
    /// variable, such as `Authorization: Bearer {{token}}`.
    #[serde(default)]
    pub headers: Vec<Header>,
    /// Send `Authorization: Bearer` with the value of this variable.
    #[serde(default)]
    pub bearer: Option<String>,
    /// Send `Authorization: Basic` with the `login` credential.
    #[serde(default)]
    pub basic_auth: bool,
    /// Form fields sent as `application/x-www-form-urlencoded` with `POST`, `PUT` or `PATCH`.
    #[serde(default)]
    pub form: Vec<FormField>,
    /// A JSON body for `POST`, `PUT` or `PATCH`. `{{variable}}` is replaced by the value, escaped
    /// for a JSON string; `{{username}}` and `{{password}}` are the credential's.
    #[serde(default)]
    pub json_body: Option<String>,
    /// Status codes that count as healthy: `204`, `2xx` or `200-299`.
    #[serde(default = "default_expected")]
    pub expected_status: Vec<String>,
    /// Redirects to follow, only to the same host (0 to 10). Use 0 to read the `Location` of a
    /// redirect.
    #[serde(default = "default_redirects")]
    pub max_redirects: u8,
    /// Values to keep for later steps.
    #[serde(default)]
    pub extract: Vec<Extract>,
    /// The body must contain this text.
    #[serde(default)]
    pub must_contain: Option<String>,
    /// The body must not contain this text.
    #[serde(default)]
    pub must_not_contain: Option<String>,
    /// The body must match this regular expression (Rust syntax).
    #[serde(default)]
    pub must_match: Option<String>,
    /// The body must not match this regular expression.
    #[serde(default)]
    pub must_not_match: Option<String>,
}

fn default_scheme() -> Scheme {
    Scheme::Https
}
fn default_max_body() -> u32 {
    1024 * 1024
}

/// Parameters of the `http_transaction` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpTransactionParams {
    /// `http` or `https`.
    #[serde(default = "default_scheme")]
    pub scheme: Scheme,
    /// TCP port. Defaults to 80 for http and 443 for https.
    #[serde(default)]
    pub port: Option<u16>,
    /// Verify the server certificate.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
    /// Trust exactly the one certificate with this SHA-256 fingerprint (64 hexadecimal digits,
    /// with or without colons), whatever its chain, dates or name say. It applies to every
    /// request of the transaction.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
    /// The requests, in order (1 to 20). The run stops at the first step that fails.
    pub steps: Vec<Step>,
    /// The most of each response that is read and searched, in bytes (1024 to 10485760).
    #[serde(default = "default_max_body")]
    pub max_body_bytes: u32,
}

pub struct HttpTransaction;

// ------------------------------------------------------------------------------ placeholders

#[derive(Clone, Copy, PartialEq, Eq)]
enum Enc {
    /// Percent-encode, for a path, a query or a form value.
    Url,
    /// Escape for the inside of a JSON string.
    Json,
    /// As it is.
    Raw,
}

fn valid_var(name: &str) -> bool {
    name.len() <= 32
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// The variables a text refers to, with whether each asks to be inserted `|raw`.
fn placeholders(text: &str) -> Result<Vec<(&str, bool)>, String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("{{") {
        let after = &rest[i + 2..];
        let Some(j) = after.find("}}") else {
            return Err("has `{{` without a closing `}}`".into());
        };
        let inner = after[..j].trim();
        let (name, raw) = match inner.strip_suffix("|raw") {
            Some(n) => (n.trim_end(), true),
            None => (inner, false),
        };
        if !valid_var(name) {
            return Err(format!(
                "`{{{{{inner}}}}}` is not a variable name (lower case letters, digits and `_`, \
                 starting with a letter)"
            ));
        }
        out.push((name, raw));
        rest = &after[j + 2..];
    }
    Ok(out)
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn json_escape(s: &str) -> String {
    let quoted = Value::String(s.to_owned()).to_string();
    quoted[1..quoted.len() - 1].to_owned()
}

/// What `{{name}}` stands for during a run.
struct Vars {
    values: BTreeMap<String, String>,
    login: Option<Login>,
}

impl Vars {
    fn get(&self, name: &str) -> Option<&str> {
        match name {
            "username" => self.login.as_ref().map(|l| l.username.as_str()),
            "password" => self.login.as_ref().map(|l| l.password.as_str()),
            _ => self.values.get(name).map(String::as_str),
        }
    }

    /// Replace every placeholder. The error names the variable, never a value.
    fn expand(&self, text: &str, enc: Enc) -> Result<String, String> {
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(i) = rest.find("{{") {
            out.push_str(&rest[..i]);
            let after = &rest[i + 2..];
            let Some(j) = after.find("}}") else {
                return Err("an unclosed `{{`".into());
            };
            let inner = after[..j].trim();
            let (name, raw) = match inner.strip_suffix("|raw") {
                Some(n) => (n.trim_end(), true),
                None => (inner, false),
            };
            let value = self.get(name).ok_or_else(|| {
                if RESERVED.contains(&name) {
                    format!("`{{{{{name}}}}}` needs a login credential, and none is assigned")
                } else {
                    format!("`{{{{{name}}}}}` has no value: no earlier step set it")
                }
            })?;
            match (enc, raw) {
                (Enc::Json, _) => out.push_str(&json_escape(value)),
                (Enc::Url, false) => out.push_str(&percent_encode(value)),
                _ => out.push_str(value),
            }
            rest = &after[j + 2..];
        }
        out.push_str(rest);
        Ok(out)
    }
}

// ------------------------------------------------------------------------------- validation

impl Step {
    fn label(&self, index: usize) -> String {
        match &self.name {
            Some(n) => format!("step {} ({n})", index + 1),
            None => format!("step {}", index + 1),
        }
    }

    fn short_name(&self, index: usize) -> String {
        self.name
            .clone()
            .unwrap_or_else(|| format!("Step {}", index + 1))
    }

    /// The texts of the step that may name the password: bodies and form fields.
    fn body_texts(&self) -> Vec<&str> {
        let mut v: Vec<&str> = self.form.iter().map(|f| f.value.as_str()).collect();
        v.extend(self.json_body.as_deref());
        if let Some(s) = &self.submit_form {
            v.extend(s.fields.iter().map(|f| f.value.as_str()));
        }
        v
    }

    /// Texts in which only `{{username}}` is allowed from the credential.
    fn head_texts(&self) -> Vec<&str> {
        let mut v: Vec<&str> = self.path.as_deref().into_iter().collect();
        v.extend(self.headers.iter().map(|h| h.value.as_str()));
        v.extend(self.form.iter().map(|f| f.name.as_str()));
        v
    }

    fn uses(&self, var: &str) -> bool {
        self.body_texts()
            .into_iter()
            .chain(self.head_texts())
            .any(|t| {
                placeholders(t)
                    .unwrap_or_default()
                    .iter()
                    .any(|(n, _)| *n == var)
            })
    }

    fn needs_login(&self) -> bool {
        self.basic_auth || self.uses("username") || self.uses("password")
    }
}

fn step_error(i: usize, message: impl Into<String>) -> ParamError {
    ParamError::field("steps", format!("step {}: {}", i + 1, message.into()))
}

fn validate_step(i: usize, s: &Step, defined: &BTreeSet<String>) -> Result<(), ParamError> {
    let bad = |m: String| step_error(i, m);
    if let Some(n) = &s.name
        && (n.is_empty() || n.chars().count() > 60 || n.chars().any(char::is_control))
    {
        return Err(bad(
            "`name` must be 1 to 60 characters without control characters".into(),
        ));
    }
    match (&s.path, &s.submit_form) {
        (Some(_), Some(_)) => return Err(bad("give `path` or `submit_form`, not both".into())),
        (None, None) => return Err(bad("needs a `path` or a `submit_form`".into())),
        (None, Some(_)) if i == 0 => {
            return Err(bad(
                "the first step has no earlier page to take a form from; use `path`".into(),
            ));
        }
        (Some(path), None) => {
            validate_path("path", path).map_err(|e| bad(format!("path: {}", e.message)))?;
            if path.starts_with("//") || path.contains('\\') {
                return Err(bad(
                    "`path` must stay on the device: no `//` at the start and no backslash".into(),
                ));
            }
        }
        _ => {}
    }
    if s.submit_form.is_some() && s.method.is_some() {
        return Err(bad(
            "a submitted form uses the form's own method; leave `method` out".into(),
        ));
    }
    if (!s.form.is_empty() || s.json_body.is_some()) && s.submit_form.is_some() {
        return Err(bad(
            "`form` and `json_body` belong to a step with a `path`".into()
        ));
    }
    let method = s.method.unwrap_or(StepMethod::Get);
    if (!s.form.is_empty() || s.json_body.is_some()) && !method.carries_body() {
        return Err(bad("a body needs `POST`, `PUT` or `PATCH`".into()));
    }
    if !s.form.is_empty() && s.json_body.is_some() {
        return Err(bad("give `form` or `json_body`, not both".into()));
    }
    if s.form.len() > MAX_FIELDS
        || s.submit_form
            .as_ref()
            .is_some_and(|f| f.fields.len() > MAX_FIELDS)
    {
        return Err(bad(format!("at most {MAX_FIELDS} form fields")));
    }
    let fields = s
        .form
        .iter()
        .chain(s.submit_form.iter().flat_map(|f| f.fields.iter()));
    for f in fields {
        if f.name.is_empty() || f.name.len() > 100 || f.name.chars().any(char::is_control) {
            return Err(bad(
                "a form field needs a name of 1 to 100 characters".into()
            ));
        }
        if f.value.len() > 4096 {
            return Err(bad(format!("the value of field `{}` is too long", f.name)));
        }
    }
    if let Some(b) = &s.json_body {
        if b.len() > 64 * 1024 {
            return Err(bad("`json_body` is at most 64 KiB".into()));
        }
        // With a placeholder standing in for a value the text must still be JSON.
        let mut probe = String::new();
        let mut rest = b.as_str();
        while let Some(at) = rest.find("{{") {
            probe.push_str(&rest[..at]);
            probe.push('0');
            let Some(end) = rest[at..].find("}}") else {
                break;
            };
            rest = &rest[at + end + 2..];
        }
        probe.push_str(rest);
        if serde_json::from_str::<Value>(&probe).is_err() {
            return Err(bad("`json_body` is not valid JSON".into()));
        }
    }
    // Which variables each text may use.
    for t in s.head_texts() {
        let refs = placeholders(t).map_err(&bad)?;
        for (n, _) in refs {
            if n == "password" {
                return Err(bad(
                    "`{{password}}` can only go in a form field or a JSON body, not in a path or \
                     a header"
                        .into(),
                ));
            }
            if n != "username" && !defined.contains(n) {
                return Err(bad(format!(
                    "`{{{{{n}}}}}` is used before any step sets it"
                )));
            }
        }
    }
    for t in s.body_texts() {
        for (n, _) in placeholders(t).map_err(&bad)? {
            if !RESERVED.contains(&n) && !defined.contains(n) {
                return Err(bad(format!(
                    "`{{{{{n}}}}}` is used before any step sets it"
                )));
            }
        }
    }
    if s.headers.len() > 16 {
        return Err(bad("at most 16 headers".into()));
    }
    for h in &s.headers {
        validate_header_name("steps", &h.name).map_err(|e| bad(e.message))?;
        let lower = h.name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "content-length" | "transfer-encoding" | "cookie" | "content-type"
        ) {
            return Err(bad(format!(
                "header `{}` is set by Probeward and cannot be overridden",
                h.name
            )));
        }
        if h.value.len() > 512 || h.value.chars().any(char::is_control) {
            return Err(bad(format!(
                "the value of header `{}` is too long or has control characters",
                h.name
            )));
        }
        if header_looks_secret(&h.name) && !h.value.contains("{{") {
            return Err(bad(format!(
                "header `{}` looks like a credential. Parameters are stored in clear: take its \
                 value from a variable, as in `Bearer {{{{token}}}}`, or use `bearer` or `basic_auth`",
                h.name
            )));
        }
    }
    if let Some(b) = &s.bearer {
        if !defined.contains(b.as_str()) {
            return Err(bad(format!(
                "`bearer` names `{b}`, which no earlier step sets"
            )));
        }
        if s.basic_auth {
            return Err(bad("give `bearer` or `basic_auth`, not both".into()));
        }
    }
    if (s.bearer.is_some() || s.basic_auth)
        && s.headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("authorization"))
    {
        return Err(bad(
            "an `Authorization` header and `bearer` or `basic_auth` clash".into(),
        ));
    }
    if s.expected_status.is_empty() {
        return Err(bad("`expected_status` needs at least one entry".into()));
    }
    for e in &s.expected_status {
        if super::http_status::parse_status_spec(e).is_none() {
            return Err(bad(format!(
                "`{e}` is not a status code, a class like `2xx` or a range like `200-299`"
            )));
        }
    }
    if s.max_redirects > 10 {
        return Err(bad("`max_redirects` must be at most 10".into()));
    }
    for (field, text) in [
        ("must_contain", &s.must_contain),
        ("must_not_contain", &s.must_not_contain),
    ] {
        if let Some(t) = text
            && (t.is_empty() || t.len() > MAX_PATTERN)
        {
            return Err(bad(format!(
                "`{field}` must be 1 to {MAX_PATTERN} characters; leave it out to skip the check"
            )));
        }
    }
    for (field, pat) in [
        ("must_match", &s.must_match),
        ("must_not_match", &s.must_not_match),
    ] {
        if let Some(t) = pat {
            if t.is_empty() || t.len() > MAX_PATTERN {
                return Err(bad(format!(
                    "`{field}` must be 1 to {MAX_PATTERN} characters"
                )));
            }
            compile(t)
                .map_err(|e| bad(format!("`{field}` is not a usable regular expression: {e}")))?;
        }
    }
    if s.extract.len() > 10 {
        return Err(bad("at most 10 values to extract per step".into()));
    }
    for e in &s.extract {
        if !valid_var(&e.name) || RESERVED.contains(&e.name.as_str()) {
            return Err(bad(format!(
                "`{}` is not a usable variable name (lower case letters, digits and `_`, starting \
                 with a letter; not `username` or `password`)",
                e.name
            )));
        }
        if e.key.is_empty() || e.key.len() > MAX_PATTERN {
            return Err(bad(format!(
                "`key` of `{}` must be 1 to {MAX_PATTERN} characters",
                e.name
            )));
        }
        match e.from {
            ExtractFrom::BodyRegex => {
                let re = compile(&e.key).map_err(|x| {
                    bad(format!("the expression of `{}` is not usable: {x}", e.name))
                })?;
                if usize::from(e.group) >= re.captures_len() {
                    return Err(bad(format!(
                        "`{}` takes capture group {}, which the expression does not have",
                        e.name, e.group
                    )));
                }
            }
            ExtractFrom::Json => {
                parse_path(&e.key).map_err(|m| bad(format!("path of `{}` {m}", e.name)))?;
            }
            ExtractFrom::Header => {
                validate_header_name("steps", &e.key).map_err(|x| bad(x.message))?;
            }
            ExtractFrom::LocationQuery | ExtractFrom::HtmlInput => {}
        }
    }
    Ok(())
}

impl KindSpec for HttpTransaction {
    const KIND: &'static str = "http_transaction";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::OptionalLogin;
    // The steps can send writes (`POST`, `PUT`, `DELETE`) as the account of a login credential the
    // person who attaches the sensor need not be allowed to see.
    const ADMIN_ONLY: bool = true;
    type Params = HttpTransactionParams;
    const DECLARES_CHANNELS: bool = true;

    fn declared_channels(p: &HttpTransactionParams) -> Vec<ChannelDescriptor> {
        let mut out = Vec::new();
        let mut labels = vec![ValueLabel {
            value: 0,
            label: "No step failed".into(),
            health: Some(Health::Up),
        }];
        for (i, s) in p.steps.iter().enumerate() {
            labels.push(ValueLabel {
                value: i as i64 + 1,
                label: s.short_name(i),
                health: Some(Health::Down),
            });
        }
        out.push(ChannelDescriptor::new("failed_step", "Failed step", "").with_labels(labels));
        for (i, s) in p.steps.iter().enumerate() {
            out.push(ChannelDescriptor::new(
                step_key(i).as_str(),
                &format!("{} time", s.short_name(i)),
                "ms",
            ));
        }
        out
    }

    fn validate(p: &HttpTransactionParams) -> Result<(), ParamError> {
        if p.port == Some(0) {
            return Err(ParamError::field("port", "must be between 1 and 65535"));
        }
        validate_fingerprint("tls_fingerprint", &p.tls_fingerprint)?;
        if !(1024..=MAX_BODY).contains(&p.max_body_bytes) {
            return Err(ParamError::field(
                "max_body_bytes",
                format!("must be between 1024 and {MAX_BODY}"),
            ));
        }
        if p.steps.is_empty() || p.steps.len() > MAX_STEPS {
            return Err(ParamError::field(
                "steps",
                format!("needs 1 to {MAX_STEPS} entries"),
            ));
        }
        let mut defined = BTreeSet::new();
        for (i, s) in p.steps.iter().enumerate() {
            validate_step(i, s, &defined)?;
            defined.extend(s.extract.iter().map(|e| e.name.clone()));
        }
        Ok(())
    }

    fn identity(p: &HttpTransactionParams) -> String {
        let port = p.port.unwrap_or_else(|| p.scheme.default_port());
        let first = p
            .steps
            .first()
            .and_then(|s| s.path.as_deref())
            .unwrap_or_default();
        format!(
            "http_transaction:{}:{port}:{}:{first}",
            p.scheme.as_str(),
            p.steps.len()
        )
    }

    fn build(p: HttpTransactionParams) -> Box<dyn Sensor> {
        Box::new(HttpTransactionSensor(p))
    }
}

fn step_key(index: usize) -> String {
    format!("step_{}_ms", index + 1)
}

// ------------------------------------------------------------------------------------ the run

/// The page the last step returned, for the next step's form and values.
struct Page {
    url: Url,
    text: String,
}

struct Run<'a> {
    ctx: &'a PollContext,
    p: &'a HttpTransactionParams,
    origin: Url,
    jar: CookieJar,
    vars: Vars,
    page: Option<Page>,
    deadline: tokio::time::Instant,
    now: i64,
}

/// What a step came to when it was answered: its time, and what was wrong with the answer.
struct StepDone {
    elapsed: Duration,
    problems: Vec<String>,
}

type Fault = (FailureKind, String);

fn config_fault(m: impl Into<String>) -> Fault {
    (FailureKind::Config, m.into())
}

impl Run<'_> {
    fn port_of(&self, url: &Url) -> u16 {
        url.port_or_known_default()
            .unwrap_or_else(|| self.p.scheme.default_port())
    }

    fn same_host(&self, url: &Url) -> bool {
        matches!(url.scheme(), "http" | "https")
            && url
                .host_str()
                .zip(self.origin.host_str())
                .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    /// The request a step asks for, before any redirect: address, method and body.
    fn plan(&self, step: &Step) -> Result<(Url, WebMethod, Option<WebBody>), Fault> {
        let missing = |m: String| config_fault(m);
        if let Some(path) = &step.path {
            let path = self.vars.expand(path, Enc::Url).map_err(missing)?;
            let url = self.origin.join(&path).map_err(|_| {
                config_fault("the path is not a usable address after its variables were filled in")
            })?;
            if !self.same_host(&url) {
                return Err(config_fault(
                    "the path leads away from the device after its variables were filled in; \
                     nothing was sent",
                ));
            }
            let method = step.method.unwrap_or(StepMethod::Get);
            let body = if !step.form.is_empty() {
                let mut ser = url::form_urlencoded::Serializer::new(String::new());
                for f in &step.form {
                    let v = self.vars.expand(&f.value, Enc::Raw).map_err(missing)?;
                    ser.append_pair(&f.name, &v);
                }
                Some(WebBody {
                    content_type: "application/x-www-form-urlencoded".into(),
                    data: ser.finish().into_bytes(),
                })
            } else if let Some(j) = &step.json_body {
                let text = self.vars.expand(j, Enc::Json).map_err(missing)?;
                Some(WebBody {
                    content_type: "application/json".into(),
                    data: text.into_bytes(),
                })
            } else {
                None
            };
            return Ok((url, method.web(), body));
        }
        let Some(sf) = &step.submit_form else {
            return Err(config_fault("the step has neither a path nor a form"));
        };
        let page = self
            .page
            .as_ref()
            .ok_or_else(|| config_fault("there is no earlier page to take a form from"))?;
        let tokens = web_html::tokens(&page.text);
        let forms = web_html::forms(&tokens);
        let form = match &sf.form {
            Some(wanted) => forms
                .iter()
                .find(|f| f.id.as_deref() == Some(wanted) || f.name.as_deref() == Some(wanted))
                .ok_or_else(|| {
                    (
                        FailureKind::Protocol,
                        format!("the previous page has no form `{wanted}`"),
                    )
                })?,
            None => forms
                .iter()
                .find(|f| f.has_password)
                .or(forms.first())
                .ok_or_else(|| {
                    (
                        FailureKind::Protocol,
                        "the previous page has no form to submit".to_owned(),
                    )
                })?,
        };
        let mut fields = form.fields.clone();
        for f in &sf.fields {
            let v = self.vars.expand(&f.value, Enc::Raw).map_err(missing)?;
            // The field replaces every field of that name the form had, in the first one's place.
            let mut next = Vec::with_capacity(fields.len() + 1);
            let mut set = false;
            for (n, old) in fields {
                if n != f.name {
                    next.push((n, old));
                } else if !set {
                    next.push((n, v.clone()));
                    set = true;
                }
            }
            if !set {
                next.push((f.name.clone(), v));
            }
            fields = next;
        }
        let mut url = if form.action.trim().is_empty() {
            page.url.clone()
        } else {
            page.url.join(form.action.trim()).map_err(|_| {
                (
                    FailureKind::Protocol,
                    "the form's address is not usable".to_owned(),
                )
            })?
        };
        url.set_fragment(None);
        if !self.same_host(&url) {
            return Err((
                FailureKind::Protocol,
                format!(
                    "the form posts to another host ({}); nothing was sent",
                    origin_of(&url)
                ),
            ));
        }
        if form.method == "post" {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            for (n, v) in &fields {
                ser.append_pair(n, v);
            }
            Ok((
                url,
                WebMethod::Post,
                Some(WebBody {
                    content_type: "application/x-www-form-urlencoded".into(),
                    data: ser.finish().into_bytes(),
                }),
            ))
        } else {
            url.set_query(None);
            if !fields.is_empty() {
                let mut ser = url.query_pairs_mut();
                for (n, v) in &fields {
                    ser.append_pair(n, v);
                }
            }
            Ok((url, WebMethod::Get, None))
        }
    }

    /// The headers of a step's requests, apart from the cookies.
    fn headers(&self, step: &Step) -> Result<Vec<(String, String)>, Fault> {
        let mut out = Vec::new();
        for h in &step.headers {
            let v = self.vars.expand(&h.value, Enc::Raw).map_err(config_fault)?;
            if v.chars().any(char::is_control) {
                return Err(config_fault(format!(
                    "the value of header `{}` has control characters after its variables were filled in",
                    h.name
                )));
            }
            out.push((h.name.clone(), v));
        }
        if let Some(b) = &step.bearer {
            let v = self.vars.get(b).ok_or_else(|| {
                config_fault(format!("`{b}` has no value: no earlier step set it"))
            })?;
            if v.chars().any(char::is_control) {
                return Err(config_fault(format!("`{b}` cannot be sent in a header")));
            }
            out.push(("Authorization".into(), format!("Bearer {v}")));
        }
        if step.basic_auth {
            let l = self.vars.login.as_ref().ok_or_else(|| {
                config_fault("this step signs in with the login credential and none is assigned")
            })?;
            out.push((
                "Authorization".into(),
                format!(
                    "Basic {}",
                    base64(format!("{}:{}", l.username, l.password).as_bytes())
                ),
            ));
        }
        Ok(out)
    }

    /// Send the step's request and follow its redirects on the same host.
    async fn exchange(
        &mut self,
        step: &Step,
    ) -> Result<(WebResponse, Url, Duration, Option<String>), Fault> {
        let (mut url, mut method, mut body) = self.plan(step)?;
        let headers = self.headers(step)?;
        let mut elapsed = Duration::ZERO;
        let mut hops = 0u8;
        loop {
            let remaining = self
                .deadline
                .saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err((
                    FailureKind::Timeout,
                    format!("no answer within {} ms", self.ctx.timeout.as_millis()),
                ));
            }
            let mut req = WebRequest::get(url.as_str(), remaining, self.p.max_body_bytes as usize);
            req.method = method;
            req.headers = headers.clone();
            if let Some(c) = self.jar.header_for(&url, self.now) {
                req.headers.push(("Cookie".into(), c));
            }
            req.body = body.clone();
            apply_tls(&mut req, self.p.verify_tls, &self.p.tls_fingerprint);
            req.connect_addr = Some(self.ctx.socket(self.port_of(&url)));
            let resp = self
                .ctx
                .clients
                .web
                .request(&req)
                .await
                .map_err(|e| (e.kind, e.message))?;
            elapsed += resp.elapsed;
            for (k, v) in &resp.headers {
                if k == "set-cookie" {
                    self.jar.store(&url, v, self.now);
                }
            }
            let redirect = matches!(resp.status, 301 | 302 | 303 | 307 | 308);
            let target = resp
                .header("location")
                .and_then(|l| url.join(l).ok())
                .filter(|u| matches!(u.scheme(), "http" | "https"));
            let Some(next) = target.filter(|_| redirect) else {
                return Ok((resp, url, elapsed, None));
            };
            if !self.same_host(&next) {
                let to = origin_of(&next);
                return Ok((resp, url, elapsed, Some(to)));
            }
            if hops >= step.max_redirects {
                return Ok((resp, url, elapsed, None));
            }
            hops += 1;
            if resp.status == 303 || (matches!(resp.status, 301 | 302) && method == WebMethod::Post)
            {
                method = WebMethod::Get;
                body = None;
            }
            url = next;
        }
    }

    async fn run_step(&mut self, step: &Step) -> Result<StepDone, Fault> {
        let (resp, url, elapsed, left) = self.exchange(step).await?;
        let mut problems = Vec::new();
        let ranges: Vec<RangeInclusive<u16>> = step
            .expected_status
            .iter()
            .filter_map(|s| super::http_status::parse_status_spec(s))
            .collect();
        if !ranges.iter().any(|r| r.contains(&resp.status)) {
            let mut m = format!(
                "HTTP {} is not in the expected set [{}]",
                resp.status,
                step.expected_status.join(", ")
            );
            if let Some(to) = left {
                m.push_str(&format!(
                    "; it redirects to {to}, another host, which is not followed"
                ));
            }
            problems.push(m);
        }
        let text = resp.text();
        if problems.is_empty() {
            self.check_content(step, &text, resp.truncated, &mut problems);
        }
        if problems.is_empty() {
            self.extract(step, &resp, &url, &text, &mut problems);
        }
        self.page = Some(Page { url, text });
        if !problems.is_empty() && step.uses("password") {
            problems.push("the account or its password may have been refused".into());
        }
        Ok(StepDone { elapsed, problems })
    }

    fn check_content(&self, step: &Step, text: &str, truncated: bool, problems: &mut Vec<String>) {
        let note = if truncated {
            format!(
                " (only the first {} bytes were searched)",
                self.p.max_body_bytes
            )
        } else {
            String::new()
        };
        if let Some(t) = &step.must_contain
            && !text.contains(t.as_str())
        {
            problems.push(format!("the body does not contain {t:?}{note}"));
        }
        if let Some(t) = &step.must_not_contain
            && text.contains(t.as_str())
        {
            problems.push(format!("the body contains {t:?}, which it must not"));
        }
        if let Some(t) = &step.must_match
            && compile(t).is_ok_and(|re| !re.is_match(text))
        {
            problems.push(format!("the body does not match /{t}/{note}"));
        }
        if let Some(t) = &step.must_not_match
            && compile(t).is_ok_and(|re| re.is_match(text))
        {
            problems.push(format!("the body matches /{t}/, which it must not"));
        }
    }

    fn extract(
        &mut self,
        step: &Step,
        resp: &WebResponse,
        url: &Url,
        text: &str,
        problems: &mut Vec<String>,
    ) {
        if step.extract.is_empty() {
            return;
        }
        let tokens = step
            .extract
            .iter()
            .any(|e| e.from == ExtractFrom::HtmlInput)
            .then(|| web_html::tokens(text));
        let json: Option<Value> = step
            .extract
            .iter()
            .any(|e| e.from == ExtractFrom::Json)
            .then(|| serde_json::from_slice(&resp.body).ok())
            .flatten();
        for e in &step.extract {
            let found: Option<String> = match e.from {
                ExtractFrom::Header => resp.header(&e.key).map(str::to_owned),
                ExtractFrom::LocationQuery => resp
                    .header("location")
                    .and_then(|l| url.join(l).ok())
                    .and_then(|u| {
                        u.query_pairs()
                            .find(|(k, _)| *k == e.key)
                            .map(|(_, v)| v.into_owned())
                            .or_else(|| {
                                u.fragment().and_then(|f| {
                                    url::form_urlencoded::parse(f.as_bytes())
                                        .find(|(k, _)| *k == e.key)
                                        .map(|(_, v)| v.into_owned())
                                })
                            })
                    }),
                ExtractFrom::BodyRegex => compile(&e.key)
                    .ok()
                    .and_then(|re: Regex| {
                        re.captures(text)
                            .map(|c| c.get(usize::from(e.group)).map(|m| m.as_str().to_owned()))
                    })
                    .flatten(),
                ExtractFrom::Json => json.as_ref().and_then(|doc| {
                    let steps = parse_path(&e.key).ok()?;
                    match resolve(doc, &steps)? {
                        Value::String(s) => Some(s.clone()),
                        Value::Number(n) => Some(n.to_string()),
                        Value::Bool(b) => Some(b.to_string()),
                        _ => None,
                    }
                }),
                ExtractFrom::HtmlInput => tokens.as_ref().and_then(|ts| {
                    ts.iter().find_map(|t| match t {
                        Token::Open { name, attrs }
                            if name == "input"
                                && Token::attr(attrs, "name") == Some(e.key.as_str()) =>
                        {
                            Some(Token::attr(attrs, "value").unwrap_or_default().to_owned())
                        }
                        Token::Open { name, attrs }
                            if name == "meta"
                                && Token::attr(attrs, "name") == Some(e.key.as_str()) =>
                        {
                            Some(Token::attr(attrs, "content").unwrap_or_default().to_owned())
                        }
                        _ => None,
                    })
                }),
            };
            match found {
                Some(v) if v.len() <= MAX_VALUE => {
                    self.vars.values.insert(e.name.clone(), v);
                }
                Some(_) => problems.push(format!(
                    "the value for `{}` is longer than {MAX_VALUE} bytes",
                    e.name
                )),
                None if e.required => {
                    let wanted = match e.from {
                        ExtractFrom::BodyRegex => "no match for the expression".to_owned(),
                        ExtractFrom::Json => format!("no text or number at {}", e.key),
                        ExtractFrom::Header => format!("no `{}` header", e.key),
                        ExtractFrom::LocationQuery => {
                            format!("no `{}` parameter in the Location header", e.key)
                        }
                        ExtractFrom::HtmlInput => format!("no input or meta tag named `{}`", e.key),
                    };
                    problems.push(format!("cannot set `{}`: {wanted}", e.name));
                }
                None => {
                    self.vars.values.remove(&e.name);
                }
            }
        }
    }
}

/// `scheme://host[:port]` of a URL, for a message: the path and query are left out, as a
/// redirect's query may carry a code.
fn origin_of(url: &Url) -> String {
    format!(
        "{}://{}{}",
        url.scheme(),
        url.host_str().unwrap_or("?"),
        url.port().map(|p| format!(":{p}")).unwrap_or_default()
    )
}

struct HttpTransactionSensor(HttpTransactionParams);

#[async_trait]
impl Sensor for HttpTransactionSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let p = &self.0;
        let login = if p.steps.iter().any(Step::needs_login) {
            match login_of(ctx, &previous) {
                Ok(l) => {
                    if l.username.chars().any(char::is_control)
                        || l.password.chars().any(char::is_control)
                    {
                        return PollOutput::failed(
                            FailureKind::Config,
                            "the login credential contains control characters",
                            previous,
                        );
                    }
                    Some(l)
                }
                Err(out) => return out,
            }
        } else {
            None
        };
        let origin = match request_for(ctx, p.scheme, p.port, "/", ctx.timeout, 0)
            .map_err(|e| e.message)
            .and_then(|r| {
                Url::parse(&r.url).map_err(|_| "cannot build a URL from the target".to_owned())
            }) {
            Ok(u) => u,
            Err(m) => return PollOutput::failed(FailureKind::Config, m, previous),
        };
        let mut run = Run {
            ctx,
            p,
            origin,
            jar: CookieJar::default(),
            vars: Vars {
                values: BTreeMap::new(),
                login,
            },
            page: None,
            deadline: tokio::time::Instant::now() + step_timeout(ctx),
            now: ctx.now.timestamp(),
        };
        let mut times: Vec<Option<Duration>> = vec![None; p.steps.len()];
        let mut failed: Option<(usize, String)> = None;
        for (i, step) in p.steps.iter().enumerate() {
            match run.run_step(step).await {
                Ok(done) => {
                    times[i] = Some(done.elapsed);
                    if !done.problems.is_empty() {
                        failed = Some((i, done.problems.join("; ")));
                        break;
                    }
                }
                Err((kind, message)) => {
                    return PollOutput::failed(
                        kind,
                        format!("{}: {message}", step.label(i)),
                        previous,
                    );
                }
            }
        }
        let total: Duration = times.iter().flatten().sum();
        let mut channels = vec![
            ChannelValue::new("total_ms", ms(total)),
            ChannelValue::new(
                "failed_step",
                failed.as_ref().map_or(0.0, |(i, _)| (i + 1) as f64),
            ),
        ];
        for (i, t) in times.iter().enumerate() {
            channels.push(match t {
                Some(t) => ChannelValue::new(step_key(i).as_str(), ms(*t)),
                None => ChannelValue::unknown(step_key(i).as_str()),
            });
        }
        match failed {
            Some((i, why)) => PollOutput::ok(
                channels,
                Some(Health::Down),
                Some(format!("{} failed: {why}", p.steps[i].label(i))),
                previous,
            ),
            None => {
                let slowest = times
                    .iter()
                    .enumerate()
                    .filter_map(|(i, t)| t.map(|t| (i, t)))
                    .max_by_key(|(_, t)| *t);
                let mut message = format!("{} steps in {:.0} ms", p.steps.len(), ms(total));
                if p.steps.len() > 1
                    && let Some((i, t)) = slowest
                {
                    message.push_str(&format!(
                        "; slowest {} at {:.0} ms",
                        p.steps[i].short_name(i),
                        ms(t)
                    ));
                }
                PollOutput::ok(channels, None, Some(message), previous)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(pairs: &[(&str, &str)]) -> Vars {
        Vars {
            values: pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            login: Some(Login {
                username: "ann".into(),
                password: "p\"w d".into(),
            }),
        }
    }

    #[test]
    fn placeholders_are_encoded_for_where_they_land() {
        let v = vars(&[("t", "a b/c&d")]);
        assert_eq!(
            v.expand("/x?t={{t}}", Enc::Url).as_deref(),
            Ok("/x?t=a%20b%2Fc%26d")
        );
        assert_eq!(
            v.expand("/x{{t|raw}}", Enc::Url).as_deref(),
            Ok("/xa b/c&d")
        );
        assert_eq!(
            v.expand(r#"{"p":"{{password}}"}"#, Enc::Json).as_deref(),
            Ok(r#"{"p":"p\"w d"}"#)
        );
        assert!(
            v.expand("{{nope}}", Enc::Raw)
                .unwrap_err()
                .contains("no earlier step")
        );
        let none = Vars {
            values: BTreeMap::new(),
            login: None,
        };
        let e = none.expand("{{password}}", Enc::Raw).unwrap_err();
        assert!(e.contains("login credential"), "{e}");
    }

    #[test]
    fn a_placeholder_must_be_a_name() {
        assert!(placeholders("{{Bad}}").is_err());
        assert!(placeholders("{{a").is_err());
        assert_eq!(
            placeholders("x{{ a1 }}y{{b|raw}}").unwrap(),
            [("a1", false), ("b", true)]
        );
    }
}
