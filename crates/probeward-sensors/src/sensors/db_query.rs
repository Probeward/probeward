//! The database query sensors: `postgres_query`, `mysql_query` and `mssql_query`.
//!
//! Each connects, runs one read-only query of the administrator's and reports how long that
//! took, how many rows came back, and one value from the first row, which can be held to limits
//! on its channel or required to equal an expected value. They are three kinds and not one with
//! an engine parameter because the engines differ in what a person has to fill in (a database
//! name that PostgreSQL always needs, SQL Server's two kinds of login), in their default ports,
//! and in how the query is kept from writing; see the page of each.

use super::web_common::validate_fingerprint;
use crate::proto::db::{DbRequest, DbResult, Engine, Login, Password, TlsMode, prepare_query};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor, ms, step_timeout};
use async_trait::async_trait;
use probeward_model::{ChannelDescriptor, ChannelValue, Credential, FailureKind, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

const MAX_ROWS_LIMIT: u32 = 100_000;

fn default_max_rows() -> u32 {
    1000
}
fn default_true() -> bool {
    true
}

/// Whether and how the connection is encrypted. `required` encrypts or fails, `optional`
/// encrypts when the server offers it, `off` never does. (The variants carry no comments of their
/// own: with them the schema is a list of cases, and the form shows a text box instead of a choice.)
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Tls {
    #[default]
    Required,
    Optional,
    Off,
}

impl Tls {
    fn mode(self) -> TlsMode {
        match self {
            Tls::Required => TlsMode::Required,
            Tls::Optional => TlsMode::Optional,
            Tls::Off => TlsMode::Off,
        }
    }
}

/// How the sensor logs in to SQL Server: `sql` is a SQL Server login, `windows` a Windows account
/// over NTLM. (No comments on the variants, so that the form shows a choice.)
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SqlServerAuth {
    #[default]
    Sql,
    Windows,
}

/// What the three parameter structs share, borrowed.
struct View<'a> {
    port: Option<u16>,
    database: Option<&'a str>,
    query: &'a str,
    column: Option<&'a str>,
    expected: Option<&'a Value>,
    max_rows: u32,
    tls: Tls,
    verify_tls: bool,
    tls_fingerprint: Option<&'a str>,
    server_name: Option<&'a str>,
    value_name: Option<&'a str>,
    value_unit: Option<&'a str>,
    windows: bool,
}

macro_rules! params {
    ($(#[$meta:meta])* $name:ident, $windows:expr, { $($extra:tt)* }) => {
        $(#[$meta])*
        #[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
        #[serde(deny_unknown_fields)]
        pub struct $name {
            /// TCP port of the server. Defaults to the engine's own.
            #[serde(default)]
            pub port: Option<u16>,
            /// The database to open. Without one the account's default database is used.
            #[serde(default)]
            pub database: Option<String>,
            /// The query: one read-only statement (`SELECT`, `WITH`, `VALUES` and, on MySQL, `SHOW`).
            /// It is checked when the sensor is saved and before every poll.
            pub query: String,
            /// The column to read the value from. Defaults to the first column.
            #[serde(default)]
            pub column: Option<String>,
            /// The value must equal this (a string, a number or a boolean); anything else, and a
            /// query that returns no row, makes the sensor Down.
            #[serde(default)]
            #[schemars(with = "Option<serde_json::Value>")]
            pub expected: Option<Value>,
            /// The most rows the query may return. More is a failure, not a cut-off count.
            #[serde(default = "default_max_rows")]
            pub max_rows: u32,
            /// Whether the connection is encrypted: `required` encrypts or fails, `optional`
            /// encrypts when the server offers it, `off` never does.
            #[serde(default)]
            pub tls: Tls,
            /// Check the server's certificate against the system's trust store. Servers ship
            /// self-signed certificates, so turn this off or pin the certificate until you
            /// install one of your own.
            #[serde(default = "default_true")]
            pub verify_tls: bool,
            /// Trust exactly the one certificate with this SHA-256 fingerprint (64 hexadecimal
            /// digits, with or without colons, in either case), whatever its chain, dates or
            /// name say; then `verify_tls` is not needed. A different certificate is refused
            /// with its fingerprint in the message.
            #[serde(default)]
            pub tls_fingerprint: Option<String>,
            /// The name the certificate is checked against and sent as SNI. Defaults to the
            /// device's host name, or its address when it has none.
            #[serde(default)]
            pub server_name: Option<String>,
            /// The name shown for the value channel.
            #[serde(default)]
            pub value_name: Option<String>,
            /// The unit of the value channel, for example `ms`, `B`, `%` or `s`.
            #[serde(default)]
            pub value_unit: Option<String>,
            $($extra)*
        }

        impl $name {
            fn view(&self) -> View<'_> {
                View {
                    port: self.port,
                    database: self.database.as_deref(),
                    query: &self.query,
                    column: self.column.as_deref(),
                    expected: self.expected.as_ref(),
                    max_rows: self.max_rows,
                    tls: self.tls,
                    verify_tls: self.verify_tls,
                    tls_fingerprint: self.tls_fingerprint.as_deref(),
                    server_name: self.server_name.as_deref(),
                    value_name: self.value_name.as_deref(),
                    value_unit: self.value_unit.as_deref(),
                    windows: $windows(self),
                }
            }
        }
    };
}

params!(
    /// Parameters of the `postgres_query` sensor.
    PostgresParams,
    |_: &PostgresParams| false,
    {}
);
params!(
    /// Parameters of the `mysql_query` sensor, for MySQL and MariaDB.
    MySqlParams,
    |_: &MySqlParams| false,
    {}
);
params!(
    /// Parameters of the `mssql_query` sensor.
    MsSqlParams, |p: &MsSqlParams| p.auth == SqlServerAuth::Windows, {
        /// How to log in: `sql` is a SQL Server login (the secret is `login:password`), `windows`
        /// a Windows account over NTLM (the secret is `DOMAIN\user:password`).
        #[serde(default)]
        pub auth: SqlServerAuth,
    }
);

fn default_port(engine: Engine) -> u16 {
    match engine {
        Engine::Postgres => 5432,
        Engine::MySql => 3306,
        Engine::MsSql => 1433,
    }
}

fn kind_of(engine: Engine) -> &'static str {
    match engine {
        Engine::Postgres => "postgres_query",
        Engine::MySql => "mysql_query",
        Engine::MsSql => "mssql_query",
    }
}

fn validate_view(engine: Engine, v: &View<'_>) -> Result<(), ParamError> {
    if v.port == Some(0) {
        return Err(ParamError::field("port", "must be between 1 and 65535"));
    }
    if let Some(d) = v.database
        && (d.is_empty() || d.len() > 128 || d.chars().any(char::is_control))
    {
        return Err(ParamError::field(
            "database",
            "must be 1 to 128 characters without control characters",
        ));
    }
    prepare_query(engine, v.query).map_err(|e| ParamError::field("query", e.to_string()))?;
    if let Some(c) = v.column
        && (c.is_empty() || c.len() > 128 || c.chars().any(char::is_control))
    {
        return Err(ParamError::field(
            "column",
            "must be a column name of 1 to 128 characters",
        ));
    }
    if let Some(e) = v.expected
        && !matches!(e, Value::String(_) | Value::Number(_) | Value::Bool(_))
    {
        return Err(ParamError::field(
            "expected",
            "must be a string, a number or a boolean",
        ));
    }
    if !(1..=MAX_ROWS_LIMIT).contains(&v.max_rows) {
        return Err(ParamError::field(
            "max_rows",
            format!("must be between 1 and {MAX_ROWS_LIMIT}"),
        ));
    }
    validate_fingerprint("tls_fingerprint", &v.tls_fingerprint.map(str::to_owned))?;
    if let Some(n) = v.server_name
        && (n.is_empty() || n.contains(char::is_whitespace))
    {
        return Err(ParamError::field(
            "server_name",
            "must be a host name without spaces",
        ));
    }
    if v.value_name.is_some_and(|n| n.chars().count() > 80) {
        return Err(ParamError::field("value_name", "at most 80 characters"));
    }
    if v.value_unit.is_some_and(|n| n.chars().count() > 16) {
        return Err(ParamError::field("value_unit", "at most 16 characters"));
    }
    Ok(())
}

fn identity_of(engine: Engine, v: &View<'_>) -> String {
    let digest = Sha256::digest(v.query.trim().as_bytes());
    let short: String = digest.iter().take(6).map(|b| format!("{b:02x}")).collect();
    format!(
        "{}:{}:{}:{short}",
        kind_of(engine),
        v.port.unwrap_or_else(|| default_port(engine)),
        v.database.unwrap_or_default()
    )
}

fn declared(v: &View<'_>) -> Vec<ChannelDescriptor> {
    vec![ChannelDescriptor::new(
        "value",
        v.value_name.unwrap_or_default(),
        v.value_unit.unwrap_or_default(),
    )]
}

macro_rules! kind {
    ($spec:ident, $params:ident, $engine:expr, $kind:literal) => {
        pub struct $spec;

        impl KindSpec for $spec {
            const KIND: &'static str = $kind;
            const CREDENTIAL: CredentialRequirement = CredentialRequirement::Secret;
            // The query is the administrator's own, sent with a login the operator cannot see.
            const ADMIN_ONLY: bool = true;
            const DECLARES_CHANNELS: bool = true;
            type Params = $params;

            fn validate(p: &$params) -> Result<(), ParamError> {
                validate_view($engine, &p.view())
            }
            fn identity(p: &$params) -> String {
                identity_of($engine, &p.view())
            }
            fn declared_channels(p: &$params) -> Vec<ChannelDescriptor> {
                declared(&p.view())
            }
            fn build(p: $params) -> Box<dyn Sensor> {
                Box::new(QuerySensor {
                    engine: $engine,
                    spec: Spec::from(&p.view()),
                })
            }
        }
    };
}

kind!(
    PostgresQuery,
    PostgresParams,
    Engine::Postgres,
    "postgres_query"
);
kind!(MySqlQuery, MySqlParams, Engine::MySql, "mysql_query");
kind!(MsSqlQuery, MsSqlParams, Engine::MsSql, "mssql_query");

/// What a poll needs of the parameters, owned.
struct Spec {
    port: Option<u16>,
    database: Option<String>,
    query: String,
    column: Option<String>,
    expected: Option<Value>,
    max_rows: usize,
    tls: Tls,
    verify_tls: bool,
    tls_fingerprint: Option<String>,
    server_name: Option<String>,
    windows: bool,
}

impl From<&View<'_>> for Spec {
    fn from(v: &View<'_>) -> Self {
        Spec {
            port: v.port,
            database: v.database.map(str::to_owned),
            query: v.query.to_owned(),
            column: v.column.map(str::to_owned),
            expected: v.expected.cloned(),
            max_rows: v.max_rows as usize,
            tls: v.tls,
            verify_tls: v.verify_tls,
            tls_fingerprint: v.tls_fingerprint.map(str::to_owned),
            server_name: v.server_name.map(str::to_owned),
            windows: v.windows,
        }
    }
}

struct QuerySensor {
    engine: Engine,
    spec: Spec,
}

/// The login the `secret` credential holds: everything up to the first `:` is the user.
fn login_of(ctx: &PollContext) -> Result<(String, String), String> {
    let Some(Credential::Secret { value }) = &ctx.credential else {
        return Err("the sensor needs a secret credential holding user:password".into());
    };
    match value.split_once(':') {
        Some((user, password)) if !user.is_empty() => Ok((user.to_owned(), password.to_owned())),
        _ => Err("the secret must be in the form user:password".into()),
    }
}

/// A number from the text the server printed: plain numbers and the booleans PostgreSQL prints.
fn number_of(text: &str) -> Option<f64> {
    let t = text.trim();
    match t.to_ascii_lowercase().as_str() {
        "t" | "true" => return Some(1.0),
        "f" | "false" => return Some(0.0),
        _ => {}
    }
    t.parse::<f64>().ok().filter(|f| f.is_finite())
}

fn same(text: &str, expected: &Value) -> bool {
    match expected {
        // The form sends a number as text, so a string that reads as a number is compared as one.
        Value::String(s) => {
            text == s
                || matches!((number_of(text), s.trim().parse::<f64>().ok()),
                    (Some(a), Some(b)) if (a - b).abs() <= 1e-9 * a.abs().max(b.abs()).max(1.0))
        }
        Value::Number(n) => match (number_of(text), n.as_f64()) {
            (Some(a), Some(b)) => (a - b).abs() <= 1e-9 * a.abs().max(b.abs()).max(1.0),
            _ => false,
        },
        Value::Bool(b) => number_of(text).is_some_and(|v| (v != 0.0) == *b),
        _ => false,
    }
}

fn shown(text: &str) -> String {
    let t: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(60)
        .collect();
    t
}

fn expected_text(v: &Value) -> String {
    match v {
        Value::String(s) => shown(s),
        other => other.to_string(),
    }
}

impl QuerySensor {
    fn request(&self, ctx: &PollContext) -> Result<DbRequest, String> {
        let s = &self.spec;
        let (user, password) = login_of(ctx)?;
        let login = if s.windows {
            // `DOMAIN\user`, or `user@domain` which NTLM takes whole with no domain.
            match user.split_once('\\') {
                Some((domain, name)) => (
                    name.to_owned(),
                    Login::Ntlm {
                        domain: domain.to_owned(),
                    },
                ),
                None => (
                    user,
                    Login::Ntlm {
                        domain: String::new(),
                    },
                ),
            }
        } else {
            (user, Login::Password)
        };
        Ok(DbRequest {
            engine: self.engine,
            addr: ctx.socket(s.port.unwrap_or_else(|| default_port(self.engine))),
            server_name: s
                .server_name
                .clone()
                .or_else(|| ctx.target.hostname.clone()),
            user: login.0,
            password: Password(password),
            login: login.1,
            database: s.database.clone(),
            query: s.query.clone(),
            max_rows: s.max_rows,
            tls: s.tls.mode(),
            verify_tls: s.verify_tls,
            tls_fingerprint: s
                .tls_fingerprint
                .as_deref()
                .and_then(|f| crate::proto::pin::normalise_fingerprint(f).ok()),
            timeout: step_timeout(ctx),
        })
    }

    /// The index of the column the value is read from.
    fn column_index(&self, result: &DbResult) -> Result<usize, String> {
        let Some(want) = &self.spec.column else {
            return Ok(0);
        };
        result
            .columns
            .iter()
            .position(|c| c.eq_ignore_ascii_case(want))
            .ok_or_else(|| {
                format!(
                    "the result has no column {want:?}; its columns are {}",
                    if result.columns.is_empty() {
                        "none".to_owned()
                    } else {
                        result.columns.join(", ")
                    }
                )
            })
    }
}

#[async_trait]
impl Sensor for QuerySensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let req = match self.request(ctx) {
            Ok(r) => r,
            Err(m) => return PollOutput::failed(FailureKind::Config, m, previous),
        };
        let result = match ctx.clients.db.run(&req).await {
            Ok(r) => r,
            Err(e) => return PollOutput::from_error(e, previous),
        };
        let index = match self.column_index(&result) {
            Ok(i) => i,
            Err(m) => return PollOutput::failed(FailureKind::Config, m, previous),
        };
        let column = result
            .columns
            .get(index)
            .cloned()
            .unwrap_or_else(|| "value".to_owned());
        let cell = result
            .first_row
            .as_ref()
            .and_then(|r| r.get(index))
            .map(|c| c.as_deref());

        let mut problems = Vec::new();
        let mut note = None;
        let value = match cell {
            Some(Some(text)) => {
                let n = number_of(text);
                if n.is_none() && self.spec.expected.is_none() {
                    note = Some(format!(
                        "{column} is {:?}, which is not a number",
                        shown(text)
                    ));
                }
                n
            }
            _ => None,
        };
        if let Some(expected) = &self.spec.expected {
            match cell {
                None => problems.push(format!(
                    "the query returned no rows, and {} was expected",
                    expected_text(expected)
                )),
                Some(None) => problems.push(format!(
                    "{column} is NULL but {} was expected",
                    expected_text(expected)
                )),
                Some(Some(text)) if !same(text, expected) => problems.push(format!(
                    "{column} is {} but {} was expected",
                    shown(text),
                    expected_text(expected)
                )),
                Some(Some(_)) => {}
            }
        }

        let total = result.connect + result.query;
        let channels = vec![
            ChannelValue::new("response_ms", ms(total)),
            ChannelValue::new("query_ms", ms(result.query)),
            ChannelValue::new("rows", result.rows as f64),
            match value {
                Some(v) => ChannelValue::new("value", v),
                None => ChannelValue::unknown("value"),
            },
        ];
        let mut summary = format!(
            "{} row{}",
            result.rows,
            if result.rows == 1 { "" } else { "s" }
        );
        match cell {
            Some(Some(text)) => summary.push_str(&format!(", {column} = {}", shown(text))),
            Some(None) => summary.push_str(&format!(", {column} is NULL")),
            None => {}
        }
        if let Some(n) = note {
            summary.push_str(&format!("; {n}"));
        }
        if problems.is_empty() {
            PollOutput::ok(channels, None, Some(summary), previous)
        } else {
            PollOutput::ok(
                channels,
                Some(Health::Down),
                Some(problems.join("; ")),
                previous,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn numbers_and_booleans_are_read_from_text() {
        assert_eq!(number_of("42"), Some(42.0));
        assert_eq!(number_of(" 1.50 "), Some(1.5));
        assert_eq!(number_of("t"), Some(1.0));
        assert_eq!(number_of("False"), Some(0.0));
        assert_eq!(number_of("up"), None);
        assert_eq!(number_of("NaN"), None);
    }

    #[test]
    fn expected_values_compare_as_numbers_or_exact_text() {
        assert!(same("5", &json!(5)));
        assert!(same("5.0", &json!(5)));
        assert!(same("ok", &json!("ok")));
        // The form sends a number as text.
        assert!(same("1.50", &json!("1.5")));
        assert!(!same("1.50", &json!("2")));
        assert!(!same("OK", &json!("ok")));
        assert!(same("t", &json!(true)));
        assert!(!same("0", &json!(true)));
        assert!(!same("x", &json!(1)));
    }

    #[test]
    fn the_identity_changes_with_the_query_and_not_with_the_name() {
        let a: PostgresParams = serde_json::from_value(json!({"query": "select 1"})).unwrap();
        let b: PostgresParams = serde_json::from_value(json!({"query": "select 2"})).unwrap();
        let c: PostgresParams =
            serde_json::from_value(json!({"query": "select 1", "value_name": "x"})).unwrap();
        assert_ne!(PostgresQuery::identity(&a), PostgresQuery::identity(&b));
        assert_eq!(PostgresQuery::identity(&a), PostgresQuery::identity(&c));
        assert!(PostgresQuery::identity(&a).starts_with("postgres_query:5432:"));
    }
}
