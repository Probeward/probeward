use super::win_common::{self as common, Conn};
use crate::proto::winrm::{WmiObject, WqlQuery};
use crate::registry::{CredentialRequirement, KindSpec, ParamError};
use crate::sensor::{PollContext, PollOutput, Sensor};
use async_trait::async_trait;
use probeward_model::{ChannelValue, FailureKind, Health};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Parameters of the `win_service` sensor.
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WinServiceParams {
    /// TCP port of the WinRM listener. Defaults to 5985, or 5986 with `https`.
    #[serde(default)]
    pub port: Option<u16>,
    /// Use the HTTPS listener instead of HTTP with message encryption.
    #[serde(default)]
    pub https: bool,
    /// Accept a certificate that cannot be verified (self-signed) on the HTTPS listener.
    #[serde(default)]
    pub accept_self_signed: bool,
    /// The service's short name as `sc query` shows it (`Spooler`), not its display name.
    pub name: String,
}

pub struct WinService;

impl KindSpec for WinService {
    const KIND: &'static str = "win_service";
    const CREDENTIAL: CredentialRequirement = CredentialRequirement::Windows;
    type Params = WinServiceParams;

    fn validate(p: &WinServiceParams) -> Result<(), ParamError> {
        common::validate_conn(p.port)?;
        common::validate_name("name", &p.name, "the service name")
    }

    fn identity(p: &WinServiceParams) -> String {
        // Windows service names are case-insensitive.
        format!("win_service:{}", p.name.trim().to_lowercase())
    }

    fn build(p: WinServiceParams) -> Box<dyn Sensor> {
        Box::new(ServiceSensor(p))
    }
}

struct ServiceSensor(WinServiceParams);

/// The `state` channel's values, in the order of the Win32 SERVICE_* state constants.
pub fn state_code(state: &str) -> f64 {
    match state {
        "Stopped" => 1.0,
        "Start Pending" => 2.0,
        "Stop Pending" => 3.0,
        "Running" => 4.0,
        "Continue Pending" => 5.0,
        "Pause Pending" => 6.0,
        "Paused" => 7.0,
        _ => 0.0,
    }
}

/// Services that carry a server role. Discovery proposes one sensor for each that is present
/// and set to start automatically; every other automatic service is covered by the single
/// `win_services` summary sensor.
pub const ROLE_SERVICES: &[&str] = &[
    "DNS",
    "DHCPServer",
    "NTDS",
    "Netlogon",
    "DFSR",
    "W32Time",
    "W3SVC",
    "MSSQLSERVER",
    "SQLSERVERAGENT",
    "Spooler",
    "vmms",
    "MSExchangeTransport",
    "MSExchangeIS",
];

/// The role services that are present and automatic, whatever their state: a stopped one is
/// worth a sensor that shows it down.
pub(crate) fn role_services_wql() -> String {
    let names: Vec<String> = ROLE_SERVICES
        .iter()
        .map(|n| format!("Name='{n}'"))
        .collect();
    format!(
        "SELECT Name,DisplayName,StartMode FROM Win32_Service WHERE StartMode='Auto' AND ({})",
        names.join(" OR ")
    )
}

/// Whether the machine shares a printer, which makes the Print Spooler a role service. On
/// any other machine it is one more automatic service for the summary sensor.
pub(crate) const SHARED_PRINTERS_WQL: &str = "SELECT Name FROM Win32_Printer WHERE Shared=TRUE";

/// `(name, display name)` of the role services to propose.
///
/// `product_type` is `Win32_OperatingSystem.ProductType`: 1 workstation, 2 domain
/// controller, 3 server. Netlogon runs on every domain member but is the role only on a
/// domain controller, and W32Time and a shared spooler matter as roles only on a server.
pub fn role_services(
    objects: &[WmiObject],
    product_type: Option<u64>,
    shares_printers: bool,
) -> Vec<(String, String)> {
    let server = matches!(product_type, Some(2 | 3));
    let mut v: Vec<(String, String)> = objects
        .iter()
        .filter(|o| o.text("StartMode") == Some("Auto"))
        .filter_map(|o| {
            let name = o.text("Name")?;
            let role = ROLE_SERVICES
                .iter()
                .find(|r| r.eq_ignore_ascii_case(name))?;
            let wanted = match *role {
                "Netlogon" => product_type == Some(2),
                "W32Time" => server,
                "Spooler" => server && shares_printers,
                _ => true,
            };
            wanted.then(|| {
                let display = o.text("DisplayName").unwrap_or(name).to_owned();
                (name.to_owned(), display)
            })
        })
        .collect();
    v.sort_by_key(|(n, _)| n.to_lowercase());
    v
}

#[async_trait]
impl Sensor for ServiceSensor {
    async fn poll(&self, ctx: &PollContext, previous: Option<Value>) -> PollOutput {
        let conn = Conn {
            port: self.0.port,
            https: self.0.https,
            accept_self_signed: self.0.accept_self_signed,
        };
        let name = self.0.name.trim();
        let wql = format!(
            "SELECT Name,DisplayName,State,StartMode,Status FROM Win32_Service WHERE Name='{}'",
            common::wql_string(name)
        );
        let results = match common::run(ctx, &conn, &[WqlQuery::cimv2(wql)], &previous).await {
            Ok(r) => r,
            Err(out) => return out,
        };
        let Some(svc) = results[0].first() else {
            return PollOutput::failed(
                FailureKind::Config,
                format!("there is no service named {name} on the target"),
                previous,
            );
        };
        let state = svc.text("State").unwrap_or("Unknown");
        let display = svc.text("DisplayName").unwrap_or(name);
        let mode = svc.text("StartMode").unwrap_or("unknown");
        let code = state_code(state);
        let verdict = match state {
            "Running" => None,
            "Stopped" => Some(Health::Down),
            _ => Some(Health::Warning),
        };
        let message = format!(
            "{display} ({name}) is {}, start mode {mode}",
            state.to_lowercase()
        );
        PollOutput::ok(
            vec![ChannelValue::new("state", code)],
            verdict,
            Some(message),
            previous,
        )
    }
}

/// Per-user services are instances of a template service with the logon session's id
/// appended (`CDPUserSvc_4f2a1`), so they get a new name at every logon.
pub(crate) fn is_per_user_service(name: &str) -> bool {
    name.rsplit_once('_').is_some_and(|(base, suffix)| {
        !base.is_empty()
            && (4..=8).contains(&suffix.len())
            && suffix.chars().all(|c| c.is_ascii_hexdigit())
    })
}
