//! The probe as a Windows service: the service entry point, and `probeward service configure`,
//! which the installer runs to write the settings, leave the pairing token, protect the
//! directory and set the recovery actions.
//!
//! The service manager starts `probeward.exe probe`. [`dispatch`] connects to it; when the
//! process was started from a console instead, it says so and the caller runs the probe in the
//! foreground. Stop and shutdown requests end the probe the same way Ctrl-C does, so the buffer
//! is flushed. A probe that installed an update stops with a service-specific exit code, and the
//! recovery actions (which apply to such exits as well as to crashes) start the new binary.

use super::conf::{self, FILE_NAME};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::sync::watch;
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceSidType,
    ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_dispatcher;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

/// The service's name, as the installer registers it.
pub const SERVICE_NAME: &str = "ProbewardProbe";

/// `ERROR_FAILED_SERVICE_CONTROLLER_CONNECT`: the process was not started by the service
/// manager.
const NOT_A_SERVICE: i32 = 1063;

/// What the service runs: the probe, until the receiver turns true. Returns the exit code.
pub type Body = Box<dyn Fn(watch::Receiver<bool>) -> u32 + Send + Sync>;

static BODY: OnceLock<Body> = OnceLock::new();
static STATUS: OnceLock<service_control_handler::ServiceStatusHandle> = OnceLock::new();

/// Run `body` as the service if the service manager started this process. `Ok(false)` means it
/// did not, and nothing ran.
pub fn dispatch(body: Body) -> Result<bool, String> {
    if BODY.set(body).is_err() {
        return Err("the service was already started in this process".into());
    }
    match service_dispatcher::start(SERVICE_NAME, service_main) {
        Ok(()) => Ok(true),
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(NOT_A_SERVICE) => {
            Ok(false)
        }
        Err(e) => Err(format!("cannot connect to the service manager: {e}")),
    }
}

fn status(state: ServiceState, exit: ServiceExitCode, wait: Duration) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: exit,
        checkpoint: 0,
        wait_hint: wait,
        process_id: None,
    }
}

// The arguments are not needed: the service is configured entirely through probe.conf. Not
// reading them keeps this entry point free of raw pointer handling.
extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    if let Err(e) = run_service() {
        tracing::error!(error = %e, "the service failed");
    }
}

fn run_service() -> Result<(), String> {
    let Some(body) = BODY.get() else {
        return Err("the service started without a probe to run".into());
    };
    let (tx, rx) = watch::channel(false);
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            tracing::info!("the service manager asked the probe to stop");
            if let Some(h) = STATUS.get() {
                // The probe flushes its buffer and closes the session within a few seconds.
                let _ = h.set_service_status(status(
                    ServiceState::StopPending,
                    ServiceExitCode::Win32(0),
                    Duration::from_secs(30),
                ));
            }
            let _ = tx.send(true);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let h = service_control_handler::register(SERVICE_NAME, handler)
        .map_err(|e| format!("cannot register with the service manager: {}", os(&e)))?;
    let _ = STATUS.set(h);
    h.set_service_status(status(
        ServiceState::Running,
        ServiceExitCode::Win32(0),
        Duration::ZERO,
    ))
    .map_err(|e| format!("cannot report the service as running: {}", os(&e)))?;
    let code = body(rx);
    let exit = if code == 0 {
        ServiceExitCode::Win32(0)
    } else {
        ServiceExitCode::ServiceSpecific(code)
    };
    h.set_service_status(status(ServiceState::Stopped, exit, Duration::ZERO))
        .map_err(|e| format!("cannot report the service as stopped: {}", os(&e)))
}

/// What `probeward service configure` was asked to do.
#[derive(Clone)]
pub struct Configure {
    pub root: PathBuf,
    pub core: Option<String>,
    pub token: Option<String>,
}

impl std::fmt::Debug for Configure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Configure")
            .field("root", &self.root)
            .field("core", &self.core)
            .field("token", &self.token.as_ref().map(|_| "<set>"))
            .finish()
    }
}

/// Set the probe up for the service. Safe to run again on upgrade: what is not given stays.
/// Returns a line per step for the installer log; the token never appears in it.
pub fn configure(c: &Configure) -> Result<Vec<String>, String> {
    let mut done = Vec::new();
    let root = &c.root;
    std::fs::create_dir_all(root).map_err(|e| format!("cannot create {}: {e}", root.display()))?;
    super::acl::protect(root, &[])?;
    done.push(format!(
        "{} is private to SYSTEM and Administrators",
        root.display()
    ));

    let conf_path = root.join(FILE_NAME);
    let mut settings: BTreeMap<String, String> = match std::fs::read_to_string(&conf_path) {
        Ok(t) => conf::parse(&t).map_err(|e| format!("{}: {e}", conf_path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
        Err(e) => return Err(format!("{}: {e}", conf_path.display())),
    };
    match c.core.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(core) => {
            settings.insert("PROBEWARD_PROBE_CORE_URL".into(), core.to_owned());
            done.push(format!("the core is {core}"));
        }
        None if settings.contains_key("PROBEWARD_PROBE_CORE_URL") => {
            done.push("the core address is unchanged".into());
        }
        None => {
            return Err(
                "no core address: give CORE=host:port on the first installation".to_owned(),
            );
        }
    }
    super::state::write_private(&conf_path, conf::render(&settings).as_bytes())?;

    let paired = root.join("identity.json").exists();
    match c.token.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        // The token is not taken as a request to pair again: an upgrade run with the original
        // command line would then throw away a working identity for a token already used.
        Some(_) if paired => done.push(format!(
            "already paired; the pairing token was not used and is not kept (to pair again, stop the service, delete {} and configure again)",
            root.join("identity.json").display()
        )),
        Some(token) => {
            super::state::write_private(&root.join("pairing-token"), token.as_bytes())?;
            done.push("the pairing token is in place until the probe pairs".into());
        }
        None if paired => done.push("already paired".into()),
        None => done.push(
            "no pairing token given: the probe will not start until it has one (see \
             docs/probes-windows.md)"
                .into(),
        ),
    }

    set_recovery()?;
    done.push(format!(
        "{SERVICE_NAME} restarts after 5 s, 10 s and 60 s when it fails or updates itself"
    ));
    Ok(done)
}

fn set_recovery() -> Result<(), String> {
    let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("cannot open the service manager: {}", os(&e)))?;
    let s = m
        // Windows refuses restart actions on a handle that could not start the service itself.
        .open_service(
            SERVICE_NAME,
            ServiceAccess::CHANGE_CONFIG | ServiceAccess::QUERY_CONFIG | ServiceAccess::START,
        )
        .map_err(|e| format!("cannot open the {SERVICE_NAME} service: {}", os(&e)))?;
    let restart = |secs| ServiceAction {
        action_type: ServiceActionType::Restart,
        delay: Duration::from_secs(secs),
    };
    s.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart(5), restart(10), restart(60)]),
    })
    .map_err(|e| format!("cannot set the recovery actions: {}", os(&e)))?;
    s.set_failure_actions_on_non_crash_failures(true)
        .map_err(|e| format!("cannot apply recovery to non-crash failures: {}", os(&e)))?;
    // Gives the service its own SID, NT SERVICE\ProbewardProbe, for when an administrator
    // moves it off LocalSystem.
    s.set_config_service_sid_info(ServiceSidType::Unrestricted)
        .map_err(|e| format!("cannot give the service its SID: {}", os(&e)))?;
    Ok(())
}

/// The crate's error text hides the Windows error ("IO error in winapi call"); the cause is
/// what tells an administrator what to fix.
fn os(e: &windows_service::Error) -> String {
    match std::error::Error::source(e) {
        Some(cause) => format!("{e}: {cause}"),
        None => e.to_string(),
    }
}

/// Write the outcome of `service configure` to `logs\configure.log`, replacing the last one.
/// Best effort: the outcome is also on standard output and in the exit code.
pub fn record_configure(root: &Path, outcome: &Result<Vec<String>, String>) {
    let mut text = String::new();
    match outcome {
        Ok(lines) => {
            for l in lines {
                text.push_str(l);
                text.push_str("\r\n");
            }
        }
        Err(e) => {
            text.push_str("error: ");
            text.push_str(e);
            text.push_str("\r\n");
        }
    }
    let dir = log_dir(root);
    if std::fs::create_dir_all(&dir).is_ok() {
        let _ = std::fs::write(dir.join("configure.log"), text);
    }
}

/// Where the log files go.
pub fn log_dir(root: &Path) -> PathBuf {
    root.join("logs")
}
