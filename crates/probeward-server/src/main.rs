//! The `probeward` binary. See the library documentation for the environment variables.

use clap::{Parser, Subcommand};
use probeward_sensors::{Clients, Registry};
use probeward_server::api::users::image;
use probeward_server::auth::password;
use probeward_server::clock::SystemClock;
use probeward_server::config::ServerConfig;
use probeward_server::notify::worker::DeliveryConfig;
use probeward_server::probe::agent::{self, AgentExit, AgentOptions};
use probeward_server::probe::{conf, logfile};
use probeward_server::runtime::poller::RegistryFactory;
use probeward_server::runtime::probes::ProbeOptions;
use probeward_server::runtime::{Runtime, RuntimeOptions};
use probeward_server::telemetry::{self, Telemetry, TelemetryLayer};
use probeward_server::{AppState, build_router};
use probeward_store::{Actor, NewAuditEntry, Store};
use std::io::{BufRead, IsTerminal};
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "probeward",
    version,
    about = "Agentless network and infrastructure monitoring"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the server (the default).
    Serve,
    /// Print the version.
    Version,
    /// Print the OpenAPI description of the API as JSON.
    Openapi,
    /// Administrative tasks run against the database directly.
    Admin {
        #[command(subcommand)]
        command: AdminCommand,
    },
    /// Run as a remote probe: poll the sensors the core assigns and report to it. Needs no
    /// database; see docs/probes.md.
    Probe,
    /// Run as a Warden: claim maintenance sessions from the core and let a coding harness
    /// investigate through a broker that holds the credentials. Linux only; configured with
    /// PROBEWARD_WARDEN_* variables (see docs/configuration.md).
    Warden {
        #[command(subcommand)]
        command: Option<WardenCommand>,
    },
    /// Answer the packets of `qos` sensors, stamping each with the time it arrived and the time
    /// it went back, so that they can report one-way delay. Needs no database and no
    /// configuration; see docs/sensors/qos.md.
    Reflector {
        /// The address and UDP port to listen on.
        #[arg(long, default_value = "0.0.0.0:8620")]
        listen: SocketAddr,
    },
    /// Set up the Windows probe service; the installer runs this. See docs/probes-windows.md.
    #[cfg(windows)]
    Service {
        #[command(subcommand)]
        command: ServiceCommand,
    },
}

#[derive(Subcommand)]
enum WardenCommand {
    /// The MCP server a harness starts: forwards JSON-RPC lines between its standard streams
    /// and the session's broker. Started by the Warden's harness, not by hand.
    McpBridge {
        /// The connection file in the session's private directory.
        file: std::path::PathBuf,
    },
}

#[cfg(windows)]
#[derive(Subcommand)]
enum ServiceCommand {
    /// Protect the probe's directory, write probe.conf, leave the pairing token for the first
    /// start and set the service's recovery actions. Safe to run again: what is not given
    /// stays as it is.
    Configure {
        /// The core's probe listener, host:port. Required the first time.
        #[arg(long)]
        core: Option<String>,
        /// A pairing token from the core, or `-` to read it from standard input. Kept only until
        /// the probe has paired.
        #[arg(long)]
        token: Option<String>,
        /// The probe's directory; %ProgramData%\Probeward unless given.
        #[arg(long)]
        dir: Option<std::path::PathBuf>,
    },
}

#[derive(Subcommand)]
enum AdminCommand {
    /// Set a user's password, read from standard input, and end their sessions.
    ResetPassword {
        /// The username.
        user: String,
    },
    /// Run the rollup job to completion: fold all raw history into 5-minute and hourly
    /// buckets. The server does this on its own; use it after restoring a backup or to see
    /// the result of a long catch-up without waiting.
    Rollup,
    /// Write the configuration tree as files into a directory, ready for a Git repository.
    /// Files an earlier export wrote and this one does not are removed; other files stay.
    Export {
        /// The directory to write.
        dir: std::path::PathBuf,
        /// `tree`, `site`, `group` or `device`.
        #[arg(long, default_value = "tree")]
        scope: String,
        /// The id of the site, group or device to export.
        #[arg(long)]
        id: Option<uuid::Uuid>,
        /// `directory` (a file per site, group and device) or `single` (one file).
        #[arg(long, default_value = "directory")]
        layout: String,
    },
    /// Show what importing a directory of files would change, or apply it. Without --apply
    /// nothing is changed.
    Import {
        /// The directory the files are in.
        dir: std::path::PathBuf,
        /// Show the plan. This is the default and changes nothing.
        #[arg(long, conflicts_with = "apply")]
        plan: bool,
        /// Apply the plan. Asks first, unless --plan-id or --yes is given.
        #[arg(long)]
        apply: bool,
        /// Apply only if the plan is still exactly this one (as shown by --plan).
        #[arg(long, requires = "apply")]
        plan_id: Option<String>,
        /// Do not ask.
        #[arg(long, requires = "apply")]
        yes: bool,
        /// The administrator the changes are attributed to. Required with --apply.
        #[arg(long = "as")]
        as_user: Option<String>,
        /// Remove what is below the imported root and not in the files, with its history.
        #[arg(long)]
        prune: bool,
        /// Create everything as new, ignoring the ids in the files.
        #[arg(long)]
        clone: bool,
        /// Where a group or device export goes: the id of a site or group, or its names from
        /// the site down, separated by `/`.
        #[arg(long)]
        under: Option<String>,
    },
    /// Convert the device definitions of a LibreNMS checkout into device templates. Shows
    /// what would change; writes nothing without --apply. Needs no database. See
    /// docs/librenms-import.md.
    ImportLibrenms {
        /// The LibreNMS checkout (the directory with resources/definitions).
        path: std::path::PathBuf,
        /// Convert only this system (LibreNMS os name); repeat for more.
        #[arg(long = "os", value_name = "NAME")]
        os: Vec<String>,
        /// Where the templates go. Default: the librenms directory under
        /// PROBEWARD_TEMPLATE_DIR.
        #[arg(long, value_name = "DIR")]
        out: Option<std::path::PathBuf>,
        /// Write the new and changed templates and the report.
        #[arg(long)]
        apply: bool,
        /// List every skipped part and note per system.
        #[arg(long)]
        detail: bool,
        /// Print the report as JSON instead of text.
        #[arg(long)]
        json: bool,
    },
}

/// Install the log output and, when telemetry is on, the layer that exports. The console and
/// the exporter each have their own filter, so the exported spans never reach the console and
/// the exporter's own events never reach the collector.
fn install_logging(
    filter: &str,
    json: bool,
    ansi: bool,
    writer: tracing_subscriber::fmt::writer::BoxMakeWriter,
    telemetry: Option<TelemetryLayer>,
) {
    use tracing_subscriber::Layer;
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    let console = tracing_subscriber::fmt::layer()
        .with_writer(writer)
        .with_ansi(ansi);
    let console = if json {
        console.json().flatten_event(true).boxed()
    } else {
        console.boxed()
    };
    let _ = tracing_subscriber::registry()
        .with(console.with_filter(telemetry::console_filter(filter)))
        .with(telemetry.map(|t| t.with_filter(telemetry::export_filter(filter))))
        .try_init();
}

fn init_tracing(config: &ServerConfig, telemetry: Option<TelemetryLayer>) {
    use tracing_subscriber::fmt::writer::BoxMakeWriter;
    // Colour codes only help a terminal; in a file or a journal they are noise.
    let ansi = std::io::IsTerminal::is_terminal(&std::io::stderr());
    install_logging(
        &config.log_filter,
        config.log_json,
        ansi,
        BoxMakeWriter::new(std::io::stderr),
        telemetry,
    );
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command.unwrap_or(Command::Serve) {
        Command::Version => {
            println!("probeward {}", probeward_server::VERSION);
            ExitCode::SUCCESS
        }
        Command::Openapi => match probeward_server::openapi::spec().to_pretty_json() {
            Ok(json) => {
                println!("{json}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("cannot render the API description: {e}");
                ExitCode::FAILURE
            }
        },
        #[cfg(windows)]
        Command::Serve => {
            eprintln!(
                "error: the Probeward core runs on Linux; on Windows this binary is a probe. \
                 Run `probeward probe`, or install it with the MSI (see docs/probes-windows.md)"
            );
            ExitCode::FAILURE
        }
        #[cfg(not(windows))]
        Command::Serve => run_serving(serve),
        Command::Probe => run_probe(),
        Command::Reflector { listen } => run_reflector(listen),
        Command::Warden { command: None } => run_warden(),
        Command::Warden {
            command: Some(WardenCommand::McpBridge { file }),
        } => run_mcp_bridge(&file),
        #[cfg(windows)]
        Command::Service {
            command: ServiceCommand::Configure { core, token, dir },
        } => {
            use probeward_server::probe::service;
            // `-` keeps the token off every command line, where other administrators can see it.
            let token = match token.as_deref() {
                Some("-") => match read_token() {
                    Ok(t) => Some(t),
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::FAILURE;
                    }
                },
                _ => token,
            };
            let c = service::Configure {
                root: dir.unwrap_or_else(probeward_server::probe::conf::windows_root),
                core,
                token,
            };
            let outcome = service::configure(&c);
            // Windows Installer does not keep a program's output, so this file is the only
            // place an administrator can read why the installation failed.
            service::record_configure(&c.root, &outcome);
            match outcome {
                Ok(lines) => {
                    for l in lines {
                        println!("{l}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Admin {
            command: AdminCommand::ResetPassword { user },
        } => run(move |c| reset_password(c, user)),
        Command::Admin {
            command: AdminCommand::Rollup,
        } => run(rollup),
        Command::Admin {
            command:
                AdminCommand::Export {
                    dir,
                    scope,
                    id,
                    layout,
                },
        } => run(move |c| config_export(c, dir, scope, id, layout)),
        Command::Admin {
            command:
                AdminCommand::Import {
                    dir,
                    plan: _,
                    apply,
                    plan_id,
                    yes,
                    as_user,
                    prune,
                    clone,
                    under,
                },
        } => run(move |c| config_import(c, dir, apply, plan_id, yes, as_user, prune, clone, under)),
        Command::Admin {
            command:
                AdminCommand::ImportLibrenms {
                    path,
                    os,
                    out,
                    apply,
                    detail,
                    json,
                },
        } => import_librenms(&path, os, out, apply, detail, json),
    }
}

fn import_librenms(
    path: &std::path::Path,
    only: Vec<String>,
    out: Option<std::path::PathBuf>,
    apply: bool,
    detail: bool,
    json: bool,
) -> ExitCode {
    let out_dir = match out.or_else(|| {
        std::env::var_os("PROBEWARD_TEMPLATE_DIR")
            .filter(|v| !v.is_empty())
            .map(|d| std::path::PathBuf::from(d).join("librenms"))
    }) {
        Some(d) => d,
        None => {
            eprintln!("error: give --out, or set PROBEWARD_TEMPLATE_DIR");
            return ExitCode::FAILURE;
        }
    };
    let checkout = match probeward_librenms::Checkout::open(path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let opts = probeward_librenms::ImportOptions { out_dir, only };
    let plan = match probeward_librenms::plan(&checkout, &opts) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    if json {
        match serde_json::to_string_pretty(&plan.report) {
            Ok(j) => println!("{j}"),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        println!(
            "LibreNMS {} at {}",
            checkout.version.as_deref().unwrap_or("(version unknown)"),
            checkout.root.display()
        );
        print!("{}", plan.report.text(detail));
        print!("{}", plan.text());
    }
    if !apply {
        eprintln!(
            "Nothing written. Run again with --apply to write the new and changed templates."
        );
        return ExitCode::SUCCESS;
    }
    match probeward_librenms::apply(&plan) {
        Ok(written) => {
            eprintln!(
                "Wrote {} files to {}. Discovery jobs started from now on use them.",
                written.len(),
                plan.out_dir.display()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Logs to standard error, and also to a rotating file when `PROBEWARD_PROBE_LOG_DIR` is set
/// or on Windows, where a service has no standard error (`%ProgramData%\Probeward\logs`).
fn init_probe_tracing(settings: &conf::Settings, telemetry: Option<TelemetryLayer>) {
    use tracing_subscriber::fmt::writer::{BoxMakeWriter, MakeWriterExt};
    let filter = settings
        .get("PROBEWARD_LOG")
        .unwrap_or_else(|| "info".into());
    let json = settings
        .get("PROBEWARD_LOG_FORMAT")
        .is_some_and(|v| v == "json");
    let dir = settings
        .get("PROBEWARD_PROBE_LOG_DIR")
        .map(std::path::PathBuf::from)
        .or_else(|| cfg!(windows).then(|| conf::windows_root().join("logs")));
    let file = dir.and_then(|d| {
        match logfile::RotatingFile::open(
            &d,
            "probe.log",
            logfile::DEFAULT_MAX_BYTES,
            logfile::DEFAULT_KEEP,
        ) {
            Ok(f) => Some(f),
            Err(e) => {
                eprintln!("cannot write logs to {}: {e}", d.display());
                None
            }
        }
    });
    let ansi = file.is_none() && std::io::stderr().is_terminal();
    let writer = match file {
        Some(f) => BoxMakeWriter::new(std::io::stderr.and(f)),
        None => BoxMakeWriter::new(std::io::stderr),
    };
    install_logging(&filter, json, ansi, writer, telemetry);
}

/// How a probe run ended.
enum ProbeEnd {
    Stopped,
    Updated(std::path::PathBuf, String),
    Failed,
}

/// Run the probe until `stop` turns true, or until Ctrl-C (and SIGTERM) when `stop` is `None`.
fn run_agent(
    opts: AgentOptions,
    stop: Option<tokio::sync::watch::Receiver<bool>>,
    telemetry: Option<Arc<Telemetry>>,
) -> ProbeEnd {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            tracing::error!("cannot start the async runtime: {e}");
            eprintln!("cannot start the async runtime: {e}");
            return ProbeEnd::Failed;
        }
    };
    let exit = runtime.block_on(async move {
        let stop_rx = match stop {
            Some(rx) => rx,
            None => {
                let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
                tokio::spawn(async move {
                    shutdown_signal().await;
                    let _ = stop_tx.send(true);
                });
                stop_rx
            }
        };
        if let Some(t) = &telemetry {
            // The probe's own environment decided this; the core is never involved.
            t.start()?;
            tracing::info!("{}", t.describe());
        }
        let factory = Arc::new(RegistryFactory::new(Arc::new(Registry::new())));
        let exit = agent::run(
            opts,
            Arc::new(SystemClock),
            factory,
            Clients::system(),
            stop_rx,
        )
        .await;
        if let Some(t) = &telemetry {
            t.shutdown().await;
        }
        exit
    });
    runtime.shutdown_timeout(std::time::Duration::from_secs(5));
    match exit {
        Ok(AgentExit::Stopped) => {
            tracing::info!("stopped");
            ProbeEnd::Stopped
        }
        Ok(AgentExit::Updated { exe, version }) => ProbeEnd::Updated(exe, version),
        Err(e) => {
            tracing::error!("{e}");
            eprintln!("error: {e}");
            ProbeEnd::Failed
        }
    }
}

fn run_reflector(listen: SocketAddr) -> ExitCode {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: cannot start the runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    rt.block_on(async {
        let sock = match tokio::net::UdpSocket::bind(listen).await {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: cannot listen on UDP {listen}: {e}");
                return ExitCode::FAILURE;
            }
        };
        eprintln!("reflecting QoS packets on UDP {listen}");
        tokio::select! {
            r = probeward_sensors::proto::qos::serve_reflector(sock) => match r {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("error: the reflector stopped: {e}");
                    ExitCode::FAILURE
                }
            },
            _ = tokio::signal::ctrl_c() => ExitCode::SUCCESS,
        }
    })
}

#[cfg(not(unix))]
fn run_warden() -> ExitCode {
    eprintln!("error: the Warden runs on Linux only");
    ExitCode::FAILURE
}

#[cfg(not(unix))]
fn run_mcp_bridge(_: &std::path::Path) -> ExitCode {
    eprintln!("error: the Warden runs on Linux only");
    ExitCode::FAILURE
}

/// The bridge's standard output is the MCP stream, so it writes nothing else there and logs
/// nothing at all; an error goes to standard error, which the harness keeps.
#[cfg(unix)]
fn run_mcp_bridge(file: &std::path::Path) -> ExitCode {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: cannot start the runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(probeward_server::warden::bridge::run(file)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(unix)]
fn run_warden() -> ExitCode {
    use probeward_server::warden::config::{WardenConfig, read_token};
    use probeward_server::warden::core::HttpCore;
    use probeward_server::warden::hostkeys::HostKeyPins;
    use probeward_server::warden::session::SessionContext;
    let settings = conf::Settings::env_only();
    let filter = settings
        .get("PROBEWARD_LOG")
        .unwrap_or_else(|| "info".into());
    let json = settings
        .get("PROBEWARD_LOG_FORMAT")
        .is_some_and(|v| v == "json");
    install_logging(
        &filter,
        json,
        std::io::stderr().is_terminal(),
        tracing_subscriber::fmt::writer::BoxMakeWriter::new(std::io::stderr),
        None,
    );
    let fail = |e: String| {
        tracing::error!("configuration error: {e}");
        eprintln!("configuration error: {e}");
        ExitCode::FAILURE
    };
    let config = match WardenConfig::from_settings(
        &|k| settings.get(k),
        std::env::var("PATH").ok(),
        std::env::current_exe().ok(),
    ) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    let euid = rustix::process::geteuid().as_raw();
    if let Err(e) = config.check_host(euid) {
        return fail(e);
    }
    let token = match read_token(&config.token_file) {
        Ok(t) => t,
        Err(e) => return fail(e),
    };
    let ca = match &config.ca_file {
        Some(p) => match std::fs::read(p) {
            Ok(b) => Some(b),
            Err(e) => return fail(format!("{}: {e}", p.display())),
        },
        None => None,
    };
    let core = match HttpCore::new(&config.core_url, token, ca.as_deref()) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => return fail(format!("cannot start the async runtime: {e}")),
    };
    let pins = Arc::new(HostKeyPins::new(&config.state_dir));
    let ctx = SessionContext {
        config: Arc::new(config),
        core: Arc::new(core),
        ssh: Arc::new(probeward_sensors::proto::ssh::SystemSsh),
        clock: Arc::new(SystemClock),
        pins,
        euid,
    };
    tracing::info!(
        version = probeward_server::VERSION,
        "the Warden is starting"
    );
    let result = runtime.block_on(async move {
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            shutdown_signal().await;
            let _ = stop_tx.send(true);
        });
        probeward_server::warden::agent::run(ctx, stop_rx).await
    });
    runtime.shutdown_timeout(std::time::Duration::from_secs(10));
    match result {
        Ok(()) => {
            tracing::info!("stopped");
            ExitCode::SUCCESS
        }
        Err(e) => {
            tracing::error!("{e}");
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_probe() -> ExitCode {
    let settings = match conf::Settings::for_this_platform() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("configuration error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let telemetry =
        match telemetry::config::TelemetryConfig::parse(telemetry::config::Role::Probe, &|k| {
            settings.get(k)
        }) {
            Ok(c) => telemetry::init(c),
            Err(e) => {
                eprintln!("configuration error: {e}");
                return ExitCode::FAILURE;
            }
        };
    let (layer, telemetry) = match telemetry {
        Some((l, t)) => (Some(l), Some(Arc::new(t))),
        None => (None, None),
    };
    init_probe_tracing(&settings, layer);
    let opts = match AgentOptions::from_settings(&settings) {
        Ok(o) => o,
        Err(e) => {
            tracing::error!("configuration error: {e}");
            eprintln!("configuration error: {e}");
            return ExitCode::FAILURE;
        }
    };
    #[cfg(windows)]
    {
        use probeward_server::probe::service;
        let o = opts.clone();
        let t = telemetry.clone();
        let body: service::Body = Box::new(move |stop| {
            match run_agent(o.clone(), Some(stop), t.clone()) {
                ProbeEnd::Stopped => 0,
                ProbeEnd::Updated(_, version) => {
                    tracing::info!(%version, "stopping so that the service manager starts the new binary");
                    u32::from(probeward_server::probe::update::RESTART_EXIT_CODE)
                }
                ProbeEnd::Failed => 1,
            }
        });
        match service::dispatch(body) {
            Ok(true) => return ExitCode::SUCCESS,
            Ok(false) => {}
            Err(e) => {
                tracing::error!("{e}");
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    match run_agent(opts, None, telemetry) {
        ProbeEnd::Stopped => ExitCode::SUCCESS,
        ProbeEnd::Updated(exe, version) => restart_into(&exe, &version),
        ProbeEnd::Failed => ExitCode::FAILURE,
    }
}

/// Start the updated binary in a console, in place of this process as far as the caller can
/// tell: it gets the same arguments and standard streams, and its exit code is passed on.
/// Windows has no exec. Only returns early if the new binary does not start, after putting
/// the previous one back.
#[cfg(windows)]
fn restart_into(exe: &std::path::Path, version: &str) -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let run = || std::process::Command::new(exe).args(&args).status();
    let status = match run() {
        Ok(s) => s,
        Err(err) => {
            eprintln!("error: cannot start the updated binary (version {version}): {err}");
            if let Err(e) = probeward_server::probe::update::roll_back(exe) {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
            eprintln!("the previous binary is back in place; starting it");
            match run() {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("error: cannot restart: {err}");
                    return ExitCode::FAILURE;
                }
            }
        }
    };
    let code = status.code().unwrap_or(1);
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

/// Replace this process with the updated binary. Only returns if that fails, after putting
/// the previous binary back.
#[cfg(not(windows))]
fn restart_into(exe: &std::path::Path, version: &str) -> ExitCode {
    use std::os::unix::process::CommandExt;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let err = std::process::Command::new(exe).args(&args).exec();
    eprintln!("error: cannot start the updated binary (version {version}): {err}");
    match probeward_server::probe::update::roll_back(exe) {
        Ok(()) => {
            eprintln!("the previous binary is back in place; restarting into it");
            let err = std::process::Command::new(exe).args(&args).exec();
            eprintln!("error: cannot restart: {err}");
        }
        Err(e) => eprintln!("error: {e}"),
    }
    ExitCode::FAILURE
}

fn run<F, Fut>(f: F) -> ExitCode
where
    F: FnOnce(ServerConfig) -> Fut,
    Fut: Future<Output = Result<(), String>>,
{
    run_with(false, move |c, _| f(c))
}

/// [`run`] for the server itself: the only command that exports telemetry, when it is
/// configured. The administrative commands never do, whatever the environment says.
#[cfg_attr(windows, allow(dead_code))]
fn run_serving<F, Fut>(f: F) -> ExitCode
where
    F: FnOnce(ServerConfig, Option<Telemetry>) -> Fut,
    Fut: Future<Output = Result<(), String>>,
{
    run_with(true, f)
}

fn run_with<F, Fut>(serving: bool, f: F) -> ExitCode
where
    F: FnOnce(ServerConfig, Option<Telemetry>) -> Fut,
    Fut: Future<Output = Result<(), String>>,
{
    let config = match ServerConfig::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("configuration error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let telemetry = if serving {
        match telemetry::core_config() {
            Ok(c) => telemetry::init(c),
            Err(e) => {
                eprintln!("configuration error: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };
    let (layer, telemetry) = match telemetry {
        Some((l, t)) => (Some(l), Some(t)),
        None => (None, None),
    };
    init_tracing(&config, layer);
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("cannot start the async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(f(config, telemetry)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e}");
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg_attr(windows, allow(dead_code))]
async fn open(config: &ServerConfig) -> Result<(Store, probeward_store::vault::Vault), String> {
    let store = Store::connect_and_migrate(&config.database_url)
        .await
        .map_err(|e| format!("cannot open the database: {e}"))?;
    let vault = store
        .open_vault(&config.vault_key_file, chrono::Utc::now())
        .await
        .map_err(|e| format!("cannot open the credential vault: {e}"))?;
    Ok((store, vault))
}

#[cfg_attr(windows, allow(dead_code))]
async fn serve(config: ServerConfig, telemetry: Option<Telemetry>) -> Result<(), String> {
    let (store, vault) = open(&config).await?;
    let probe = store
        .tree()
        .ensure_local_probe(&config.local_probe_name)
        .await
        .map_err(|e| format!("cannot create the local probe: {e}"))?;
    tracing::info!(probe = %probe.id, "local probe ready");
    let listen = config.listen;
    let run_runtime = config.run_runtime;
    let mut state = AppState::new(store, vault, config)?;
    let secrets = probeward_server::extstore::resolver_from(
        &|k| std::env::var(k).ok(),
        Some(state.vault.clone()),
    )?;
    state = state.with_secrets(secrets);
    // Bind first: a port already in use must not leave a runtime polling in the background.
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|e| format!("cannot listen on {listen}: {e}"))?;
    let runtime = if run_runtime {
        let opts = RuntimeOptions {
            delivery: DeliveryConfig::from_env()?,
            probes: ProbeOptions::from_env()?,
            ..RuntimeOptions::default()
        };
        let rt = Runtime::start(state.clone(), opts).await?;
        state = state
            .with_control(rt.control())
            .with_discovery(rt.discovery())
            .with_topology_scans(rt.topology_scans());
        Some(rt)
    } else {
        tracing::warn!("PROBEWARD_NO_RUNTIME is set: serving the API without monitoring");
        None
    };
    if let Some(t) = &telemetry {
        telemetry::add_source(Arc::new(telemetry::sources::CoreSource {
            state: state.clone(),
        }));
        t.start()?;
        tracing::info!("{}", t.describe());
    }
    let events = state.events.clone();
    let app = build_router(state);
    tracing::info!(%listen, version = probeward_server::VERSION, "probeward listening");
    let served = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown_signal().await;
        // Live event streams would otherwise hold the graceful shutdown open for ever.
        events.close();
    })
    .await
    .map_err(|e| format!("server error: {e}"));
    if let Some(rt) = runtime {
        rt.shutdown().await;
    }
    if let Some(t) = &telemetry {
        t.shutdown().await;
    }
    served?;
    tracing::info!("stopped");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %e, "cannot listen for Ctrl-C");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(e) => {
                tracing::warn!(error = %e, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    tracing::info!("shutting down");
}

#[cfg(windows)]
fn read_token() -> Result<String, String> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        eprintln!("Pairing token, then Enter:");
    }
    let mut line = String::new();
    stdin
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("cannot read the pairing token from standard input: {e}"))?;
    let token = line.trim().to_owned();
    if token.is_empty() {
        return Err("no pairing token given on standard input".into());
    }
    Ok(token)
}

fn read_password() -> Result<String, String> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        eprintln!("New password (input is shown; pipe it in to avoid that), then Enter:");
    }
    let mut line = String::new();
    stdin
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("cannot read the password from standard input: {e}"))?;
    let pw = line.trim_end_matches(['\r', '\n']).to_owned();
    if pw.is_empty() {
        return Err("no password given on standard input".into());
    }
    Ok(pw)
}

async fn reset_password(config: ServerConfig, username: String) -> Result<(), String> {
    let password = read_password()?;
    let store = Store::connect_and_migrate(&config.database_url)
        .await
        .map_err(|e| format!("cannot open the database: {e}"))?;
    let users = store.users();
    let user = users
        .by_username(&username)
        .await
        .map_err(|e| format!("cannot read users: {e}"))?
        .ok_or_else(|| format!("there is no user {username:?}"))?;
    password::check_policy(&user.username, &password, "password")
        .map_err(|f| format!("the password is not acceptable: {}", f.message))?;
    let hashing = password::PasswordHashing::new(config.password_cost)?;
    let hash = hashing.hash_blocking(password).await?;
    let mut tx = store
        .pool()
        .begin()
        .await
        .map_err(|e| format!("database error: {e}"))?;
    let now = chrono::Utc::now();
    sqlx::query(
        "UPDATE users SET password_hash = $2, version = version + 1, updated_at = $3 WHERE id = $1",
    )
    .bind(user.id.0)
    .bind(&hash)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(|e| format!("database error: {e}"))?;
    let ended = sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(user.id.0)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("database error: {e}"))?
        .rows_affected();
    probeward_store::append_audit_with(
        &mut *tx,
        &NewAuditEntry {
            at: now,
            actor: Actor::System,
            action: "user.reset_password".into(),
            object_type: "user".into(),
            object_id: Some(user.id.to_string()),
            before: None,
            after: Some(serde_json::json!({
                "user": image(&user),
                "via": "command line",
                "sessions_ended": ended,
            })),
            source_ip: None,
        },
    )
    .await
    .map_err(|e| format!("cannot write the audit record: {e}"))?;
    tx.commit()
        .await
        .map_err(|e| format!("database error: {e}"))?;
    println!(
        "Password of {} changed; {ended} session(s) ended.",
        user.username
    );
    Ok(())
}

async fn rollup(config: ServerConfig) -> Result<(), String> {
    use probeward_store::metrics::rollup::{RollupConfig, RollupStore};
    let store = Store::connect_and_migrate(&config.database_url)
        .await
        .map_err(|e| format!("cannot open the database: {e}"))?;
    let settings = store.settings();
    let cfg = RollupConfig {
        retention_5m_days: settings
            .rollup_5m_retention_days()
            .await
            .map_err(|e| format!("cannot read settings: {e}"))?,
        retention_1h_days: settings
            .rollup_1h_retention_days()
            .await
            .map_err(|e| format!("cannot read settings: {e}"))?,
    };
    let metrics = store.metrics();
    let mut rows = 0;
    let mut late = 0;
    loop {
        let report = metrics
            .run_rollups(chrono::Utc::now(), cfg, 96)
            .await
            .map_err(|e| format!("rollup failed: {e}"))?;
        if report.skipped {
            return Err("another rollup pass is running; try again in a moment".into());
        }
        rows += report.rows_written;
        late += report.late_buckets;
        if !report.behind {
            break;
        }
    }
    println!("Rollups are up to date: {rows} rows written, {late} late buckets recomputed.");
    Ok(())
}

async fn admin_state(config: ServerConfig) -> Result<AppState, String> {
    let (store, vault) = open(&config).await?;
    AppState::new(store, vault, config)
}

async fn config_export(
    config: ServerConfig,
    dir: std::path::PathBuf,
    scope: String,
    id: Option<uuid::Uuid>,
    layout: String,
) -> Result<(), String> {
    use probeward_server::configfiles::doc::Layout;
    let layout = match layout.as_str() {
        "directory" => Layout::Directory,
        "single" => Layout::Single,
        other => {
            return Err(format!(
                "`{other}` is not a layout; use directory or single"
            ));
        }
    };
    let state = admin_state(config).await?;
    let text = probeward_server::configfiles::cli::export(&state, &dir, &scope, id, layout).await?;
    println!("{text}");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn config_import(
    config: ServerConfig,
    dir: std::path::PathBuf,
    apply: bool,
    plan_id: Option<String>,
    yes: bool,
    as_user: Option<String>,
    prune: bool,
    clone: bool,
    under: Option<String>,
) -> Result<(), String> {
    use probeward_server::configfiles::cli::{ImportArgs, import, parse_under};
    use probeward_server::configfiles::import::Options;
    let state = admin_state(config).await?;
    let text = import(
        &state,
        ImportArgs {
            dir,
            options: Options {
                prune,
                clone,
                under: under.as_deref().map(parse_under),
            },
            apply,
            plan_id,
            yes,
            as_user,
        },
    )
    .await?;
    print!("{text}");
    Ok(())
}
