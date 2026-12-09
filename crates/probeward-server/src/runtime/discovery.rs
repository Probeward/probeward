//! The discovery runner: scans a queued job's ranges with bounded concurrency, stores one
//! result per address with its fingerprint and proposal, publishes progress and finishes the
//! job. Jobs can be cancelled while they run. The tree is never touched here; applying is the
//! API's job.

use crate::control::ControlError;
use crate::discovery::{
    DiscoveryCheck, DiscoveryOptions, DiscoveryProposal, DiscoveryRunner, MAX_ADDRESSES,
    ProposedDevice, ProposedSensor, parse_ranges,
};
use crate::dto::LimitsDto;
use crate::events::ServerEvent;
use crate::extstore::CredentialError;
use crate::state::AppState;
use async_trait::async_trait;
use probeward_model::Credential;
use probeward_model::Timestamp;
use probeward_sensors::discovery::{DiscoveryCredential, DiscoveryRequest, ScanResult, scan_each};
use probeward_sensors::templates::Templates;
use probeward_sensors::{Clients, Registry};
use probeward_store::{
    DiscoveryJob, DiscoveryJobId, DiscoveryStatus, NewTimelineEntry, TimelineKind,
};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::AbortHandle;

/// Jobs scanned at once; others wait their turn.
const JOBS_AT_ONCE: usize = 2;

/// Sensor kinds that say whether a device is reachable at all, in master-check preference.
pub const REACHABILITY_KINDS: &[&str] = &["ping", "tcp_port", "http_status"];

/// A job's credentials, sorted by the protocol that tries them.
#[derive(Default)]
struct Found {
    snmp: Vec<DiscoveryCredential>,
    ssh: Vec<DiscoveryCredential>,
    windows: Vec<DiscoveryCredential>,
    vsphere: Vec<DiscoveryCredential>,
    tls_client: Vec<DiscoveryCredential>,
    secret: Vec<DiscoveryCredential>,
    kubernetes: Vec<DiscoveryCredential>,
}

pub struct Discoverer {
    state: AppState,
    clients: Clients,
    templates: Option<Arc<Templates>>,
    registry: Arc<Registry>,
    concurrency: usize,
    jobs: Arc<Semaphore>,
    running: Mutex<HashMap<DiscoveryJobId, AbortHandle>>,
    stop: watch::Receiver<bool>,
}

impl Discoverer {
    pub fn new(
        state: AppState,
        clients: Clients,
        concurrency: usize,
        stop: watch::Receiver<bool>,
    ) -> Arc<Self> {
        let templates = match Templates::load_embedded() {
            Ok(t) => Some(Arc::new(t)),
            Err(e) => {
                tracing::error!(file = %e.file, error = %e.message, "device templates cannot be loaded; discovery jobs will fail");
                None
            }
        };
        Arc::new(Discoverer {
            state,
            clients,
            templates,
            registry: Arc::new(Registry::new()),
            concurrency: concurrency.clamp(1, 256),
            jobs: Arc::new(Semaphore::new(JOBS_AT_ONCE)),
            running: Mutex::new(HashMap::new()),
            stop,
        })
    }

    /// At start: run jobs left queued, and fail jobs a previous process left running.
    pub async fn resume_queued(self: &Arc<Self>) {
        let repo = self.state.store.discovery();
        let now = self.state.clock.now();
        if let Ok(running) = repo.jobs_with_status(DiscoveryStatus::Running).await {
            for j in running {
                let _ = repo
                    .finish(
                        j.id,
                        now,
                        DiscoveryStatus::Failed,
                        Some("interrupted by a restart; start the job again"),
                    )
                    .await;
                self.publish(j.id).await;
            }
        }
        match repo.jobs_with_status(DiscoveryStatus::Queued).await {
            Ok(queued) => {
                for j in queued {
                    self.spawn(j.id);
                }
            }
            Err(e) => tracing::warn!(error = %e, "cannot read queued discovery jobs"),
        }
    }

    fn spawn(self: &Arc<Self>, id: DiscoveryJobId) {
        let me = self.clone();
        let mut running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        if running.contains_key(&id) {
            return;
        }
        let handle = tokio::spawn(async move {
            let permit = me.jobs.clone().acquire_owned().await;
            if permit.is_ok() && !*me.stop.borrow() {
                me.run(id).await;
            }
            me.running
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
        });
        running.insert(id, handle.abort_handle());
    }

    pub fn cancel_all(&self) {
        let running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        for h in running.values() {
            h.abort();
        }
    }

    async fn publish(&self, id: DiscoveryJobId) {
        if let Ok(j) = self.state.store.discovery().job(id).await {
            self.state.events.publish(ServerEvent::DiscoveryProgress {
                job_id: j.id.0,
                status: j.status.as_str().into(),
                addresses_total: j.addresses_total,
                addresses_scanned: j.addresses_scanned,
                addresses_responded: j.addresses_responded,
            });
        }
    }

    async fn timeline(&self, job: &DiscoveryJob, at: Timestamp, summary: String) {
        let mut e = NewTimelineEntry::new(at, TimelineKind::Discovery, summary);
        e.probe_id = Some(job.probe_id);
        e.detail = serde_json::json!({"job_id": job.id.0, "ranges": job.ranges});
        if let Err(err) = self.state.store.timeline().append(&[e]).await {
            tracing::warn!(error = %err, "cannot write a discovery timeline entry");
        }
    }

    async fn run(&self, id: DiscoveryJobId) {
        use tracing::Instrument;
        let span = crate::otel_span!(
            "discovery.job",
            probeward.discovery.job.id = %id,
            probeward.discovery.status = tracing::field::Empty,
            otel.error = tracing::field::Empty,
        );
        self.run_job(id, span.clone()).instrument(span).await;
    }

    async fn run_job(&self, id: DiscoveryJobId, span: tracing::Span) {
        let repo = self.state.store.discovery();
        let job = match repo.job(id).await {
            Ok(j) if j.status == DiscoveryStatus::Queued => j,
            Ok(_) => return,
            Err(e) => {
                tracing::warn!(job = %id, error = %e, "cannot read a discovery job");
                return;
            }
        };
        let outcome = self.scan_job(&job).await;
        let now = self.state.clock.now();
        span.record(
            "probeward.discovery.status",
            if outcome.is_ok() {
                "finished"
            } else {
                "failed"
            },
        );
        if outcome.is_err() {
            span.record("otel.error", "failed");
        }
        let (status, error, summary) = match outcome {
            Ok((scanned, responded)) => (
                DiscoveryStatus::Finished,
                None,
                format!(
                    "Discovery of {} finished: {responded} of {scanned} addresses responded",
                    job.ranges.join(", ")
                ),
            ),
            Err(e) => (
                DiscoveryStatus::Failed,
                Some(e.clone()),
                format!("Discovery of {} failed: {e}", job.ranges.join(", ")),
            ),
        };
        match repo.finish(id, now, status, error.as_deref()).await {
            Ok(()) => self.timeline(&job, now, summary).await,
            // Cancelled meanwhile: the API recorded that.
            Err(probeward_store::Error::Conflict(_)) => {}
            Err(e) => tracing::warn!(job = %id, error = %e, "cannot finish a discovery job"),
        }
        self.publish(id).await;
    }

    async fn credentials(&self, job: &DiscoveryJob) -> Result<Found, String> {
        let mut found = Found::default();
        for id in &job.credential_ids {
            let now = self.state.now();
            match crate::extstore::credential(&self.state.vault, &self.state.secrets, *id, now)
                .await
            {
                Ok(c) => {
                    let entry = DiscoveryCredential {
                        id: *id,
                        credential: c,
                    };
                    match &entry.credential {
                        Credential::SnmpV2c { .. } | Credential::SnmpV3 { .. } => {
                            found.snmp.push(entry)
                        }
                        Credential::SshPassword { .. } | Credential::SshKey { .. } => {
                            found.ssh.push(entry)
                        }
                        Credential::Windows { .. } => found.windows.push(entry),
                        Credential::Vsphere { .. } => found.vsphere.push(entry),
                        Credential::TlsClient { .. } => found.tls_client.push(entry),
                        Credential::Secret { .. } => found.secret.push(entry),
                        Credential::Kubernetes { .. } => found.kubernetes.push(entry),
                        _ => {}
                    }
                }
                Err(CredentialError::Store(probeward_store::Error::NotFound { .. })) => {}
                // One credential that cannot be read from its store does not stop the job: the
                // devices it would have opened are found without it, and the log says why.
                Err(CredentialError::Unavailable(m)) => {
                    tracing::warn!(job = %job.id, credential = %id, "discovery goes on without a credential: {m}");
                }
                Err(CredentialError::Store(e)) => {
                    return Err(format!(
                        "cannot read the credential vault ({})",
                        e.sql_state().unwrap_or_else(|| "vault error".into())
                    ));
                }
            }
        }
        Ok(found)
    }

    async fn scan_job(&self, job: &DiscoveryJob) -> Result<(i32, i32), String> {
        let Some(shipped) = self.templates.clone() else {
            return Err("the device templates could not be loaded".into());
        };
        let templates = match &self.state.config.template_dir {
            // Read for every job, so that a new or re-imported template needs no restart.
            Some(dir) => {
                let dir = dir.clone();
                let base = (*shipped).clone();
                let (t, problems) = tokio::task::spawn_blocking(move || base.with_site_dir(&dir))
                    .await
                    .map_err(|e| format!("reading the template directory failed: {e}"))?;
                for p in problems {
                    tracing::warn!(file = %p.file, error = %p.message, "device template left out");
                }
                Arc::new(t)
            }
            None => shipped,
        };
        let (ranges, total) = parse_ranges(&job.ranges).map_err(|errs| {
            errs.into_iter()
                .map(|(_, m)| m)
                .collect::<Vec<_>>()
                .join("; ")
        })?;
        if total > MAX_ADDRESSES {
            return Err(format!("more than {MAX_ADDRESSES} addresses"));
        }
        let addresses: Vec<IpAddr> = ranges
            .iter()
            .flat_map(|r| r.addresses())
            .map(IpAddr::V4)
            .collect();
        let options: DiscoveryOptions =
            serde_json::from_value(job.options.clone()).unwrap_or_default();
        let found = self.credentials(job).await?;
        let mut base = DiscoveryRequest::new(IpAddr::from([0, 0, 0, 0]));
        base.snmp_credentials = found.snmp;
        base.ssh_credentials = found.ssh;
        base.windows_credentials = found.windows;
        base.vsphere_credentials = found.vsphere;
        base.tls_client_credentials = found.tls_client;
        base.secret_credentials = found.secret;
        base.kubernetes_credentials = found.kubernetes;
        if let Some(p) = &options.tcp_ports {
            base.tcp_ports = p.clone();
        }
        if let Some(p) = options.snmp_port {
            base.snmp_port = p;
        }
        if let Some(p) = options.ssh_port {
            base.ssh_port = p;
        }
        if let Some(p) = options.kubernetes_port {
            base.kubernetes_port = p;
        }
        if let Some(ns) = &options.kubernetes_namespaces {
            base.kubernetes_namespaces = ns.clone();
        }
        if let Some(ms) = options.check_timeout_ms {
            base.check_timeout = Duration::from_millis(u64::from(ms.clamp(100, 30_000)));
        }
        let repo = self.state.store.discovery();
        let now = self.state.clock.now();
        match repo.start(job.id, now, total as i32).await {
            Ok(()) => {}
            Err(probeward_store::Error::Conflict(_)) => return Err("the job was not queued".into()),
            Err(e) => return Err(format!("cannot start the job: {e}")),
        }
        self.timeline(
            job,
            now,
            format!(
                "Discovery of {} started ({total} addresses)",
                job.ranges.join(", ")
            ),
        )
        .await;
        self.publish(job.id).await;

        let (tx, mut rx) = mpsc::unbounded_channel::<ScanResult>();
        let scan = {
            let clients = self.clients.clone();
            let registry = self.registry.clone();
            let concurrency = self.concurrency;
            async move {
                scan_each(
                    &clients,
                    &templates,
                    &registry,
                    addresses,
                    &base,
                    concurrency,
                    |r| {
                        let _ = tx.send(r);
                    },
                )
                .await;
            }
        };
        let write = async {
            let mut scanned = 0i32;
            let mut responded = 0i32;
            let mut last_publish = std::time::Instant::now();
            while let Some(r) = rx.recv().await {
                scanned += 1;
                let did = r.fingerprint.responded();
                if did {
                    responded += 1;
                    let fingerprint = serde_json::to_value(&r.fingerprint).unwrap_or_default();
                    let proposal = serde_json::to_value(convert(&r)).unwrap_or_default();
                    let at = self.state.clock.now();
                    if let Err(e) = repo
                        .record_result(
                            job.id,
                            r.fingerprint.address,
                            true,
                            &fingerprint,
                            &proposal,
                            at,
                        )
                        .await
                    {
                        tracing::warn!(error = %e, address = %r.fingerprint.address, "cannot store a discovery result");
                    }
                }
                // Progress is cheap to lose; write it every so often, not per address.
                if did
                    || last_publish.elapsed() > Duration::from_millis(500)
                    || scanned == total as i32
                {
                    let _ = repo.progress(job.id, scanned, responded).await;
                    self.publish(job.id).await;
                    last_publish = std::time::Instant::now();
                }
            }
            let _ = repo.progress(job.id, scanned, responded).await;
            (scanned, responded)
        };
        let ((), counts) = tokio::join!(scan, write);
        Ok(counts)
    }
}

/// The sensors crate's proposal in the shape the API stores and serves.
pub fn convert(r: &ScanResult) -> DiscoveryProposal {
    let p = &r.proposal;
    let fp = &r.fingerprint;
    let sensors: Vec<ProposedSensor> = p
        .sensors
        .iter()
        .map(|s| ProposedSensor {
            discovery_key: s.identity_key.clone(),
            kind: s.kind.clone(),
            name: s.name.clone(),
            params: s.params.clone(),
            template_id: Some(s.template_id.clone()),
            template_version: p
                .template
                .as_ref()
                .filter(|t| t.id == s.template_id)
                .or_else(|| p.addons.iter().find(|t| t.id == s.template_id))
                .map(|t| t.version.to_string()),
            channel_limits: s
                .channel_limits
                .iter()
                .map(|(k, l)| (k.clone(), LimitsDto::from(l)))
                .collect(),
            selected: s.selected,
        })
        .collect();
    let master_check = sensors
        .iter()
        .find(|s| s.kind == "ping")
        .or_else(|| {
            sensors
                .iter()
                .find(|s| REACHABILITY_KINDS.contains(&s.kind.as_str()))
        })
        .map(|s| s.discovery_key.clone());
    let protocol_label = if p.reachability_only {
        Some("Reachability only".to_owned())
    } else {
        p.protocol.as_ref().map(|b| b.label.clone())
    };
    let protocol = if p.reachability_only {
        Some("icmp".to_owned())
    } else {
        p.protocol.as_ref().and_then(|b| {
            serde_json::to_value(b.protocol)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
        })
    };
    DiscoveryProposal {
        device: ProposedDevice {
            name: p.name_suggestion.clone(),
            hostname: fp.hostname.clone(),
            protocol,
            template_id: p.template.as_ref().map(|t| t.id.clone()),
            template_version: p.template.as_ref().map(|t| t.version.to_string()),
            template_name: p.template.as_ref().map(|t| t.name.clone()),
            addons: p.addons.iter().map(|t| t.name.clone()).collect(),
            protocol_label,
            reachability_only: p.reachability_only,
            snmp_credential_id: fp.snmp.as_ref().map(|s| s.credential_id.0),
            ssh_credential_id: fp.ssh.as_ref().map(|s| s.credential_id.0),
            windows_credential_id: fp.winrm.as_ref().map(|w| w.credential_id.0),
            vsphere_credential_id: fp
                .vmware
                .as_ref()
                .and_then(|v| v.credential_id)
                .map(|c| c.0),
            tls_client_credential_id: fp
                .docker
                .as_ref()
                .and_then(|d| d.credential_id)
                .map(|c| c.0),
            secret_credential_id: fp
                .proxmox
                .as_ref()
                .and_then(|p| p.credential_id)
                .map(|c| c.0),
            kubernetes_credential_id: fp
                .kubernetes
                .as_ref()
                .and_then(|k| k.credential_id)
                .map(|c| c.0),
        },
        sensors,
        master_check,
        checks: p
            .checks
            .iter()
            .map(|c| DiscoveryCheck {
                check: c.check.clone(),
                ok: c.ok,
                detail: c.detail.clone(),
            })
            .collect(),
    }
}

#[async_trait]
impl DiscoveryRunner for Arc<Discoverer> {
    async fn job_queued(&self, job: DiscoveryJobId) -> Result<(), ControlError> {
        if *self.stop.borrow() {
            return Err(ControlError::Unavailable(
                "the monitoring runtime is shutting down".into(),
            ));
        }
        self.spawn(job);
        Ok(())
    }

    async fn cancel(&self, job: DiscoveryJobId) -> Result<(), ControlError> {
        let h = self
            .running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&job);
        if let Some(h) = h {
            h.abort();
        }
        Ok(())
    }
}
