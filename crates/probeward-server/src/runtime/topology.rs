//! The topology scanner: reads the neighbour and forwarding tables of the devices of a queued
//! scan over SNMP, infers which device sits behind which, and stores the proposals.
//!
//! It runs on the server, like discovery, with the server's protocol clients, so the devices must
//! be reachable from here. The tree is never touched: accepting a proposal is the API's job.

use crate::control::ControlError;
use crate::state::AppState;
use crate::topology::{self, NotRead, Plan, Scope, StoredResult, Target, TopologyRunner};
use async_trait::async_trait;
use futures::StreamExt;
use probeward_model::{Credential, DeviceId, FailureKind};
use probeward_sensors::Clients;
use probeward_sensors::ProtoError;
use probeward_sensors::topology::{Collected, TableState, collect, infer};
use probeward_store::{TopologyScan, TopologyScanId, TopologyStatus};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Semaphore, watch};
use tokio::task::AbortHandle;

/// Scans read at once; others wait their turn.
const SCANS_AT_ONCE: usize = 2;
/// Devices read at once within a scan.
const DEVICES_AT_ONCE: usize = 8;
/// What one SNMP request may take, and so how long a dead address holds up its slot.
const REQUEST_BUDGET: Duration = Duration::from_secs(6);
/// The whole read of one device: a switch with a large forwarding table takes a while.
const DEVICE_BUDGET: Duration = Duration::from_secs(120);
/// The whole scan.
const SCAN_BUDGET: Duration = Duration::from_secs(15 * 60);

pub struct TopologyScanner {
    state: AppState,
    clients: Clients,
    scans: Arc<Semaphore>,
    running: Mutex<HashMap<TopologyScanId, AbortHandle>>,
    stop: watch::Receiver<bool>,
}

impl TopologyScanner {
    pub fn new(state: AppState, clients: Clients, stop: watch::Receiver<bool>) -> Arc<Self> {
        Arc::new(TopologyScanner {
            state,
            clients,
            scans: Arc::new(Semaphore::new(SCANS_AT_ONCE)),
            running: Mutex::new(HashMap::new()),
            stop,
        })
    }

    /// At start: run scans left queued, and fail scans a previous process left running.
    pub async fn resume_queued(self: &Arc<Self>) {
        let repo = self.state.store.topology_scans();
        let now = self.state.clock.now();
        if let Ok(running) = repo.with_status(TopologyStatus::Running).await {
            for s in running {
                let _ = repo
                    .finish(
                        s.id,
                        now,
                        TopologyStatus::Failed,
                        Some("interrupted by a restart; start the scan again"),
                        None,
                    )
                    .await;
            }
        }
        match repo.with_status(TopologyStatus::Queued).await {
            Ok(queued) => {
                for s in queued {
                    self.spawn(s.id);
                }
            }
            Err(e) => tracing::warn!(error = %e, "cannot read queued topology scans"),
        }
    }

    fn spawn(self: &Arc<Self>, id: TopologyScanId) {
        let me = self.clone();
        let mut running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        if running.contains_key(&id) {
            return;
        }
        let handle = tokio::spawn(async move {
            let permit = me.scans.clone().acquire_owned().await;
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

    async fn run(&self, id: TopologyScanId) {
        let repo = self.state.store.topology_scans();
        let scan = match repo.get(id).await {
            Ok(s) if s.status == TopologyStatus::Queued => s,
            Ok(_) => return,
            Err(e) => {
                tracing::warn!(scan = %id, error = %e, "cannot read a topology scan");
                return;
            }
        };
        let outcome = tokio::time::timeout(SCAN_BUDGET, self.scan(&scan))
            .await
            .unwrap_or_else(|_| Err("the scan took longer than 15 minutes".into()));
        let now = self.state.clock.now();
        let end = match &outcome {
            Ok(result) => {
                let value = serde_json::to_value(result).unwrap_or_default();
                repo.finish(id, now, TopologyStatus::Finished, None, Some(&value))
                    .await
            }
            Err(e) => {
                repo.finish(id, now, TopologyStatus::Failed, Some(e), None)
                    .await
            }
        };
        match end {
            Ok(()) | Err(probeward_store::Error::Conflict(_)) => {}
            Err(e) => tracing::warn!(scan = %id, error = %e, "cannot finish a topology scan"),
        }
    }

    async fn scan(&self, scan: &TopologyScan) -> Result<StoredResult, String> {
        let repo = self.state.store.topology_scans();
        let tree = self
            .state
            .store
            .tree()
            .load()
            .await
            .map_err(|e| format!("cannot read the configuration: {e}"))?;
        let scope = Scope {
            probe: scan.probe_id,
            group: scan.group_id,
        };
        let Plan {
            devices,
            targets,
            mut not_read,
        } = topology::plan(&tree, scope, self.state.clock.now());
        repo.start(scan.id, self.state.clock.now(), targets.len() as i32)
            .await
            .map_err(|e| format!("cannot start the scan: {e}"))?;

        let mut tables: BTreeMap<DeviceId, Collected> = BTreeMap::new();
        let mut notes = Vec::new();
        let names: HashMap<DeviceId, String> =
            devices.iter().map(|d| (d.id, d.name.clone())).collect();
        let mut done = 0i32;
        let mut reads = futures::stream::iter(targets.into_iter().map(|t| self.read_one(t)))
            .buffer_unordered(DEVICES_AT_ONCE);
        while let Some((target, outcome)) = reads.next().await {
            done += 1;
            let _ = repo.progress(scan.id, done).await;
            let name = names.get(&target.device).cloned().unwrap_or_default();
            match outcome {
                Ok(c) => {
                    for t in &c.tables {
                        match &t.state {
                            TableState::Capped { rows } => notes.push(format!(
                                "{name}: {} was cut at {rows} rows, so some devices may be missing from it.",
                                t.table
                            )),
                            TableState::Failed { message } => notes.push(format!(
                                "{name}: {} could not be read ({message}).",
                                t.table
                            )),
                            _ => {}
                        }
                    }
                    if !c.has_topology_data() {
                        notes.push(format!(
                            "{name} answered SNMP but offers no neighbour, forwarding or address tables."
                        ));
                    }
                    tables.insert(target.device, c);
                }
                Err(reason) => not_read.push(NotRead {
                    device_id: target.device.0,
                    device_name: name,
                    address: target.address.to_string(),
                    reason,
                }),
            }
        }
        drop(reads);

        not_read.sort_by(|a, b| (&a.device_name, a.device_id).cmp(&(&b.device_name, b.device_id)));
        notes.sort();
        let read: BTreeSet<DeviceId> = tables.keys().copied().collect();
        // Inference is cheap but not free on a big estate; keep it off the reactor.
        let root = scan.root_device_id;
        let scoped = devices.clone();
        let inference = tokio::task::spawn_blocking(move || infer(&scoped, &tables, root))
            .await
            .map_err(|e| format!("the inference failed: {e}"))?;
        Ok(topology::assemble(
            &devices, &read, &inference, not_read, notes,
        ))
    }

    /// Read one device. The error is a sentence for the operator and never carries the
    /// credential or the agent's own text.
    async fn read_one(&self, t: Target) -> (Target, Result<Collected, String>) {
        let result = self.read(&t).await;
        (t, result)
    }

    async fn read(&self, t: &Target) -> Result<Collected, String> {
        let now = self.state.now();
        let credential: Credential = match crate::extstore::credential(
            &self.state.vault,
            &self.state.secrets,
            t.credential,
            now,
        )
        .await
        {
            Ok(c) => c,
            Err(crate::extstore::CredentialError::Store(probeward_store::Error::NotFound {
                ..
            })) => {
                return Err("its SNMP credential no longer exists".into());
            }
            Err(crate::extstore::CredentialError::Unavailable(_)) => {
                return Err("its SNMP credential cannot be read from its external store".into());
            }
            Err(_) => return Err("the credential vault could not be read".into()),
        };
        let addr = SocketAddr::new(t.address, t.port);
        let work = async {
            let session = self
                .clients
                .snmp
                .open(addr, &credential, REQUEST_BUDGET)
                .await?;
            collect(session.as_ref()).await
        };
        match tokio::time::timeout(DEVICE_BUDGET, work).await {
            Ok(Ok(c)) => Ok(c),
            Ok(Err(e)) => Err(describe(&e)),
            Err(_) => Err("reading its tables took too long".into()),
        }
    }
}

fn describe(e: &ProtoError) -> String {
    match e.kind {
        FailureKind::Timeout => {
            "no SNMP answer; check the address, the credential and that SNMP is allowed from this server"
        }
        FailureKind::Unreachable => "it could not be reached over SNMP",
        FailureKind::AuthFailed => "the SNMP credential was refused",
        FailureKind::Config => "the SNMP credential cannot be used for SNMP",
        FailureKind::Protocol => "its SNMP answer could not be read",
        FailureKind::Internal => "the SNMP read failed inside Probeward",
        FailureKind::CredentialUnavailable => {
            "the SNMP credential could not be read from its external store"
        }
    }
    .into()
}

#[async_trait]
impl TopologyRunner for Arc<TopologyScanner> {
    async fn scan_queued(&self, scan: TopologyScanId) -> Result<(), ControlError> {
        if *self.stop.borrow() {
            return Err(ControlError::Unavailable(
                "the monitoring runtime is shutting down".into(),
            ));
        }
        self.spawn(scan);
        Ok(())
    }
}
