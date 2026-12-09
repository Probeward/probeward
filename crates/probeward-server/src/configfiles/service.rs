//! The asynchronous side of export and import: loading the installation, calling the pure
//! computation, and writing in one transaction. The HTTP routes and `probeward admin` both go
//! through here, so they behave alike.

use super::doc::{Layout, Root};
use super::export::{self, CredentialInfo, ExportData, Target, credential_details};
use super::import::{self, AuditContext, Computed, Importer, Input, Options};
use super::layout::{FileSet, InputLimits, Problem, read_files, write_files};
use super::plan::Plan;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use probeward_model::CredentialId;
use probeward_store::vault::Stored;
use probeward_store::{ApplyStats, Destination, Tree};
use std::collections::BTreeSet;

pub struct World {
    pub tree: Tree,
    pub destinations: Vec<Destination>,
    pub credentials: Vec<CredentialInfo>,
    pub playbooks: Vec<(probeward_model::PlaybookId, String)>,
}

/// The installation as the import compares against it. The tree is read first and in one
/// snapshot; if anything changes after that, the revision no longer matches and an apply is
/// refused.
pub async fn load_world(state: &AppState) -> ApiResult<World> {
    let tree = state.store.tree().load().await?;
    let destinations = state.store.destinations().list().await?;
    let credentials = state
        .vault
        .list()
        .await?
        .into_iter()
        .map(|m| CredentialInfo {
            id: m.id,
            name: m.name,
            kind: m.kind,
            details: serde_json::Map::new(),
        })
        .collect();
    let playbooks = state.store.playbooks().names().await?;
    Ok(World {
        tree,
        destinations,
        credentials,
        playbooks,
    })
}

/// Build the document for `target` with the non-secret settings of the credentials it uses.
pub async fn export_root(state: &AppState, target: Target, layout: Layout) -> ApiResult<Root> {
    let mut world = load_world(state).await?;
    let first = export::build(
        &ExportData {
            tree: &world.tree,
            destinations: &world.destinations,
            credentials: &world.credentials,
            playbooks: &world.playbooks,
        },
        target,
        layout,
    )
    .map_err(|e| ApiError::unprocessable("export_failed", e.to_string()))?;
    let used: BTreeSet<CredentialId> = first.credentials_used;
    for info in &mut world.credentials {
        if used.contains(&info.id) {
            // A reference is exported as it is; the store is not read.
            match state.vault.load(info.id).await {
                Ok(Stored::Held(c)) => info.details = credential_details(&c),
                Ok(Stored::Reference(r)) => {
                    info.details = serde_json::Map::new();
                    info.details.insert(
                        crate::configfiles::export::REFERENCE_KEY.to_owned(),
                        r.describe(),
                    );
                }
                Err(e) => return Err(e.into()),
            }
            // Not secret, and part of what the credential is: whoever creates it at the
            // importing end needs them. The import itself never creates or changes credentials.
            if let Some(ranges) = world.tree.credential_ranges.get(&info.id) {
                let ranges: Vec<String> = ranges.iter().map(ToString::to_string).collect();
                info.details.insert(
                    crate::configfiles::export::ALLOWED_RANGES_KEY.to_owned(),
                    serde_json::json!(ranges),
                );
            }
        }
    }
    let second = export::build(
        &ExportData {
            tree: &world.tree,
            destinations: &world.destinations,
            credentials: &world.credentials,
            playbooks: &world.playbooks,
        },
        target,
        layout,
    )
    .map_err(|e| ApiError::unprocessable("export_failed", e.to_string()))?;
    Ok(second.root)
}

pub async fn export_files(state: &AppState, target: Target, layout: Layout) -> ApiResult<FileSet> {
    Ok(write_files(&export_root(state, target, layout).await?))
}

#[derive(Debug)]
pub enum PlanResult {
    Invalid(Vec<Problem>),
    Plan(Box<Plan>),
}

async fn history(
    state: &AppState,
    plan: &mut Plan,
    sensors: &[probeward_model::SensorId],
) -> ApiResult<()> {
    if sensors.is_empty() {
        return Ok(());
    }
    let ids: Vec<uuid::Uuid> = sensors.iter().map(|s| s.0).collect();
    plan.history_loss.scans =
        sqlx::query_scalar("SELECT count(*) FROM scans WHERE sensor_id = ANY($1)")
            .bind(&ids)
            .fetch_one(state.store.pool())
            .await?;
    plan.history_loss.incidents =
        sqlx::query_scalar("SELECT count(*) FROM incidents WHERE sensor_id = ANY($1)")
            .bind(&ids)
            .fetch_one(state.store.pool())
            .await?;
    Ok(())
}

async fn computed(
    state: &AppState,
    files: &FileSet,
    options: &Options,
    importer: &Importer,
    audit: Option<AuditContext>,
) -> ApiResult<(Computed, World)> {
    let root = match read_files(files, &InputLimits::default()) {
        Ok(r) => r,
        Err(problems) => {
            return Ok((
                Computed::Invalid(problems),
                World {
                    tree: state.store.tree().load().await?,
                    destinations: Vec::new(),
                    credentials: Vec::new(),
                    playbooks: Vec::new(),
                },
            ));
        }
    };
    let world = load_world(state).await?;
    let out = import::compute(&Input {
        root: &root,
        files,
        options,
        importer,
        tree: &world.tree,
        destinations: &world.destinations,
        credentials: &world.credentials,
        playbooks: &world.playbooks,
        catalog: state.catalog.as_ref(),
        now: state.now(),
        audit,
    });
    Ok((out, world))
}

/// What an import would do. Changes nothing.
pub async fn plan(
    state: &AppState,
    files: &FileSet,
    options: &Options,
    importer: &Importer,
) -> ApiResult<PlanResult> {
    use tracing::Instrument;
    let span = crate::otel_span!("config.import.plan");
    plan_inner(state, files, options, importer)
        .instrument(span)
        .await
}

async fn plan_inner(
    state: &AppState,
    files: &FileSet,
    options: &Options,
    importer: &Importer,
) -> ApiResult<PlanResult> {
    match computed(state, files, options, importer, None).await?.0 {
        Computed::Invalid(p) => Ok(PlanResult::Invalid(p)),
        Computed::Ready(mut r) => {
            history(state, &mut r.plan, &r.removed_sensors).await?;
            Ok(PlanResult::Plan(Box::new(r.plan)))
        }
    }
}

#[derive(Debug)]
pub enum ApplyResult {
    Applied(Box<Plan>, ApplyStats),
    Invalid(Vec<Problem>),
    /// The plan the caller saw is not what applying now would do.
    Stale(Box<Plan>),
    /// The plan cannot be applied as it stands.
    Blocked(Box<Plan>),
}

/// Apply exactly the plan named by `plan_id`, or refuse.
pub async fn apply(
    state: &AppState,
    files: &FileSet,
    options: &Options,
    importer: &Importer,
    audit: AuditContext,
    plan_id: &str,
) -> ApiResult<ApplyResult> {
    use tracing::Instrument;
    let span = crate::otel_span!(
        "config.import.apply",
        probeward.import.result = tracing::field::Empty,
        otel.error = tracing::field::Empty,
    );
    let result = apply_inner(state, files, options, importer, audit, plan_id)
        .instrument(span.clone())
        .await;
    match &result {
        Ok(ApplyResult::Applied(..)) => span.record("probeward.import.result", "applied"),
        Ok(ApplyResult::Invalid(_)) => span.record("probeward.import.result", "invalid"),
        Ok(ApplyResult::Stale(_)) => span.record("probeward.import.result", "stale"),
        Ok(ApplyResult::Blocked(_)) => span.record("probeward.import.result", "blocked"),
        Err(_) => span.record("otel.error", "apply failed"),
    };
    result
}

async fn apply_inner(
    state: &AppState,
    files: &FileSet,
    options: &Options,
    importer: &Importer,
    audit: AuditContext,
    plan_id: &str,
) -> ApiResult<ApplyResult> {
    let (out, _) = computed(state, files, options, importer, Some(audit)).await?;
    let mut ready = match out {
        Computed::Invalid(p) => return Ok(ApplyResult::Invalid(p)),
        Computed::Ready(r) => r,
    };
    history(state, &mut ready.plan, &ready.removed_sensors).await?;
    if ready.plan.plan_id != plan_id {
        return Ok(ApplyResult::Stale(Box::new(ready.plan)));
    }
    if !ready.plan.applicable {
        return Ok(ApplyResult::Blocked(Box::new(ready.plan)));
    }
    if ready.plan.is_empty() {
        return Ok(ApplyResult::Applied(
            Box::new(ready.plan),
            ApplyStats::default(),
        ));
    }
    let _change = crate::api::access_change(state).await;
    match state.store.config_apply().apply(&ready.changes).await {
        Ok(stats) => {
            crate::api::publish_tree_changed(state).await;
            Ok(ApplyResult::Applied(Box::new(ready.plan), stats))
        }
        Err(probeward_store::Error::VersionConflict {
            entity: "configuration",
            ..
        }) => {
            // Something changed between the read and the lock; show what applying would do now.
            match plan(state, files, options, importer).await? {
                PlanResult::Plan(p) => Ok(ApplyResult::Stale(p)),
                PlanResult::Invalid(p) => Ok(ApplyResult::Invalid(p)),
            }
        }
        Err(e) => Err(e.into()),
    }
}
