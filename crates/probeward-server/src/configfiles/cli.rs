//! `probeward admin export` and `probeward admin import`: the same operations as the API, on a
//! directory of files, for use in a repository and in scripts.

use super::doc::Layout;
use super::export::Target;
use super::import::{AuditContext, Importer, Options, Under};
use super::layout::{FileSet, Problem};
use super::plan::{Action, Plan};
use super::service::{self, ApplyResult, PlanResult};
use crate::state::AppState;
use probeward_store::{Actor, NodeRef, Role};
use std::fmt::Write as _;
use std::io::{BufRead, IsTerminal};
use std::path::{Path, PathBuf};

/// Directories and files an export manages. Anything else in the target (a README, `.git`) is
/// left alone, and files of an earlier export that this export no longer writes are removed.
const MANAGED: &[&str] = &["probeward.yaml", "sites", "groups", "devices"];

/// Read every regular file below `dir`, skipping dot files and directories. Symbolic links are
/// refused: an import reads what is in the directory, nothing it points at.
pub fn read_dir(dir: &Path) -> Result<FileSet, String> {
    let mut files = FileSet::new();
    let mut total = 0usize;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let entries =
            std::fs::read_dir(&d).map_err(|e| format!("cannot read {}: {e}", d.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("cannot read {}: {e}", d.display()))?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                continue;
            }
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "{} is a symbolic link; the import does not follow links",
                    path.display()
                ));
            }
            if meta.is_dir() {
                stack.push(path);
                continue;
            }
            let rel = path
                .strip_prefix(dir)
                .map_err(|_| "internal path error".to_owned())?
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let is_yaml = rel.ends_with(".yaml") || rel.ends_with(".yml");
            if !is_yaml {
                continue;
            }
            if meta.len() > 64 * 1024 * 1024 {
                return Err(format!("{} is larger than 64 MiB", path.display()));
            }
            total += usize::try_from(meta.len()).unwrap_or(usize::MAX);
            if total > 256 * 1024 * 1024 {
                return Err("the files add up to more than 256 MiB".into());
            }
            let text = std::fs::read_to_string(&path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            files.insert(rel, text);
        }
    }
    Ok(files)
}

/// Write an export into `dir`, replacing the files an earlier export wrote.
pub fn write_dir(dir: &Path, files: &FileSet) -> Result<(usize, usize), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let mut written = 0;
    for (rel, text) in files {
        let path = dir.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
        let same = std::fs::read_to_string(&path).is_ok_and(|old| old == *text);
        if !same {
            std::fs::write(&path, text)
                .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
            written += 1;
        }
    }
    // Remove what an earlier export left that this one does not write.
    let mut removed = 0;
    for name in MANAGED {
        let root = dir.join(name);
        removed += prune(&root, dir, files)?;
    }
    Ok((written, removed))
}

fn prune(path: &Path, base: &Path, keep: &FileSet) -> Result<usize, String> {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Ok(0);
    };
    if meta.is_dir() {
        let mut n = 0;
        let entries =
            std::fs::read_dir(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        for e in entries.flatten() {
            n += prune(&e.path(), base, keep)?;
        }
        // An emptied directory goes too; one that still holds something stays.
        let _ = std::fs::remove_dir(path);
        return Ok(n);
    }
    let rel: PathBuf = path.strip_prefix(base).unwrap_or(path).to_path_buf();
    let rel = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/");
    let ours = rel.ends_with(".yaml");
    if ours && !keep.contains_key(&rel) {
        std::fs::remove_file(path).map_err(|e| format!("cannot remove {}: {e}", path.display()))?;
        return Ok(1);
    }
    Ok(0)
}

/// What to export, from the command line.
pub fn target(scope: &str, id: Option<uuid::Uuid>) -> Result<Target, String> {
    Ok(match (scope, id) {
        ("tree", None) => Target::Tree,
        ("tree", Some(_)) => return Err("the whole tree has no id".into()),
        (_, None) => return Err("this scope needs --id".into()),
        ("site" | "probe", Some(id)) => Target::Node(NodeRef::Probe(probeward_model::ProbeId(id))),
        ("group", Some(id)) => Target::Node(NodeRef::Group(probeward_model::GroupId(id))),
        ("device", Some(id)) => Target::Node(NodeRef::Device(probeward_model::DeviceId(id))),
        (other, _) => {
            return Err(format!(
                "`{other}` is not a scope; use tree, site, group or device"
            ));
        }
    })
}

pub async fn export(
    state: &AppState,
    dir: &Path,
    scope: &str,
    id: Option<uuid::Uuid>,
    layout: Layout,
) -> Result<String, String> {
    let target = target(scope, id)?;
    let files = service::export_files(state, target, layout)
        .await
        .map_err(|e| e.detail.message)?;
    let (written, removed) = write_dir(dir, &files)?;
    let entry = probeward_store::NewAuditEntry {
        at: chrono::Utc::now(),
        actor: Actor::System,
        action: "config.export".into(),
        object_type: "configuration".into(),
        object_id: id.map(|i| i.to_string()),
        before: None,
        after: Some(
            serde_json::json!({"scope": scope, "files": files.len(), "via": "command line"}),
        ),
        source_ip: None,
    };
    state
        .store
        .audit()
        .append(&entry)
        .await
        .map_err(|e| format!("cannot write the audit record: {e}"))?;
    Ok(format!(
        "{} file(s) in {}: {written} written, {} unchanged, {removed} removed.",
        files.len(),
        dir.display(),
        files.len() - written
    ))
}

// Rendering --------------------------------------------------------------------------------------------

fn show(v: &Option<serde_json::Value>) -> String {
    match v {
        None => "(not set)".into(),
        Some(serde_json::Value::String(s)) => format!("{s:?}"),
        Some(other) => other.to_string(),
    }
}

pub fn render_problems(problems: &[Problem]) -> String {
    let mut out = String::new();
    for p in problems.iter().take(100) {
        let _ = writeln!(out, "  {p}");
    }
    if problems.len() > 100 {
        let _ = writeln!(out, "  ... and {} more", problems.len() - 100);
    }
    out
}

/// The plan as text for a terminal.
pub fn render_plan(plan: &Plan) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Plan {} (against configuration revision {})",
        plan.plan_id, plan.revision
    );
    if plan.options.prune {
        let _ = writeln!(
            out,
            "Prune is on: what the files do not mention below the imported root will be removed."
        );
    }
    if plan.options.clone {
        let _ = writeln!(
            out,
            "Clone is on: everything is created as new; the ids in the files are ignored."
        );
    }
    for item in &plan.items {
        let mark = match item.action {
            Action::Created => "+",
            Action::Changed => "~",
            Action::Moved => ">",
            Action::Renamed => "r",
            Action::Removed => "-",
        };
        let _ = write!(out, "{mark} {:<18} {}", item.kind, item.path.join(" / "));
        if let Some(from) = &item.moved_from {
            let _ = write!(out, "  (moved from {})", from.join(" / "));
        }
        if let Some(old) = &item.renamed_from {
            let _ = write!(out, "  (renamed from {old:?})");
        }
        let _ = writeln!(out);
        for c in &item.changes {
            let _ = writeln!(
                out,
                "      {}: {} -> {}",
                c.field,
                show(&c.old),
                show(&c.new)
            );
        }
    }
    let mut totals = String::new();
    for (kind, c) in &plan.summary {
        if c.created + c.changed + c.moved + c.renamed + c.removed + c.unchanged == 0 {
            continue;
        }
        let _ = write!(
            totals,
            "\n  {kind:<18} {} created, {} changed, {} moved, {} renamed, {} removed, {} unchanged",
            c.created, c.changed, c.moved, c.renamed, c.removed, c.unchanged
        );
    }
    let _ = writeln!(out, "Summary:{totals}");
    if plan.history_loss.sensors > 0 {
        let _ = writeln!(
            out,
            "History that goes with the removed sensors: {} sensor(s), {} scans, {} incidents.",
            plan.history_loss.sensors, plan.history_loss.scans, plan.history_loss.incidents
        );
    }
    for (kind, n) in &plan.left_alone {
        let _ = writeln!(
            out,
            "Not in the files, left as it is: {n} {kind}(s). Use --prune to remove."
        );
    }
    if !plan.requirements.is_empty() {
        let _ = writeln!(out, "Credentials the files name that do not exist here:");
        for r in &plan.requirements {
            let _ = write!(out, "  {}", r.name);
            if let Some(k) = &r.kind {
                let _ = write!(out, " ({k})");
            }
            if !r.details.is_empty() {
                let _ = write!(out, " {}", serde_json::Value::Object(r.details.clone()));
            }
            let _ = writeln!(out, ", used {} time(s)", r.used_by_total);
        }
    }
    for b in &plan.blocked {
        let _ = writeln!(out, "CANNOT APPLY: {}", b.message);
    }
    for n in &plan.notes {
        let _ = writeln!(out, "Note: {n}");
    }
    if plan.items.is_empty() {
        let _ = writeln!(out, "Nothing to change.");
    }
    out
}

pub struct ImportArgs {
    pub dir: PathBuf,
    pub options: Options,
    pub apply: bool,
    pub plan_id: Option<String>,
    pub yes: bool,
    /// The administrator the changes are attributed to.
    pub as_user: Option<String>,
}

pub fn parse_under(s: &str) -> Under {
    match uuid::Uuid::parse_str(s) {
        Ok(id) => Under::Id(id),
        Err(_) => Under::Path(s.split('/').map(|p| p.trim().to_owned()).collect()),
    }
}

/// Plan, and with `apply` apply. Returns the text to print.
pub async fn import(state: &AppState, args: ImportArgs) -> Result<String, String> {
    let files = read_dir(&args.dir)?;
    let mut importer = Importer {
        user: None,
        admin: true,
    };
    let mut actor = Actor::System;
    if args.apply {
        let name = args
            .as_user
            .as_deref()
            .ok_or("--as <administrator> is required to apply, so that the changes are attributed to someone")?;
        let user = state
            .store
            .users()
            .by_username(name)
            .await
            .map_err(|e| format!("cannot read users: {e}"))?
            .ok_or_else(|| format!("there is no user {name:?}"))?;
        if user.disabled || user.role != Some(Role::Admin) {
            return Err(format!("{name} is not an enabled administrator"));
        }
        importer.user = Some(user.id);
        actor = Actor::User {
            id: user.id,
            name: user.username,
        };
    }
    let planned = service::plan(state, &files, &args.options, &importer)
        .await
        .map_err(|e| e.detail.message)?;
    let plan = match planned {
        PlanResult::Invalid(p) => {
            return Err(format!(
                "the files have {} problem(s):\n{}",
                p.len(),
                render_problems(&p)
            ));
        }
        PlanResult::Plan(p) => *p,
    };
    let mut out = render_plan(&plan);
    if !args.apply {
        let _ = writeln!(
            out,
            "Nothing was changed. To apply exactly this plan: --apply --plan-id {} --as <administrator>",
            plan.plan_id
        );
        return Ok(out);
    }
    if let Some(expected) = &args.plan_id {
        if *expected != plan.plan_id {
            return Err(format!(
                "{out}the plan you were shown ({expected}) is not what applying now would do; check the plan above and apply it with --plan-id {}",
                plan.plan_id
            ));
        }
    } else if !args.yes {
        if !std::io::stdin().is_terminal() {
            return Err(format!(
                "{out}refusing to apply without confirmation: pass --plan-id or --yes"
            ));
        }
        eprint!("{out}Apply this plan? [y/N] ");
        let mut line = String::new();
        std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| format!("cannot read the answer: {e}"))?;
        if !matches!(line.trim(), "y" | "Y" | "yes") {
            return Err("not applied".into());
        }
        out.clear();
    }
    let audit = AuditContext {
        actor,
        ip: None,
        import_id: uuid::Uuid::now_v7(),
        via: "command line".into(),
    };
    match service::apply(
        state,
        &files,
        &args.options,
        &importer,
        audit,
        &plan.plan_id,
    )
    .await
    .map_err(|e| e.detail.message)?
    {
        ApplyResult::Applied(p, stats) => {
            if p.is_empty() {
                let _ = writeln!(out, "Nothing to apply.");
            } else {
                let _ = writeln!(
                    out,
                    "Applied. {} scan(s) removed with their sensors.",
                    stats.scans_removed
                );
            }
            Ok(out)
        }
        ApplyResult::Invalid(p) => {
            Err(format!("the files have problems:\n{}", render_problems(&p)))
        }
        ApplyResult::Stale(p) => Err(format!(
            "the configuration changed while applying; plan again:\n{}",
            render_plan(&p)
        )),
        ApplyResult::Blocked(p) => Err(format!("{}the plan cannot be applied.", render_plan(&p))),
    }
}
