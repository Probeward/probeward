//! Export, import into an empty installation, export again: the files are identical. And an
//! import of an installation's own export into itself is an empty plan.

use crate::common::{App, R};
use crate::config_files::{apply_of, export_all, plan_of, provide_credentials, rich};
use probeward_server::configfiles::doc::Layout;
use probeward_server::configfiles::import::Options;
use probeward_server::configfiles::layout::FileSet;
use probeward_server::configfiles::service::ApplyResult;

pub fn show_diff(a: &FileSet, b: &FileSet) -> String {
    let mut out = String::new();
    for k in a.keys().chain(b.keys()) {
        match (a.get(k), b.get(k)) {
            (Some(x), Some(y)) if x != y => {
                let lines: Vec<(usize, &str, &str)> = x
                    .lines()
                    .zip(y.lines())
                    .enumerate()
                    .filter(|(_, (l, r))| l != r)
                    .map(|(i, (l, r))| (i + 1, l, r))
                    .take(5)
                    .collect();
                out.push_str(&format!("{k} differs: {lines:?}\n"));
            }
            (Some(_), None) => out.push_str(&format!("{k} only in the first\n")),
            (None, Some(_)) => out.push_str(&format!("{k} only in the second\n")),
            _ => {}
        }
    }
    out
}

async fn round_trip(layout: Layout) -> R {
    let a = App::new().await;
    rich(&a).await;
    let first = export_all(&a, layout).await;
    // Exporting twice gives the same bytes.
    assert_eq!(first, export_all(&a, layout).await);

    let b = App::new().await;
    provide_credentials(&b, &first).await;
    let opts = Options::default();
    let plan = plan_of(&b, &first, &opts).await;
    assert!(plan.applicable, "{:#?}", plan.blocked);
    assert!(!plan.items.is_empty());
    match apply_of(&b, &first, &opts, &plan.plan_id).await {
        ApplyResult::Applied(..) => {}
        other => panic!("not applied: {other:#?}"),
    }
    let second = export_all(&b, layout).await;
    assert!(
        first == second,
        "exports differ:\n{}",
        show_diff(&first, &second)
    );

    // Importing the export of an installation into itself changes nothing.
    let again = plan_of(&b, &second, &opts).await;
    assert!(again.items.is_empty(), "{:#?}", again.items);
    let same = plan_of(&a, &first, &opts).await;
    assert!(same.items.is_empty(), "{:#?}", same.items);
    Ok(())
}

#[tokio::test]
async fn round_trip_single_file() -> R {
    round_trip(Layout::Single).await
}

#[tokio::test]
async fn round_trip_directory() -> R {
    round_trip(Layout::Directory).await
}
