//! `docs/export-import.schema.json` describes the files, and real exports satisfy it.

use crate::common::{App, R};
use crate::config_files::{export_all, rich};
use probeward_server::configfiles::doc::Layout;
use probeward_server::configfiles::export::{SETTINGS_FIELDS, Treatment};
use probeward_server::configfiles::yaml;
use serde_json::{Value, json};

fn schema() -> Value {
    let path = format!(
        "{}/../../docs/export-import.schema.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).expect("schema file")).expect("json")
}

fn validator(schema: &Value, def: &str) -> jsonschema::Validator {
    let doc = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": format!("#/$defs/{def}"),
        "$defs": schema["$defs"],
    });
    jsonschema::validator_for(&doc).expect("schema compiles")
}

fn value_of(text: &str) -> Value {
    yaml::parse(text, &yaml::YamlLimits::default())
        .expect("yaml")
        .value
}

fn check(v: &jsonschema::Validator, what: &str, instance: &Value) {
    let errors: Vec<String> = v
        .iter_errors(instance)
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .take(5)
        .collect();
    assert!(errors.is_empty(), "{what}: {errors:?}");
}

#[tokio::test]
async fn real_exports_satisfy_the_schema() -> R {
    let schema = schema();
    assert!(jsonschema::meta::is_valid(&schema));
    let app = App::new().await;
    rich(&app).await;
    let root = validator(&schema, "root");
    let single = export_all(&app, Layout::Single).await;
    check(&root, "single file", &value_of(&single["probeward.yaml"]));
    let dir = export_all(&app, Layout::Directory).await;
    assert!(dir.len() > 10);
    for (path, text) in &dir {
        let def = if path == "probeward.yaml" {
            "root"
        } else if path.ends_with("/site.yaml") {
            "site"
        } else if path.ends_with("/group.yaml") {
            "group"
        } else {
            "device"
        };
        check(&validator(&schema, def), path, &value_of(text));
    }
    Ok(())
}

#[test]
fn the_schema_rejects_what_the_importer_rejects() {
    let schema = schema();
    let root = validator(&schema, "root");
    let ok = json!({"format": "probeward-config", "format_version": 1, "layout": "single", "scope": {"kind": "tree"}});
    assert!(root.is_valid(&ok));
    for (what, bad) in [
        (
            "an unknown field",
            json!({"format": "probeward-config", "format_version": 1, "layout": "single", "scope": {"kind": "tree"}, "x": 1}),
        ),
        (
            "a future version",
            json!({"format": "probeward-config", "format_version": 2, "layout": "single", "scope": {"kind": "tree"}}),
        ),
        (
            "a bad layout",
            json!({"format": "probeward-config", "format_version": 1, "layout": "zip", "scope": {"kind": "tree"}}),
        ),
        (
            "an unknown setting",
            json!({"format": "probeward-config", "format_version": 1, "layout": "single", "scope": {"kind": "tree"},
            "sites": [{"name": "a", "settings": {"colour": "red"}}]}),
        ),
        (
            "a pause",
            json!({"format": "probeward-config", "format_version": 1, "layout": "single", "scope": {"kind": "tree"},
            "sites": [{"name": "a", "settings": {"pause": {}}}]}),
        ),
        (
            "a one-off window",
            json!({"format": "probeward-config", "format_version": 1, "layout": "single", "scope": {"kind": "tree"},
            "sites": [{"name": "a", "maintenance_windows": [{"name": "w", "reason": "r", "timing": {"type": "once", "start": "a", "end": "b"}}]}]}),
        ),
        (
            "an out-of-range interval",
            json!({"format": "probeward-config", "format_version": 1, "layout": "single", "scope": {"kind": "tree"},
            "sites": [{"name": "a", "settings": {"interval_secs": 0}}]}),
        ),
    ] {
        assert!(!root.is_valid(&bad), "{what} was accepted");
    }
}

#[test]
fn the_schema_lists_exactly_the_settings_the_model_exports() {
    let schema = schema();
    let mut in_schema: Vec<String> = schema["$defs"]["settings"]["properties"]
        .as_object()
        .expect("properties")
        .keys()
        .cloned()
        .collect();
    in_schema.sort();
    let mut exported: Vec<String> = SETTINGS_FIELDS
        .iter()
        .filter(|(_, t)| !matches!(t, Treatment::NotConfiguration(_)))
        .map(|(n, _)| (*n).to_owned())
        .collect();
    exported.sort();
    assert_eq!(in_schema, exported, "update docs/export-import.schema.json");
}

#[test]
fn the_schema_describes_channel_anomaly_as_the_importer_reads_it() {
    let schema = schema();
    let root = validator(&schema, "root");
    let with = |anomaly: Value| {
        json!({"format": "probeward-config", "format_version": 1, "layout": "single", "scope": {"kind": "tree"},
        "sites": [{"name": "a", "devices": [{"name": "d", "address": "192.0.2.1",
            "sensors": [{"name": "s", "kind": "snmp_interface", "channel_anomaly": {"in_bps": anomaly}}]}]}]})
    };
    assert!(root.is_valid(&with(json!({}))), "all fields have defaults");
    assert!(root.is_valid(&with(json!({
        "direction": "both", "sensitivity": "high", "min_deviation": 1000000, "persist_n": 3, "persist_m": 5
    }))));
    for (what, bad) in [
        (
            "an unknown field",
            json!({"direction": "both", "colour": 1}),
        ),
        ("an unknown direction", json!({"direction": "sideways"})),
        ("a negative deviation", json!({"min_deviation": -1})),
        ("a zero persist_n", json!({"persist_n": 0})),
        ("a persist_m over 20", json!({"persist_m": 21})),
    ] {
        assert!(!root.is_valid(&with(bad)), "{what} was accepted");
    }
}
