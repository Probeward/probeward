//! The sensor catalogue seam.
//!
//! The API needs to know, for each sensor kind, its display name, what failure means, the
//! suggested interval, a parameter schema, its channels with units, default limits and value
//! maps, and which credential it needs. That knowledge belongs to the sensors crate: its
//! [`Registry`] validates parameters and owns the parameter types, and its YAML [`Templates`]
//! carry the descriptions and channels. The server sees it only through [`SensorCatalog`], and
//! [`SensorsCatalog`] is the adapter over the two.
//!
//! Validation is strict: unknown parameters are refused, so a typo is an error rather than a
//! setting that silently does nothing.

use crate::dto::{AnomalySettingsDto, LimitsDto};
use crate::error::FieldError;
use probeward_model::{AnomalySettings, ChannelDescriptor, ChannelKey, Health, Limits};
use probeward_sensors::registry::CredentialRequirement as SensorCredential;
use probeward_sensors::templates::{Templates, ValueMapEntry};
use probeward_sensors::{ParamError, Registry};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;
use utoipa::ToSchema;

/// Which credential a sensor kind uses and where it comes from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
pub struct CredentialRequirement {
    /// Where the credential is taken from: an inherited node setting (`snmp_credential`,
    /// `ssh_credential`, `secret_credential`, `windows_credential`, `radius_credential`,
    /// `vsphere_credential`, `login_credential`, `tls_client_credential`, `aws_credential`,
    /// `kubernetes_credential`).
    pub source: String,
    /// Acceptable credential kinds, e.g. `snmp_v2c`, `snmp_v3`.
    pub kinds: Vec<String>,
    /// False when the sensor works without one.
    pub required: bool,
}

/// One labelled value of a channel that reports a state as a number.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
pub struct ValueLabel {
    pub value: i64,
    pub label: String,
    /// `up`, `warning` or `down` when the value stands for a health.
    #[schema(value_type = Option<String>)]
    pub health: Option<String>,
}

/// One channel of a sensor kind.
#[derive(Clone, Debug, PartialEq, Serialize, ToSchema)]
pub struct ChannelMeta {
    /// Stable channel key; history is keyed by it.
    pub key: String,
    pub name: String,
    /// Unit as shown, e.g. `ms`, `%`, `bit/s`, `days`. Empty for a plain number.
    pub unit: String,
    /// Default limits from the template. `null` means the channel never affects health.
    pub default_limits: Option<LimitsDto>,
    /// Default anomaly detection of the kind. `null` means off.
    pub default_anomaly: Option<AnomalySettingsDto>,
    /// Labels for channels whose numbers stand for states (e.g. interface status).
    pub value_map: Vec<ValueLabel>,
    /// Reported only when the sensor's parameters ask for it.
    pub optional: bool,
}

/// Everything the UI and the API know about one sensor kind.
#[derive(Clone, Debug, PartialEq, Serialize, ToSchema)]
pub struct SensorKindInfo {
    #[schema(example = "ping")]
    pub kind: String,
    pub display_name: String,
    pub description: String,
    /// What it means when this sensor fails or goes Down.
    pub failure_means: String,
    pub suggested_interval_secs: u32,
    /// True for checks that tell whether the device is reachable at all; such a sensor is the
    /// natural master check of its device.
    pub reachability: bool,
    /// JSON Schema of the `params` object.
    #[schema(value_type = HashMap<String, serde_json::Value>)]
    pub params_schema: Value,
    pub channels: Vec<ChannelMeta>,
    /// The channel that is above zero when the sensor finds the monitored system has just
    /// restarted. A restart starts the device's settling time.
    pub restart_channel: Option<String>,
    pub credential: Option<CredentialRequirement>,
    /// True for sensors that run programs on the probe host, or send a query of the
    /// administrator's own to a target: only administrators may attach or change them.
    pub admin_only: bool,
}

impl SensorKindInfo {
    /// Default limits keyed by channel, for building the engine configuration.
    pub fn default_limits(&self) -> BTreeMap<ChannelKey, Limits> {
        self.channels
            .iter()
            .filter_map(|c| {
                c.default_limits
                    .as_ref()
                    .map(|l| (ChannelKey::new(c.key.clone()), Limits::from(l)))
            })
            .collect()
    }

    /// Default anomaly settings keyed by channel; channels that are off are left out.
    pub fn default_anomaly(&self) -> BTreeMap<ChannelKey, AnomalySettings> {
        self.channels
            .iter()
            .filter_map(|c| {
                c.default_anomaly
                    .as_ref()
                    .map(|a| (ChannelKey::new(c.key.clone()), AnomalySettings::from(a)))
            })
            .collect()
    }

    pub fn channel(&self, key: &str) -> Option<&ChannelMeta> {
        self.channels.iter().find(|c| c.key == key)
    }
}

/// What the server needs from the sensors crate. Keep it small.
pub trait SensorCatalog: Send + Sync + 'static {
    /// Every kind, in display order.
    fn kinds(&self) -> Vec<SensorKindInfo>;

    /// One kind, or `None` if it does not exist.
    fn kind(&self, kind: &str) -> Option<SensorKindInfo>;

    /// Check a sensor's parameters. Field names in errors are prefixed with `params.`.
    /// Unknown kinds are reported by the caller, not here.
    fn validate_params(&self, kind: &str, params: &Value) -> Result<(), Vec<FieldError>>;

    /// Names and units a sensor's parameters declare for its channels (a Prometheus selector's
    /// `name` and `unit`, a custom OID's unit). Empty for kinds that declare none.
    fn declared_channels(&self, kind: &str, params: &Value) -> Vec<ChannelDescriptor>;

    /// The kinds whose parameters can declare channels, so callers read the parameters of
    /// those sensors only.
    fn kinds_declaring_channels(&self) -> Vec<String>;
}

/// A channel's display name and unit as the API reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
pub struct ChannelName {
    /// Stable channel key; history is keyed by it.
    pub key: String,
    pub name: String,
    /// Unit as shown, e.g. `ms`, `%`, `B`. Empty for a plain number.
    pub unit: String,
    /// Labels for values of a channel that reports a state, from the template or the sensor's
    /// parameters.
    pub value_map: Vec<ValueLabel>,
}

impl ChannelName {
    /// The label for `value`, when it is a whole number the channel has a label for.
    pub fn label_for(&self, value: f64) -> Option<&ValueLabel> {
        (value.fract() == 0.0 && value.abs() < 9e15)
            .then(|| self.value_map.iter().find(|l| l.value == value as i64))
            .flatten()
    }
}

fn declared_label(l: &probeward_model::ValueLabel) -> ValueLabel {
    ValueLabel {
        value: l.value,
        label: l.label.clone(),
        health: l.health.map(|h| health_name(h).to_owned()),
    }
}

/// Every channel a sensor is known to have, with the best name and unit available for each.
///
/// Where a key is described more than once, the operator's own parameters win over the kind's
/// template, and the template wins over what a poll reported: the template is curated and the
/// parameters are explicit, while a poll's text comes from the monitored side. Channels the
/// template lists come first, in its order, then the ones the parameters declare, then the
/// ones a poll reported.
pub fn resolve_channel_names(
    kind: Option<&SensorKindInfo>,
    declared: &[ChannelDescriptor],
    reported: &[ChannelDescriptor],
) -> Vec<ChannelName> {
    let mut out: Vec<ChannelName> = kind
        .into_iter()
        .flat_map(|k| k.channels.iter())
        .map(|c| ChannelName {
            key: c.key.clone(),
            name: c.name.clone(),
            unit: c.unit.clone(),
            value_map: c.value_map.clone(),
        })
        .collect();
    for d in declared {
        let mut n = ChannelName {
            key: d.key.0.clone(),
            name: d.name.clone(),
            unit: d.unit.clone(),
            value_map: d.labels.iter().map(declared_label).collect(),
        };
        match out.iter_mut().find(|c| c.key == n.key) {
            Some(c) => {
                // Declared labels replace the template's; none declared leaves them be.
                if n.value_map.is_empty() {
                    n.value_map = std::mem::take(&mut c.value_map);
                }
                *c = n;
            }
            None => out.push(n),
        }
    }
    for d in reported {
        if !out.iter().any(|c| c.key == d.key.0) {
            out.push(ChannelName {
                key: d.key.0.clone(),
                name: d.name.clone(),
                unit: d.unit.clone(),
                value_map: Vec::new(),
            });
        }
    }
    out
}

/// Kinds that answer "is the device there at all"; the first of these on a device is its
/// natural master check after ping.
const REACHABILITY_KINDS: &[&str] = &["ping", "tcp_port"];

/// The catalogue built from the sensors crate's registry and embedded templates.
#[derive(Clone)]
pub struct SensorsCatalog {
    registry: Arc<Registry>,
    kinds: Arc<Vec<SensorKindInfo>>,
}

impl std::fmt::Debug for SensorsCatalog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SensorsCatalog")
            .field("kinds", &self.kinds.len())
            .finish()
    }
}

fn health_name(h: Health) -> &'static str {
    match h {
        Health::Up => "up",
        Health::Warning => "warning",
        Health::Down => "down",
    }
}

fn value_label(v: &ValueMapEntry) -> ValueLabel {
    ValueLabel {
        value: v.value,
        label: v.label.clone(),
        health: v.health.map(|h| health_name(h).to_owned()),
    }
}

fn credential_of(r: Option<SensorCredential>) -> Option<CredentialRequirement> {
    match r? {
        SensorCredential::None => None,
        SensorCredential::Snmp => Some(CredentialRequirement {
            source: "snmp_credential".into(),
            kinds: vec!["snmp_v2c".into(), "snmp_v3".into()],
            required: true,
        }),
        SensorCredential::OptionalSnmp => Some(CredentialRequirement {
            source: "snmp_credential".into(),
            kinds: vec!["snmp_v2c".into(), "snmp_v3".into()],
            required: false,
        }),
        SensorCredential::Ssh => Some(CredentialRequirement {
            source: "ssh_credential".into(),
            kinds: vec!["ssh_password".into(), "ssh_key".into()],
            required: true,
        }),
        SensorCredential::Windows => Some(CredentialRequirement {
            source: "windows_credential".into(),
            kinds: vec!["windows".into()],
            required: true,
        }),
        SensorCredential::Radius => Some(CredentialRequirement {
            source: "radius_credential".into(),
            kinds: vec!["radius".into()],
            required: true,
        }),
        SensorCredential::Vsphere => Some(CredentialRequirement {
            source: "vsphere_credential".into(),
            kinds: vec!["vsphere".into()],
            required: true,
        }),
        SensorCredential::OptionalTlsClient => Some(CredentialRequirement {
            source: "tls_client_credential".into(),
            kinds: vec!["tls_client".into()],
            required: false,
        }),
        SensorCredential::Aws => Some(CredentialRequirement {
            source: "aws_credential".into(),
            kinds: vec!["aws".into()],
            required: true,
        }),
        SensorCredential::Kubernetes => Some(CredentialRequirement {
            source: "kubernetes_credential".into(),
            kinds: vec!["kubernetes".into()],
            required: true,
        }),
        SensorCredential::Secret => Some(CredentialRequirement {
            source: "secret_credential".into(),
            kinds: vec!["secret".into()],
            required: true,
        }),
        SensorCredential::OptionalSecret => Some(CredentialRequirement {
            source: "secret_credential".into(),
            kinds: vec!["secret".into()],
            required: false,
        }),
        SensorCredential::Login => Some(CredentialRequirement {
            source: "login_credential".into(),
            kinds: vec!["login".into()],
            required: true,
        }),
        SensorCredential::OptionalLogin => Some(CredentialRequirement {
            source: "login_credential".into(),
            kinds: vec!["login".into()],
            required: false,
        }),
    }
}

impl SensorsCatalog {
    /// Build from the embedded templates. Fails only if the binary was built with a broken
    /// template, which the sensors crate's own tests rule out.
    pub fn new() -> Result<Self, String> {
        let templates =
            Templates::load_embedded().map_err(|e| format!("{}: {}", e.file, e.message))?;
        Ok(Self::from_parts(Arc::new(Registry::new()), &templates))
    }

    pub fn from_parts(registry: Arc<Registry>, templates: &Templates) -> Self {
        let kinds = registry
            .kinds()
            .into_iter()
            .map(|kind| {
                let t = templates.sensor_for_kind(kind);
                SensorKindInfo {
                    kind: kind.to_owned(),
                    display_name: t.map(|t| t.name.clone()).unwrap_or_else(|| kind.to_owned()),
                    description: t
                        .map(|t| t.description.trim().to_owned())
                        .unwrap_or_default(),
                    failure_means: t.map(|t| t.failure.trim().to_owned()).unwrap_or_default(),
                    suggested_interval_secs: t.map(|t| t.suggested_interval_secs).unwrap_or(60),
                    reachability: REACHABILITY_KINDS.contains(&kind),
                    params_schema: registry.params_schema(kind).unwrap_or(Value::Null),
                    channels: t
                        .map(|t| {
                            t.channels
                                .iter()
                                .map(|c| ChannelMeta {
                                    key: c.key.as_str().to_owned(),
                                    name: c.name.clone(),
                                    unit: c.unit.clone(),
                                    default_limits: (!c.limits.is_empty())
                                        .then(|| LimitsDto::from(&c.limits)),
                                    default_anomaly: c
                                        .anomaly
                                        .filter(|a| !a.is_off())
                                        .map(|a| AnomalySettingsDto::from(&a)),
                                    value_map: c.value_map.iter().map(value_label).collect(),
                                    optional: c.optional,
                                })
                                .collect()
                        })
                        .unwrap_or_default(),
                    restart_channel: t
                        .and_then(|t| t.restart_channel.as_ref())
                        .map(|c| c.as_str().to_owned()),
                    credential: credential_of(registry.required_credential(kind)),
                    admin_only: registry.requires_admin(kind),
                }
            })
            .collect();
        SensorsCatalog {
            registry,
            kinds: Arc::new(kinds),
        }
    }

    pub fn registry(&self) -> &Arc<Registry> {
        &self.registry
    }
}

fn field_error(e: ParamError) -> FieldError {
    let field = match e.field.as_deref() {
        Some(f) if !f.is_empty() && f != "." => format!("params.{f}"),
        _ => "params".to_owned(),
    };
    FieldError::new(field, e.message)
}

impl SensorCatalog for SensorsCatalog {
    fn kinds(&self) -> Vec<SensorKindInfo> {
        self.kinds.as_ref().clone()
    }

    fn kind(&self, kind: &str) -> Option<SensorKindInfo> {
        self.kinds.iter().find(|k| k.kind == kind).cloned()
    }

    fn validate_params(&self, kind: &str, params: &Value) -> Result<(), Vec<FieldError>> {
        if !self.registry.contains(kind) {
            return Ok(());
        }
        if !params.is_object() {
            return Err(vec![FieldError::new("params", "must be a JSON object")]);
        }
        self.registry
            .validate(kind, params)
            .map_err(|e| vec![field_error(e)])
    }

    fn declared_channels(&self, kind: &str, params: &Value) -> Vec<ChannelDescriptor> {
        self.registry.declared_channels(kind, params)
    }

    fn kinds_declaring_channels(&self) -> Vec<String> {
        self.registry
            .kinds_declaring_channels()
            .into_iter()
            .map(str::to_owned)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn catalog() -> SensorsCatalog {
        SensorsCatalog::new().unwrap()
    }

    #[test]
    fn every_kind_comes_from_the_registry_with_template_metadata() {
        let c = catalog();
        let names: Vec<String> = c.kinds().into_iter().map(|k| k.kind).collect();
        // The pilot kinds keep their place at the front; later kinds follow.
        assert_eq!(
            names[..10],
            [
                "ping",
                "tcp_port",
                "http_status",
                "tls_cert",
                "snmp_interface",
                "snmp_cpu",
                "snmp_memory",
                "snmp_uptime",
                "ssh_disk",
                "ssh_load",
            ]
        );
        assert!(names.iter().any(|n| n == "http_push"));
        for k in [
            "win_cpu",
            "win_memory",
            "win_disk",
            "win_disk_io",
            "win_net",
            "win_service",
            "win_eventlog",
            "win_uptime",
            "win_update_age",
            "win_services",
            "win_perf",
            "win_wql",
            "win_process",
            "win_file",
            "win_iis",
            "win_sqlserver",
            "win_ad_replication",
            "win_hyperv_host",
            "win_hyperv_vm",
            "win_hyperv_storage",
        ] {
            assert!(names.iter().any(|n| n == k), "{k}");
        }
        for k in c.kinds() {
            // A push sensor's channels are whatever its sender names, and a combined sensor's
            // are the ones its parameters define.
            assert!(
                !k.channels.is_empty() || k.kind == "http_push" || k.kind == "combined",
                "{}",
                k.kind
            );
            assert!(k.suggested_interval_secs > 0, "{}", k.kind);
            assert!(!k.description.is_empty(), "{}", k.kind);
            assert!(!k.failure_means.is_empty(), "{}", k.kind);
            assert!(k.params_schema.is_object(), "{}", k.kind);
        }
        let ping = c.kind("ping").unwrap();
        assert!(ping.reachability);
        assert!(ping.channel("loss_pct").is_some());
        assert_eq!(ping.channel("rtt_avg_ms").unwrap().unit, "ms");
        assert!(ping.credential.is_none());
        let cpu = c.kind("snmp_cpu").unwrap();
        assert_eq!(cpu.credential.unwrap().source, "snmp_credential");
        let win = c.kind("win_service").unwrap().credential.unwrap();
        assert_eq!(
            (win.source.as_str(), win.kinds.as_slice()),
            ("windows_credential", ["windows".to_owned()].as_slice())
        );
        let vm = c.kind("vmware_vm").unwrap().credential.unwrap();
        assert_eq!(
            (vm.source.as_str(), vm.kinds.as_slice()),
            ("vsphere_credential", ["vsphere".to_owned()].as_slice())
        );
        let aws = c.kind("aws_cloudwatch").unwrap().credential.unwrap();
        assert_eq!(
            (aws.source.as_str(), aws.kinds.as_slice()),
            ("aws_credential", ["aws".to_owned()].as_slice())
        );
        let k8s = c.kind("k8s_cluster").unwrap().credential.unwrap();
        assert_eq!(
            (k8s.source.as_str(), k8s.kinds.as_slice()),
            (
                "kubernetes_credential",
                ["kubernetes".to_owned()].as_slice()
            )
        );
        assert_eq!(
            c.kind("ssh_disk").unwrap().credential.unwrap().kinds,
            ["ssh_password", "ssh_key"]
        );
        assert!(c.kind("nope").is_none());
    }

    fn d(key: &str, name: &str, unit: &str) -> ChannelDescriptor {
        ChannelDescriptor::new(key, name, unit)
    }

    #[test]
    fn channel_names_come_from_parameters_then_the_template_then_the_poll() {
        let c = catalog();
        let oid = c.kind("snmp_custom_oid").unwrap();
        let names = resolve_channel_names(
            Some(&oid),
            &[d("value", "Supply voltage", "V")],
            &[d("value", "Reported", "x"), d("extra", "Extra", "s")],
        );
        let got: Vec<(&str, &str, &str)> = names
            .iter()
            .map(|n| (n.key.as_str(), n.name.as_str(), n.unit.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("value", "Supply voltage", "V"),
                ("matches", "Text matches", ""),
                ("extra", "Extra", "s"),
            ]
        );
        // The template beats what a poll reported, so a script cannot rename `run_ms`.
        let script = c.kind("script").unwrap();
        let names =
            resolve_channel_names(Some(&script), &[], &[d("run_ms", "Hijacked", "furlongs")]);
        assert_eq!(names[0].name, "Run time");
        assert_eq!(names[0].unit, "ms");
        // A kind nobody knows still lists what was reported.
        assert_eq!(
            resolve_channel_names(None, &[], &[d("a", "A", "")]).len(),
            1
        );
        assert_eq!(c.kinds_declaring_channels().len(), 15);
    }

    #[test]
    fn declared_value_labels_are_carried_and_replace_the_templates_only_when_given() {
        let c = catalog();
        let oid = c.kind("snmp_custom_oid").unwrap();
        let labels = [probeward_model::ValueLabel {
            value: 1,
            label: "Running".into(),
            health: Some(Health::Up),
        }];
        let declared = [d("value", "State", "").with_labels(labels)];
        let names = resolve_channel_names(Some(&oid), &declared, &[]);
        let value = &names[0];
        assert_eq!(value.value_map.len(), 1);
        assert_eq!(value.value_map[0].health.as_deref(), Some("up"));
        assert_eq!(value.label_for(1.0).unwrap().label, "Running");
        assert!(value.label_for(2.0).is_none() && value.label_for(1.5).is_none());
        // The template's own labels (`matches`) survive a declaration that gives none.
        let names = resolve_channel_names(Some(&oid), &[d("matches", "Same text", "")], &[]);
        let m = names.iter().find(|n| n.key == "matches").unwrap();
        assert_eq!(m.name, "Same text");
        assert_eq!(m.label_for(0.0).unwrap().label, "Does not match");
    }

    #[test]
    fn value_maps_and_default_limits_are_carried_over() {
        let c = catalog();
        let with_map = c
            .kinds()
            .into_iter()
            .flat_map(|k| k.channels)
            .any(|ch| !ch.value_map.is_empty());
        assert!(with_map, "some template channel has a value map");
        let ping = c.kind("ping").unwrap();
        assert!(!ping.default_limits().is_empty());
    }

    #[test]
    fn interface_traffic_is_watched_by_default_and_nothing_else_is() {
        let c = catalog();
        let iface = c.kind("snmp_interface").unwrap().default_anomaly();
        assert_eq!(
            iface.keys().map(|k| k.as_str()).collect::<Vec<_>>(),
            ["in_bps", "out_bps"]
        );
        for a in iface.values() {
            assert_eq!(a.direction, probeward_model::AnomalyDirection::Both);
            assert_eq!(a.sensitivity, probeward_model::Sensitivity::Medium);
            assert_eq!(a.min_deviation, 1_000_000.0);
            assert_eq!((a.persist_n, a.persist_m), (3, 5));
        }
        let others = c
            .kinds()
            .into_iter()
            .filter(|k| k.kind != "snmp_interface")
            .all(|k| k.default_anomaly().is_empty());
        assert!(others);
    }

    #[test]
    fn params_are_validated_strictly_with_field_names() {
        let c = catalog();
        assert!(c.validate_params("tcp_port", &json!({"port": 22})).is_ok());
        let e = c.validate_params("tcp_port", &json!({})).unwrap_err();
        assert_eq!(e[0].field, "params.port", "{e:?}");
        let e = c
            .validate_params("tcp_port", &json!({"port": 70000}))
            .unwrap_err();
        assert_eq!(e[0].field, "params.port", "{e:?}");
        let e = c
            .validate_params("ping", &json!({"anything": 1}))
            .unwrap_err();
        assert_eq!(e[0].field, "params.anything", "{e:?}");
        assert!(c.validate_params("ping", &json!([])).is_err());
        assert!(c.validate_params("ping", &json!({})).is_ok());
        let e = c
            .validate_params("http_status", &json!({"path": "no-slash"}))
            .unwrap_err();
        assert_eq!(e[0].field, "params.path", "{e:?}");
        // Unknown kinds are the caller's business.
        assert!(c.validate_params("nope", &json!({"x": 1})).is_ok());
    }
}
