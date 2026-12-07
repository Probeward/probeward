use crate::sensor::{Guarded, Sensor};
use crate::sensors;
use probeward_model::ChannelDescriptor;
use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

/// Which inherited credential a sensor kind needs the server to hand over.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialRequirement {
    None,
    Snmp,
    /// The SNMP credential the sensor uses when one is assigned or inherited (SNMPv3 traps
    /// are read with it); without one it still works for v1 and v2c.
    OptionalSnmp,
    Ssh,
    Windows,
    /// A `radius` credential: the shared secret, and the account and password to try.
    Radius,
    /// A `vsphere` credential: the account that reads an ESXi host or vCenter.
    Vsphere,
    /// A `tls_client` credential (client certificate and key), which a sensor needs unless a
    /// setting of its own turns TLS off.
    OptionalTlsClient,
    /// An `aws` credential: the access key that signs CloudWatch requests.
    Aws,
    /// A `kubernetes` credential: the service account token that reads the API server.
    Kubernetes,
    /// A generic `secret` credential (token, `user:password`) that the sensor needs.
    Secret,
    /// A `secret` credential the sensor uses when one is assigned or inherited.
    OptionalSecret,
    /// A `login` credential (user name and password) that the sensor needs.
    Login,
    /// A `login` credential the sensor uses when one is assigned or inherited: it then signs
    /// in, and without one it only looks at the service.
    OptionalLogin,
}

/// A rejected parameter object. `field` names the offending parameter when it is known, so
/// the UI can mark the right input.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ParamError {
    pub kind: String,
    pub field: Option<String>,
    pub message: String,
}

impl ParamError {
    pub(crate) fn field(field: &str, message: impl Into<String>) -> Self {
        Self {
            kind: String::new(),
            field: Some(field.to_owned()),
            message: message.into(),
        }
    }
    fn with_kind(mut self, kind: &str) -> Self {
        self.kind = kind.to_owned();
        self
    }
}

impl fmt::Display for ParamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid parameters for {}", self.kind)?;
        if let Some(field) = &self.field {
            write!(f, ", field `{field}`")?;
        }
        write!(f, ": {}", self.message)
    }
}

impl std::error::Error for ParamError {}

/// Everything that differs between sensor kinds. One implementation per kind.
pub(crate) trait KindSpec: 'static {
    const KIND: &'static str;
    const CREDENTIAL: CredentialRequirement;
    /// True for kinds only administrators may attach: those that run code on the probe host,
    /// and those that send a query of the administrator's own to a target with a credential
    /// the operator cannot see.
    const ADMIN_ONLY: bool = false;
    type Params: DeserializeOwned + Serialize + JsonSchema + Send + Sync + 'static;

    /// Semantic checks beyond what the types already enforce.
    fn validate(params: &Self::Params) -> Result<(), ParamError>;
    /// A key that is the same for the same monitored thing across rediscovery.
    fn identity(params: &Self::Params) -> String;
    /// True when [`KindSpec::declared_channels`] can return anything, so the server need not
    /// read the parameters of the other kinds to find out.
    const DECLARES_CHANNELS: bool = false;
    /// Names and units the parameters declare for channels the template cannot know (a
    /// selector with a key, a custom OID with a unit). Known before the first poll.
    fn declared_channels(_params: &Self::Params) -> Vec<ChannelDescriptor> {
        Vec::new()
    }
    fn build(params: Self::Params) -> Box<dyn Sensor>;
}

trait KindDyn: Send + Sync {
    fn kind(&self) -> &'static str;
    fn credential(&self) -> CredentialRequirement;
    fn admin_only(&self) -> bool;
    fn validate(&self, params: &Value) -> Result<(), ParamError>;
    fn build(&self, params: &Value) -> Result<Box<dyn Sensor>, ParamError>;
    fn identity(&self, params: &Value) -> Result<String, ParamError>;
    fn declared_channels(&self, params: &Value) -> Result<Vec<ChannelDescriptor>, ParamError>;
    fn declares_channels(&self) -> bool;
    fn schema(&self) -> Value;
}

struct Entry<K: KindSpec>(std::marker::PhantomData<fn() -> K>);

impl<K: KindSpec> Entry<K> {
    fn parse(params: &Value) -> Result<K::Params, ParamError> {
        let empty = Value::Object(serde_json::Map::new());
        let input = if params.is_null() { &empty } else { params };
        let parsed: K::Params = serde_path_to_error::deserialize(input).map_err(|e| {
            let path = e.path().to_string();
            let message = e.inner().to_string();
            let field = if path != "." {
                Some(path)
            } else {
                // serde names missing and unknown fields in backticks.
                message.split('`').nth(1).map(str::to_owned)
            };
            ParamError {
                kind: K::KIND.to_owned(),
                field,
                message,
            }
        })?;
        K::validate(&parsed).map_err(|e| e.with_kind(K::KIND))?;
        Ok(parsed)
    }
}

impl<K: KindSpec> KindDyn for Entry<K> {
    fn kind(&self) -> &'static str {
        K::KIND
    }
    fn credential(&self) -> CredentialRequirement {
        K::CREDENTIAL
    }
    fn admin_only(&self) -> bool {
        K::ADMIN_ONLY
    }
    fn validate(&self, params: &Value) -> Result<(), ParamError> {
        Self::parse(params).map(|_| ())
    }
    fn build(&self, params: &Value) -> Result<Box<dyn Sensor>, ParamError> {
        Ok(Box::new(Guarded(BuiltSensor(K::build(Self::parse(
            params,
        )?)))))
    }
    fn identity(&self, params: &Value) -> Result<String, ParamError> {
        Ok(K::identity(&Self::parse(params)?))
    }
    fn declared_channels(&self, params: &Value) -> Result<Vec<ChannelDescriptor>, ParamError> {
        Ok(K::declared_channels(&Self::parse(params)?))
    }
    fn declares_channels(&self) -> bool {
        K::DECLARES_CHANNELS
    }
    fn schema(&self) -> Value {
        serde_json::to_value(schemars::schema_for!(K::Params)).unwrap_or(Value::Null)
    }
}

/// Lets a `Box<dyn Sensor>` sit inside [`Guarded`].
struct BuiltSensor(Box<dyn Sensor>);

#[async_trait::async_trait]
impl Sensor for BuiltSensor {
    async fn poll(&self, ctx: &crate::PollContext, previous: Option<Value>) -> crate::PollOutput {
        self.0.poll(ctx, previous).await
    }
}

/// The set of sensor kinds that ship in this build.
pub struct Registry {
    kinds: Vec<Box<dyn KindDyn>>,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    pub fn new() -> Self {
        fn e<K: KindSpec>() -> Box<dyn KindDyn> {
            Box::new(Entry::<K>(std::marker::PhantomData))
        }
        Self {
            kinds: vec![
                e::<sensors::ping::Ping>(),
                e::<sensors::tcp_port::TcpPort>(),
                e::<sensors::http_status::HttpStatus>(),
                e::<sensors::tls_cert::TlsCert>(),
                e::<sensors::snmp_interface::SnmpInterface>(),
                e::<sensors::snmp_cpu::SnmpCpu>(),
                e::<sensors::snmp_memory::SnmpMemory>(),
                e::<sensors::snmp_uptime::SnmpUptime>(),
                e::<sensors::ssh_disk::SshDisk>(),
                e::<sensors::ssh_load::SshLoad>(),
                e::<sensors::win_cpu::WinCpu>(),
                e::<sensors::win_memory::WinMemory>(),
                e::<sensors::win_disk::WinDisk>(),
                e::<sensors::win_disk_io::WinDiskIo>(),
                e::<sensors::win_net::WinNet>(),
                e::<sensors::win_service::WinService>(),
                e::<sensors::win_eventlog::WinEventLog>(),
                e::<sensors::win_uptime::WinUptime>(),
                e::<sensors::win_update_age::WinUpdateAge>(),
                e::<sensors::win_process::WinProcess>(),
                e::<sensors::win_file::WinFile>(),
                e::<sensors::script::Script>(),
                e::<sensors::script::NagiosPlugin>(),
                e::<sensors::ssh_script::SshScript>(),
                e::<sensors::docker::DockerContainer>(),
                e::<sensors::k8s_cluster::K8sCluster>(),
                e::<sensors::k8s_node::K8sNode>(),
                e::<sensors::k8s_workload::K8sWorkload>(),
                e::<sensors::k8s_pod::K8sPod>(),
                e::<sensors::k8s_pvc::K8sPvc>(),
                e::<sensors::k8s_cronjob::K8sCronJob>(),
                e::<sensors::prometheus::Prometheus>(),
                e::<sensors::rest_json::RestJson>(),
                e::<sensors::dns::Dns>(),
                e::<sensors::http_content::HttpContent>(),
                e::<sensors::http_transaction::HttpTransaction>(),
                e::<sensors::http_page::HttpPageLoad>(),
                e::<sensors::snmp_disk::SnmpDisk>(),
                e::<sensors::snmp_custom::SnmpCustomOid>(),
                e::<sensors::snmp_custom::SnmpCustomTable>(),
                e::<sensors::snmp_ups::SnmpUps>(),
                e::<sensors::snmp_hardware::SnmpHardware>(),
                e::<sensors::snmp_cisco_qos::SnmpCiscoQos>(),
                e::<sensors::snmp_printer::SnmpPrinter>(),
                e::<sensors::snmp_environment::SnmpEnvironment>(),
                e::<sensors::ssh_linux::SshMemory>(),
                e::<sensors::ssh_linux::SshInodes>(),
                e::<sensors::ssh_linux::SshSystemd>(),
                e::<sensors::ssh_linux::SshProcess>(),
                e::<sensors::proxmox::ProxmoxNode>(),
                e::<sensors::proxmox::ProxmoxGuest>(),
                e::<sensors::proxmox::ProxmoxStorage>(),
                e::<sensors::proxmox_backup::ProxmoxBackup>(),
                e::<sensors::proxmox_cluster::ProxmoxCluster>(),
                e::<sensors::veeam_job::VeeamJob>(),
                e::<sensors::redfish::Redfish>(),
                e::<sensors::http_push::HttpPush>(),
                e::<sensors::win_services::WinServices>(),
                e::<sensors::win_perf::WinPerf>(),
                e::<sensors::win_wql::WinWql>(),
                e::<sensors::derived::Combined>(),
                e::<sensors::derived::BusinessProcess>(),
                e::<sensors::mail::Smtp>(),
                e::<sensors::mail::Imap>(),
                e::<sensors::mail::Pop3>(),
                e::<sensors::mail_roundtrip::MailRoundTrip>(),
                e::<sensors::ftp::Ftp>(),
                e::<sensors::sftp::Sftp>(),
                e::<sensors::ldap::Ldap>(),
                e::<sensors::radius::Radius>(),
                e::<sensors::ntp::Ntp>(),
                e::<sensors::dhcp::Dhcp>(),
                e::<sensors::sip::Sip>(),
                e::<sensors::win_iis::WinIis>(),
                e::<sensors::win_sqlserver::WinSqlServer>(),
                e::<sensors::win_ad_replication::WinAdReplication>(),
                e::<sensors::win_hyperv_host::WinHypervHost>(),
                e::<sensors::win_hyperv_vm::WinHypervVm>(),
                e::<sensors::win_hyperv_storage::WinHypervStorage>(),
                e::<sensors::vmware::VmwareHost>(),
                e::<sensors::vmware::VmwareVm>(),
                e::<sensors::vmware::VmwareDatastore>(),
                e::<sensors::aws_cloudwatch::AwsCloudwatch>(),
                e::<sensors::db_query::PostgresQuery>(),
                e::<sensors::db_query::MySqlQuery>(),
                e::<sensors::db_query::MsSqlQuery>(),
                e::<sensors::tcp_port_range::TcpPortRange>(),
                e::<sensors::traceroute::Traceroute>(),
                e::<sensors::qos::Qos>(),
                e::<sensors::netflow::Netflow>(),
                e::<sensors::sflow::Sflow>(),
                e::<sensors::snmp_trap::SnmpTrap>(),
                e::<sensors::syslog::Syslog>(),
                e::<sensors::modbus::Modbus>(),
                e::<sensors::mqtt::MqttBroker>(),
                e::<sensors::mqtt::MqttTopic>(),
                e::<sensors::opcua::OpcUa>(),
            ],
        }
    }

    fn find(&self, kind: &str) -> Result<&dyn KindDyn, ParamError> {
        self.kinds
            .iter()
            .find(|k| k.kind() == kind)
            .map(|k| k.as_ref())
            .ok_or_else(|| ParamError {
                kind: kind.to_owned(),
                field: None,
                message: format!("unknown sensor kind `{kind}`"),
            })
    }

    pub fn kinds(&self) -> Vec<&'static str> {
        self.kinds.iter().map(|k| k.kind()).collect()
    }

    pub fn contains(&self, kind: &str) -> bool {
        self.find(kind).is_ok()
    }

    /// Check a parameter object. Absent optional fields take their defaults; unknown fields
    /// are rejected so a typo does not silently do nothing.
    pub fn validate(&self, kind: &str, params: &Value) -> Result<(), ParamError> {
        self.find(kind)?.validate(params)
    }

    pub fn build(&self, kind: &str, params: &Value) -> Result<Box<dyn Sensor>, ParamError> {
        self.find(kind)?.build(params)
    }

    /// `None` for an unknown kind.
    pub fn required_credential(&self, kind: &str) -> Option<CredentialRequirement> {
        self.find(kind).ok().map(|k| k.credential())
    }

    /// True when only administrators may attach or change sensors of this kind, because it
    /// runs code on the probe host or sends a query of the administrator's own. `false` for
    /// an unknown kind.
    pub fn requires_admin(&self, kind: &str) -> bool {
        self.find(kind).is_ok_and(|k| k.admin_only())
    }

    /// JSON Schema (draft 2020-12) of the parameter object, for rendering a form.
    pub fn params_schema(&self, kind: &str) -> Option<Value> {
        self.find(kind).ok().map(|k| k.schema())
    }

    /// The stable identity of the thing a sensor monitors, derived from its parameters.
    /// Discovery uses it so a second run proposes no duplicates and rediscovery can diff.
    pub fn identity_key(&self, kind: &str, params: &Value) -> Result<String, ParamError> {
        self.find(kind)?.identity(params)
    }

    /// The kinds whose parameters can declare channel names and units.
    pub fn kinds_declaring_channels(&self) -> Vec<&'static str> {
        self.kinds
            .iter()
            .filter(|k| k.declares_channels())
            .map(|k| k.kind())
            .collect()
    }

    /// The channel names and units a sensor's parameters declare. Empty for a kind that
    /// declares none, for unknown kinds and for parameters that do not validate.
    pub fn declared_channels(&self, kind: &str, params: &Value) -> Vec<ChannelDescriptor> {
        self.find(kind)
            .and_then(|k| k.declared_channels(params))
            .unwrap_or_default()
    }
}
