//! Protocol clients behind traits. Sensor and discovery logic only ever talks to these traits,
//! so tests script the responses and need no network. The `System*` types are the real
//! implementations.

pub mod db;
pub mod dhcp;
pub mod dns;
pub mod exec;
pub mod flow;
pub mod ftp;
pub mod http;
pub mod icmp;
pub mod kube;
pub mod ldap;
pub mod login;
pub mod mail;
pub mod modbus;
pub mod mqtt;
pub mod ntp;
pub mod opcua;
pub mod pin;
pub mod qos;
pub mod radius;
pub mod receiver;
pub mod remote;
pub mod sftp;
pub mod sigv4;
pub mod sip;
pub mod snmp;
pub mod ssh;
pub mod tcp;
pub mod tls;
pub mod traceroute;
pub mod vsphere;
pub mod web;
pub mod winrm;
pub mod wmi;

use probeward_model::WindowsTransport;
use std::sync::Arc;

/// The set of protocol clients a poll or a discovery run uses.
#[derive(Clone)]
pub struct Clients {
    pub icmp: Arc<dyn icmp::IcmpClient>,
    pub tcp: Arc<dyn tcp::TcpClient>,
    pub http: Arc<dyn http::HttpClient>,
    pub tls: Arc<dyn tls::TlsClient>,
    pub snmp: Arc<dyn snmp::SnmpClient>,
    pub ssh: Arc<dyn ssh::SshClient>,
    pub winrm: Arc<dyn winrm::WinrmClient>,
    pub dns: Arc<dyn dns::DnsClient>,
    /// Database queries: PostgreSQL, MySQL and MariaDB, SQL Server.
    pub db: Arc<dyn db::DbClient>,
    pub exec: Arc<dyn exec::ExecClient>,
    pub web: Arc<dyn web::WebClient>,
    /// The Kubernetes API server. See [`kube`].
    pub kube: Arc<dyn kube::KubeClient>,
    pub mail: Arc<dyn mail::MailClient>,
    pub ftp: Arc<dyn ftp::FtpClient>,
    pub sftp: Arc<dyn sftp::SftpClient>,
    pub ldap: Arc<dyn ldap::LdapClient>,
    pub radius: Arc<dyn radius::RadiusClient>,
    pub ntp: Arc<dyn ntp::NtpClient>,
    pub dhcp: Arc<dyn dhcp::DhcpClient>,
    pub sip: Arc<dyn sip::SipClient>,
    pub traceroute: Arc<dyn traceroute::TracerouteClient>,
    pub qos: Arc<dyn qos::QosClient>,
    /// The trap and syslog receivers of this process: one set, shared by every sensor that
    /// listens. See [`receiver`].
    pub receivers: Arc<dyn receiver::ReceiverClient>,
    /// The NetFlow, IPFIX and sFlow collectors of this process. See [`flow`].
    pub flows: Arc<dyn flow::FlowClient>,
    pub modbus: Arc<dyn modbus::ModbusClient>,
    pub mqtt: Arc<dyn mqtt::MqttClient>,
    pub opcua: Arc<dyn opcua::OpcUaClient>,
    /// WQL over native WMI (COM and DCOM). Only a Windows probe has a working one; elsewhere it
    /// answers every query with a configuration failure that says so. See [`Clients::for_windows`].
    pub wmi: Arc<dyn winrm::WinrmClient>,
}

/// The one collector set of the process, for the same reason.
fn process_flows() -> Arc<dyn flow::FlowClient> {
    static FLOWS: std::sync::OnceLock<flow::SystemFlows> = std::sync::OnceLock::new();
    Arc::new(FLOWS.get_or_init(flow::SystemFlows::from_env).clone())
}

/// The one receiver set of the process: a second one would fight the first for the ports.
fn process_receivers() -> Arc<dyn receiver::ReceiverClient> {
    static RECEIVERS: std::sync::OnceLock<receiver::SystemReceivers> = std::sync::OnceLock::new();
    Arc::new(
        RECEIVERS
            .get_or_init(receiver::SystemReceivers::from_env)
            .clone(),
    )
}

impl Clients {
    /// The real network clients.
    pub fn system() -> Self {
        Self {
            icmp: Arc::new(icmp::SystemIcmp),
            tcp: Arc::new(tcp::SystemTcp),
            http: Arc::new(http::SystemHttp),
            tls: Arc::new(tls::SystemTls),
            snmp: Arc::new(snmp::SystemSnmp),
            ssh: Arc::new(ssh::SystemSsh),
            winrm: Arc::new(winrm::SystemWinrm::default()),
            dns: Arc::new(dns::SystemDns),
            db: Arc::new(db::SystemDb),
            exec: Arc::new(exec::SystemExec::from_env()),
            web: Arc::new(web::SystemWeb),
            kube: Arc::new(kube::SystemKube::default()),
            mail: Arc::new(mail::SystemMail::default()),
            ftp: Arc::new(ftp::SystemFtp::default()),
            sftp: Arc::new(sftp::SystemSftp),
            ldap: Arc::new(ldap::SystemLdap),
            radius: Arc::new(radius::SystemRadius),
            ntp: Arc::new(ntp::SystemNtp),
            dhcp: Arc::new(dhcp::SystemDhcp),
            sip: Arc::new(sip::SystemSip),
            traceroute: Arc::new(traceroute::SystemTraceroute),
            qos: Arc::new(qos::SystemQos),
            receivers: process_receivers(),
            flows: process_flows(),
            modbus: Arc::new(modbus::SystemModbus),
            mqtt: Arc::new(mqtt::SystemMqtt),
            opcua: Arc::new(opcua::SystemOpcUa),
            wmi: Arc::new(wmi::NativeWmi::default()),
        }
    }

    /// The clients a device's Windows sensors use: unchanged for WinRM, and with the native WMI
    /// transport answering in WinRM's place when the device says so. The sensors cannot tell
    /// the difference, which is the point.
    pub fn for_windows(&self, transport: WindowsTransport) -> Clients {
        match transport {
            WindowsTransport::Winrm => self.clone(),
            WindowsTransport::Wmi => Clients {
                winrm: self.wmi.clone(),
                ..self.clone()
            },
        }
    }
}
