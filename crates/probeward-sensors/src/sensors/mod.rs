//! The sensors: the ten of the pilot, then the rest of the first public release.

pub mod http_push;
pub mod http_status;
pub mod ping;
pub mod snmp_cpu;
pub mod snmp_interface;
pub mod snmp_memory;
pub mod snmp_uptime;
pub mod ssh_disk;
pub mod ssh_load;
pub mod tcp_port;
pub mod tls_cert;
pub mod win_ad_replication;
pub mod win_cpu;
pub mod win_disk;
pub mod win_disk_io;
pub mod win_eventlog;
pub mod win_file;
pub mod win_iis;
pub mod win_memory;
pub mod win_net;
pub mod win_perf;
pub mod win_process;
pub(crate) mod win_rates;
pub mod win_service;
pub mod win_services;
pub mod win_sqlserver;
pub mod win_update_age;
pub mod win_uptime;
pub mod win_wql;

pub mod db_query;
pub mod dns;
pub mod http_content;
pub mod http_page;
pub mod http_transaction;
pub mod prometheus;
pub mod proxmox;
pub mod proxmox_backup;
pub mod proxmox_cluster;
pub mod redfish;
pub mod rest_json;
pub mod script;
pub mod snmp_custom;
pub mod snmp_disk;
pub mod snmp_ups;
pub mod ssh_linux;
pub mod vmware;

pub mod dhcp;
pub mod ldap;
pub mod modbus;
pub mod mqtt;
pub mod ntp;
pub mod opcua;
pub mod radius;
pub mod sip;

pub mod ftp;
pub mod mail;
pub mod mail_roundtrip;
pub mod sftp;

pub mod snmp_trap;
pub mod syslog;

pub(crate) mod file_common;
pub(crate) mod mail_common;
pub(crate) mod receiver_common;
pub mod script_result;
pub(crate) mod snmp_common;
pub(crate) mod ssh_common;
pub(crate) mod web_common;
pub(crate) mod web_cookies;
pub(crate) mod web_html;
pub mod win_common;
