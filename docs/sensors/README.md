# Sensors

Each sensor has a page that says what it measures, which channels and parameters it has, what it needs on
the target, and what its failures mean. The pages follow the sensor's code and its template under
`crates/probeward-sensors`; a running instance serves the same facts at `GET /api/v1/sensor-kinds` and
`GET /api/v1/sensor-kinds/{kind}`.

| Kind | Measures | Credential | Suggested interval |
| :--- | :--- | :--- | :--- |
| [`ping`](ping.md) | ICMP round-trip time, jitter and packet loss | none | 60 s |
| [`tcp_port`](tcp-port.md) | TCP connect time, optional greeting check | none | 60 s |
| [`tcp_port_range`](tcp-port-range.md) | A list or range of TCP ports: open, closed and filtered counts, checked against the ports that must be open or closed | none | 300 s |
| [`traceroute`](traceroute.md) | Hops to the target, whether it was reached, whether the path changed, optionally that a router is on it | none | 300 s |
| [`qos`](qos.md) | A UDP stream to a responder: round trip, jitter, loss, out-of-order packets, and with a Probeward reflector the delay, jitter and loss of each direction | none | 60 s |
| [`dns`](dns.md) | DNS lookup: response time, answers, expected values | none | 60 s |
| [`http_status`](http-status.md) | HTTP status code and response time; certificate expiry over HTTPS | none | 60 s |
| [`http_content`](http-content.md) | HTTP(S) status and body content check; certificate expiry over HTTPS | optional secret | 60 s |
| [`http_transaction`](http-transaction.md) | A sequence of HTTP requests with cookies kept and values carried between steps, such as a sign-in; time per step and in total, and the step that failed (administrators only) | optional login | 300 s |
| [`http_page_load`](http-page-load.md) | A page and the stylesheets, scripts, images and frames it references: total time, size, slowest asset and failed assets. Does not run JavaScript | optional secret | 300 s |
| [`tls_cert`](tls-cert.md) | Days until a TLS certificate expires, on any TLS port | none | 3600 s |
| [`ldap`](ldap.md) | Directory search: response time, entry count, an attribute value; certificate expiry over TLS | optional secret (`user:password`) | 60 s |
| [`radius`](radius.md) | RADIUS login with PAP or CHAP: response time, accepted or rejected | RADIUS | 60 s |
| [`ntp`](ntp.md) | NTP server: offset from the probe's clock, delay, stratum, leap state | none | 300 s |
| [`dhcp`](dhcp.md) | Whether a DHCP DISCOVER is answered, by which server, with which address | none | 300 s |
| [`sip`](sip.md) | SIP OPTIONS over UDP, TCP or TLS: status code and response time; certificate expiry over TLS | none | 60 s |
| [`snmp_interface`](snmp-interface.md) | Traffic, errors, discards and status of one interface | SNMP | 60 s |
| [`snmp_cpu`](snmp-cpu.md) | Processor load | SNMP | 60 s |
| [`snmp_memory`](snmp-memory.md) | Physical memory use | SNMP | 60 s |
| [`snmp_disk`](snmp-disk.md) | Fullness of one storage entry (hrStorage) | SNMP | 300 s |
| [`snmp_uptime`](snmp-uptime.md) | Uptime, and whether the device restarted | SNMP | 300 s |
| [`snmp_ups`](snmp-ups.md) | UPS-MIB, or APC PowerNet: battery, charge, runtime, voltages, load | SNMP | 60 s |
| [`snmp_hardware`](snmp-hardware.md) | Hardware health from a vendor's own MIB: temperatures, fans, power supplies, voltages, disks and RAID of Cisco, Dell, HPE, NetApp, Synology and QNAP devices, or any device with entity sensors | SNMP | 300 s |
| [`snmp_cisco_qos`](snmp-cisco-qos.md) | One class of a Cisco service policy on one interface: traffic offered, sent and dropped, drop share and rate | SNMP | 60 s |
| [`snmp_printer`](snmp-printer.md) | Printer-MIB: status, every supply's level, waste container, paper, active alerts, page count | SNMP | 300 s |
| [`snmp_environment`](snmp-environment.md) | Temperature and humidity probes (APC, entity sensors, net-snmp sensors): lowest and highest, and each probe | SNMP | 60 s |
| [`snmp_custom_oid`](snmp-custom-oid.md) | Any one SNMP object, with scale, value map or expected text | SNMP | 60 s |
| [`snmp_custom_table`](snmp-custom-table.md) | Numeric columns of one row of any SNMP table | SNMP | 60 s |
| [`ssh_load`](ssh-load.md) | Load averages and load per core | SSH | 60 s |
| [`ssh_memory`](ssh-memory.md) | Memory and swap from `/proc/meminfo` | SSH | 60 s |
| [`ssh_disk`](ssh-disk.md) | Fullness of one mount point | SSH | 300 s |
| [`ssh_inodes`](ssh-inodes.md) | Inode use of one mount point | SSH | 300 s |
| [`ssh_systemd`](ssh-systemd.md) | State of one systemd unit | SSH | 60 s |
| [`ssh_process`](ssh-process.md) | Count, CPU and memory of processes matching a name or pattern | SSH | 60 s |
| [`win_cpu`](win-cpu.md) | Processor load between two polls | Windows | 60 s |
| [`win_memory`](win-memory.md) | Physical memory and commit charge | Windows | 60 s |
| [`win_disk`](win-disk.md) | Fullness of one volume | Windows | 300 s |
| [`win_disk_io`](win-disk-io.md) | Read and write rates, queue length and busy time of one disk, between two polls | Windows | 60 s |
| [`win_net`](win-net.md) | Traffic, errors, discards, link speed and utilisation of one network adapter, between two polls | Windows | 60 s |
| [`win_service`](win-service.md) | State of one service | Windows | 60 s |
| [`win_services`](win-services.md) | Automatic services that are not running, in one query | Windows | 300 s |
| [`win_eventlog`](win-eventlog.md) | Matching events written since the previous poll | Windows | 300 s |
| [`win_uptime`](win-uptime.md) | Uptime, and whether the machine restarted | Windows | 300 s |
| [`win_update_age`](win-update-age.md) | Days since the newest installed update | Windows | 3600 s |
| [`win_perf`](win-perf.md) | Named properties of one performance counter instance, with rates from raw counters | Windows | 60 s |
| [`win_wql`](win-wql.md) | Numeric properties of one row of your own WQL `SELECT` (administrators only) | Windows | 300 s |
| [`win_process`](win-process.md) | Count, CPU and memory of processes matching a name or pattern | Windows | 60 s |
| [`win_file`](win-file.md) | Whether a file or folder exists, its size and age, and the files in a folder | Windows | 300 s |
| [`win_iis`](win-iis.md) | IIS services, connections and request rates of a site, and application pools that are not running | Windows | 60 s |
| [`win_sqlserver`](win-sqlserver.md) | SQL Server service, batch requests, connections, cache hit ratio, page life expectancy, deadlocks and databases online | Windows | 60 s |
| [`win_ad_replication`](win-ad-replication.md) | Failing Active Directory replication links and the age of the oldest last success | Windows | 300 s |
| [`win_hyperv_host`](win-hyperv-host.md) | Hyper-V host: management service, health, machines running, hypervisor load, memory | Windows | 60 s |
| [`win_hyperv_vm`](win-hyperv-vm.md) | One Hyper-V virtual machine: state, health, uptime, load, memory, heartbeat, replication | Windows | 60 s |
| [`win_hyperv_storage`](win-hyperv-storage.md) | Virtual disks of a Hyper-V host: file sizes, maximum sizes, missing files, free space on the volumes | Windows | 300 s |
| [`postgres_query`](postgres-query.md) | Time, row count and one value of a read-only PostgreSQL query of your own (administrators only) | secret (`user:password`) | 300 s |
| [`mysql_query`](mysql-query.md) | The same for MySQL and MariaDB (administrators only) | secret (`user:password`) | 300 s |
| [`mssql_query`](mssql-query.md) | The same for SQL Server, with a SQL login or a Windows account over NTLM (administrators only) | secret (`user:password`) | 300 s |
| [`proxmox_node`, `proxmox_guest`, `proxmox_storage`](proxmox.md) | Proxmox VE node, VM or container, and storage | secret (API token) | 60 s, 60 s, 300 s |
| [`proxmox_backup`](proxmox-backup.md) | Age and size of the newest Proxmox VE backup, and failed backup jobs | secret (API token) | 1 h |
| [`proxmox_cluster`](proxmox-cluster.md) | Proxmox VE quorum and nodes online | secret (API token) | 60 s |
| [`veeam_job`](veeam-job.md) | Result and age of the last run of one Veeam Backup & Replication job, its duration and failed runs | login (user name and password) | 15 min |
| [`vmware_host`](vmware-host.md) | ESXi host (directly or through vCenter): connection, health, CPU, memory, uptime | vSphere | 60 s |
| [`vmware_vm`](vmware-vm.md) | Virtual machine: power state, health, CPU, memory, disk space, disk and network rates | vSphere | 60 s |
| [`vmware_datastore`](vmware-datastore.md) | Datastore: accessibility, capacity, free space, provisioned share | vSphere | 300 s |
| [`k8s_cluster`](k8s-cluster.md) | Kubernetes cluster: API server readiness and failing checks, version, certificate days, nodes not ready or cordoned, pods pending or failed, CPU and memory | Kubernetes | 60 s |
| [`k8s_node`](k8s-node.md) | One Kubernetes node: ready, memory, disk and PID pressure, cordoned, pods against capacity, CPU and memory | Kubernetes | 60 s |
| [`k8s_workload`](k8s-workload.md) | One Deployment, StatefulSet or DaemonSet: replicas wanted, ready, available and updated, rollout complete, paused, under way or stalled, and why pods are not ready | Kubernetes | 60 s |
| [`k8s_pod`](k8s-pod.md) | Kubernetes pods a label selector matches: ready, phases, restarts since the last poll, crash loops, image pulls, last termination (out of memory), CPU and memory | Kubernetes | 60 s |
| [`k8s_pvc`](k8s-pvc.md) | Kubernetes volume claim: bound or why pending, capacity, pods mounting it, space and inodes used from the kubelet | Kubernetes | 300 s |
| [`k8s_cronjob`](k8s-cronjob.md) | Kubernetes cron job: last run succeeded or failed and why, time since the last success and schedule, suspended, runs under way | Kubernetes | 300 s |
| [`docker_container`](docker-container.md) | State, health check, restarts, CPU and memory of one Docker container, over TLS with a client certificate | optional TLS client | 60 s |
| [`aws_cloudwatch`](aws-cloudwatch.md) | Newest datapoint of CloudWatch metrics (namespace, dimensions, statistic, period), one channel each; no data reads as unknown | AWS access key | 300 s |
| [`redfish`](redfish.md) | Server hardware health from the management controller | secret (`user:password`) | 300 s |
| [`script`](script.md) | A program from the script directory, in the native or the incumbent's result format | optional secret | 300 s |
| [`ssh_script`](ssh-script.md) | A program on the target, run over SSH, in the native or the incumbent's result format (administrators only) | SSH | 300 s |
| [`nagios_plugin`](nagios-plugin.md) | A Nagios-compatible plugin, unchanged | optional secret | 300 s |
| [`prometheus`](prometheus.md) | Series selected from a Prometheus exporter | optional secret | 60 s |
| [`rest_json`](rest-json.md) | Values from a JSON document | optional secret | 60 s |
| [`smtp`](smtp.md) | SMTP greeting, optional STARTTLS or TLS and sign-in, response time, certificate expiry | optional login | 60 s |
| [`imap`](imap.md) | IMAP greeting, optional STARTTLS or TLS and sign-in, message count of a mailbox, certificate expiry | optional login | 60 s |
| [`pop3`](pop3.md) | POP3 greeting, optional STLS or TLS and sign-in, message count, certificate expiry | optional login | 60 s |
| [`mail_roundtrip`](mail-roundtrip.md) | A tagged message sent over SMTP submission and found over IMAP or POP3, then deleted; the time it took | login | 300 s |
| [`ftp`](ftp.md) | FTP and FTPS sign-in time, a file's existence, size and age, files in a folder | optional login | 300 s |
| [`sftp`](sftp.md) | SFTP sign-in time, a file's existence, size and age, files in a folder | SSH | 300 s |
| [`mqtt_broker`](mqtt-broker.md) | MQTT broker: connect time, optional round trip of a message through the broker; certificate expiry over TLS | optional login | 60 s |
| [`mqtt_topic`](mqtt-topic.md) | An MQTT topic: whether a message arrived, its age, a number in it (plain or JSON), whether it was retained | optional login | 60 s |
| [`modbus`](modbus.md) | Modbus TCP registers, coils and discrete inputs by unit id and address, decoded with a scale (read only) | none | 30 s |
| [`opcua`](opcua.md) | OPC UA server state and node values, security None and anonymous | none | 30 s |
| [`http_push`](http-push.md) | A value a job, script or agent reports to the sensor's URL | none | 3600 s |
| [`combined`](combined.md) | Sum, average, minimum, maximum or difference of channels of other sensors; state from theirs and its own limits | none (never polled) | 60 s |
| [`business_process`](business-process.md) | The state of a service from rules over other sensors ("down when two of three are down"), and how many are up, in warning and down | none (never polled) | 60 s |
| [`snmp_trap`](snmp-trap.md) | SNMP traps and informs (v1, v2c, v3) a device sent in a window, filtered by trap OID and variable bindings; the matches are kept | optional SNMP (v3) | 60 s |
| [`syslog`](syslog.md) | Syslog messages (RFC 3164 and 5424, UDP and TCP) a device sent in a window, filtered by facility, severity, program and text; the matches are kept | none | 60 s |
| [`netflow`](netflow.md) | Traffic a device exports as NetFlow v5, v9 or IPFIX, summed over a window: rate, top source, destination, conversation and service with their shares, protocol mix, for the device or one interface; a summary of who talked is kept | none | 60 s |
| [`sflow`](sflow.md) | Traffic a device exports as sFlow v5 samples, scaled by the sampling rate: the same channels, and for an interface its exact byte counters | none | 60 s |

The two custom SNMP sensors are also what [importing a MIB](../mib-import.md) makes: pick scalars and table rows from a
MIB file and the sensors are created with names, units, scales and state names filled in.

`snmp_trap` and `syslog` do not ask the device anything: the probe listens, and the sensor counts what the device sent.
They share one receiver per probe, described in [Receivers](../receivers.md). `netflow` and `sflow` listen the same way, on UDP
2055 and 6343, and keep only per-interval top lists, never a flow; see [flow collectors](../architecture.md#flow-collectors).

## Channel names and units

A channel's key is its identity, and history is stored under it. Its name and unit, which are for people, come from
the best source available: the sensor's own parameters where they declare channels (a Prometheus selector, a REST
value, a custom OID or table column, each with `name` and `unit`), then the sensor kind's template, then what the
sensor's latest polls reported (a plugin's performance data, a script's result, the names a push sender sent). A
parameter wins over the template, and the template wins over a poll, because text from the monitored side is the
least trusted. `GET /api/v1/sensors/{id}` lists every channel the sensor is known to have with its name and unit,
and `GET /api/v1/channel-names` serves the same for the sensors whose channels the template does not fully
describe, so the tree can show them. Names are cut to 80 characters, units to 16, control characters are removed,
and both are shown as plain text. A unit the interface formats (`s`, `ms`, `B`, `%`, `°C`, `#`) is mapped from the
common spellings; any other unit is shown as written. A state label declared in a sensor's parameters (the
`value_map` of `rest_json` and `snmp_custom_oid`) belongs to the channel the same way a template's does: the
sensor page, the tree, incident pages and notifications show `Running` instead of `1`. Notifications (webhook,
email, Discord, Telegram, Slack, Teams) use the same names, units and labels as the sensor page; the text is escaped for each
destination, and the webhook's [channel names](../webhook.md#channel-names-units-and-labels) section says how.

Only administrators can create the sensors that run programs (`script`, `nagios_plugin`, and `ssh_script` on the
target), and the host has to be set up for `script` and `nagios_plugin` first; see [scripts, plugins and the security model](../scripts.md). The same goes for `win_wql`,
which sends a query of the administrator's own to a target; see [who can attach it](win-wql.md#who-can-attach-it). So do
the database query sensors (`postgres_query`, `mysql_query`, `mssql_query`), which send a query of the
administrator's own with a login the operator cannot see; see [who can attach them](postgres-query.md#who-can-attach-it).
`http_transaction` is the same: its steps can write as the account of a login credential; see
[who can attach it](http-transaction.md#who-can-attach-it).

## How each one was verified

A sensor ships when it is verified (principle 7 of the product requirements). This is what each one was
checked against. "Real" means a real daemon or server started by the test; "scripted" means canned
answers; "written fixture" means a response written from documentation, not recorded from a device.
The variables that point the live tests at a lab are listed in [live tests](../dev/live-tests.md).

| Sensors | Checked against |
| :--- | :--- |
| `ping`, `tcp_port`, `http_status`, `tls_cert` | Real sockets and servers (M1) |
| `ping` jitter, `traceroute`, `tcp_port_range`, `qos` | Real sockets on the loopback interface (the Probeward reflector, a lossy UDP echo, listeners and closed ports, ICMP and UDP traces), scripted answers for the arithmetic and the expectations, and a lab target whose network is impaired on purpose with `tc netem` (a fixed delay, a delay with jitter, packet loss, both, and everything dropped), where the measured jitter and loss matched the impairment within the tolerances the tests state. **Not seen:** two Probeward probes on separate clocks (so the absolute one-way delays were not checked against a true value), a path of several routers that changes, load-balanced paths, IPv6, and a Windows probe. See each page's Verification section |
| `snmp_interface`, `snmp_cpu`, `snmp_memory`, `snmp_uptime` | A recording of a real net-snmp agent, and a real `snmpd` over v2c and v3 (M1) |
| `ssh_disk`, `ssh_load` | Recordings of `df` and `/proc/loadavg` from a real host and two containers, and a real `sshd` (M1); then Debian 13, Alpine 3.24 and Rocky Linux 10 containers on a Proxmox host, recorded and run live |
| `dns` | Real `dnsmasq` (A, AAAA, MX, TXT, CNAME, NXDOMAIN, no data, REFUSED), scripted SERVFAIL, hand-built packets |
| `ldap` | OpenLDAP in a container on a test network, anonymous and bound, over StartTLS and LDAPS, with the certificate checked against its authority, pinned and refused; local listeners for refused certificates and servers that hang up; scripted answers for the count, value and limit rules. **Not seen:** a directory that is not OpenLDAP, such as Active Directory, and referrals |
| `radius` | FreeRADIUS in a container on a test network: PAP and CHAP accepted, a wrong password rejected, a wrong shared secret timing out; a local server for retransmission, forged answers and damaged authenticators. **Not seen:** Access-Challenge from a real server |
| `ntp` | chrony in a container on a test network, and a local server with a known clock error; hand-built packets for kiss-of-death and damaged answers |
| `dhcp` | Kea and a second DHCP server on a test network, run once from a container on the host network because port 68 needs a privilege; hand-built packets for the DISCOVER and for offers. Never sends a REQUEST. **Not seen:** a relay, a failover pair, Windows |
| `sip` | Kamailio in a container on a test network over UDP and TCP; local servers for lost datagrams, provisional answers, TLS with a pin and without. **Not seen:** SIP over TLS against a real server |
| `http_content` | Real local HTTP and HTTPS servers, scripted answers for the content rules |
| `snmp_disk`, `snmp_custom_oid`, `snmp_custom_table` | The net-snmp recording and a real `snmpd`; net-snmp in Debian 13, Alpine 3.24 and Rocky Linux 10 containers, over v2c and v3, recorded and run live |
| `snmp_ups` | Scripted answers built from RFC 1628 and from the PowerNet object definitions, and recordings of real devices replayed by an SNMP simulator: Eaton, Dell, Liebert, CyberPower and a NetVision card over the UPS-MIB, six APC cards over PowerNet. Not seen: a UPS on battery, in bypass or with a battery that needs replacing (the recordings are all healthy), SNMPv3, and the vendor-only MIBs (see the [verification table](snmp-ups.md#verification)) |
| `snmp_hardware` | Recordings of real devices replayed by an SNMP simulator: DiskStations, ProLiant iLO 4, 5 and 6, a QNAP, and switches and firewalls with entity sensors (Arista, Aruba, ProCurve, Palo Alto, SONiC), all healthy. Scripted answers built from the vendors' MIBs for every state. **Cisco, Dell and NetApp were never seen on a device**: the simulator has no recording of one that serves the objects, and the pages say so. See [its page](snmp-hardware.md#verification) |
| `snmp_cisco_qos` | **Scripted only**, and a real `snmpd` serving a recording written from the MIB for a made-up router (so the tables are walked over real SNMP). No Cisco device was seen. See [its page](snmp-cisco-qos.md#verification) |
| `snmp_printer`, `snmp_environment` | Recordings of real printers (Dell, two Brothers), APC environment monitors and UPS cards, a wireless sensor system, and net-snmp and entity sensors, replayed by the simulator, live; scripted answers built from the Printer-MIB and PowerNet definitions for the failures and the cases the recordings lack. Not seen: a printer with an alert or a waste container, a PDU sensor with a reading. See [printer](snmp-printer.md#verification) and [environment](snmp-environment.md#verification) |
| MIB import | Modules written for the tests, hostile and damaged input, mutations and random input, and the MIB folder of a LibreNMS checkout (4,863 files, 99.5 % read). See [MIB import](../mib-import.md#verification) |
| Discovery and the SNMP device templates | The same simulator: what the templates attach to about thirty recordings of UPSes, switches, firewalls, a router, a hypervisor, a NAS, a printer and Linux hosts. See [the table](snmp-ups.md#discovery-against-recordings) |
| `ssh_memory`, `ssh_inodes`, `ssh_systemd`, `ssh_process` | Output recorded on a real Linux host (`/proc/meminfo`, `df -i` including btrfs, `systemctl show`, `ps`) and a real `sshd` running the commands, with hostile parameter values |
| `proxmox_node`, `proxmox_guest`, `proxmox_storage` | Recordings of a real Proxmox VE 9.1 host, and live tests against it. Not seen: a cluster of several nodes, shared storage, an offline node. |
| `proxmox_backup`, `proxmox_cluster` | Run against a real Proxmox VE 9.1 host: real `vzdump` runs (one alone, two in a job, one failing) recorded with their task logs. A single node's cluster status is recorded too; **a clustered status is written by hand**, and the tests say so. See each page's Verification section. |
| `veeam_job` | Recordings of a real Veeam Backup & Replication 13.2 server: the sign-in and its refusals (wrong password, lockout, wrong API version), the Community Edition licence refusal, and, with an evaluation licence, two file backup jobs (one succeeding, one failing) through a run, a disabled job and a refused query, read as a Backup Viewer; a real local HTTPS server checks the certificate pin. Cases the recordings lack (a warning, a job that never ran, an ambiguous name) are made by changing a recorded field, and the tests say so. See [its page](veeam-job.md#verification). |
| `vmware_host`, `vmware_vm`, `vmware_datastore` | Recordings of a real ESXi 8.0 Update 3 host (free edition, one datastore, one machine on and one off), and that host live, with the root account and with a read-only user; the vSphere simulator `vcsim` 0.56.2 in a container, as vCenter and as a single host, and discovery against it. Not seen: a real vCenter, a cluster, NFS or vSAN datastores, maintenance mode, a host vCenter lost. See [VMware vSphere](vmware.md#verification) |
| `aws_cloudwatch` | AWS Emulator in a container (signatures are checked: a wrong secret and an unknown key id are refused), with its own seeded metrics, and a scripted service that recomputes every signature; the SigV4 signer against AWS's published test suite. **Not seen:** the real service, its error answers (written by hand), the region check, a VPC endpoint, temporary credentials. See [verification](aws-cloudwatch.md#verification) |
| `redfish` | The DMTF Redfish mockup server (a mockup, not a real controller, in a container), scripted controllers for the failure cases and session login, and sushy-tools in front of a running libvirt virtual machine |
| `script`, incumbent result formats | Representative JSON and XML documents, and real programs in a script directory |
| `nagios_plugin` | Representative plugin output, and the real Monitoring Plugins 2.3.3 (Debian) run unchanged |
| `ssh_script` | Scripted SSH servers for the formats, the command line, the host key rules and the parameter checks, and a real OpenSSH server (Debian 13) running a test program in each format with hostile arguments, wrong pins and a wrong password. See its Verification section |
| `k8s_cluster` | Answers recorded from a real k3s cluster (Kubernetes 1.37, three nodes, one cordoned, pods that cannot pull their image or be scheduled, a failed job, metrics-server) by a read-only service account, with its 401, 403 and 404 answers, and that cluster live, cluster-wide and for one namespace, with a wrong token and a wrong authority. A failing readiness check and a node that stopped reporting are written by hand from the recordings. Not seen: a managed cluster, a cluster without the metrics API. See [its page](k8s-cluster.md#verification) |
| `k8s_node`, `k8s_workload` | Answers recorded from the same k3s cluster: a ready and a cordoned worker with their pods and metrics, a healthy deployment, one stalled on an image that does not exist, one scaled to zero, one in a crash loop, a stateful set and a daemon set, the pods that are not ready, and missing objects (404); and that cluster live for each. A node that stopped reporting or is under pressure, and stateful set and daemon set rollouts, are written in the tests from the recordings. Not seen: a real NotReady node, a real stateful set or daemon set rollout. See [the node](k8s-node.md#verification) and [the workload](k8s-workload.md#verification) pages |
| `k8s_pod` | Answers recorded from the same k3s cluster for pods by label selector (healthy and measured, a crash loop, a container killed for memory, an image that does not exist, a selector that matches nothing), and that cluster live. Restarts between polls and a replaced pod are tested by changing the recorded counts. Not seen: an evicted pod, a configuration error, a cluster without the metrics API. See [its page](k8s-pod.md#verification) |
| `k8s_pvc` | Answers recorded from the same cluster for a claim bound to a local-path volume with the kubelet summary of its node, a claim whose storage class does not exist with its event, and a missing claim, and that cluster live. Not seen: a CSI volume with a file system of its own, a lost claim. See [its page](k8s-pvc.md#verification) |
| `k8s_cronjob` | Answers recorded from the same cluster for a cron job that succeeds, one that fails and a missing one, with the jobs they own, and that cluster live. A suspended cron job and a run under way are written from the recordings. Not seen: a time zone, a job that failed by its deadline. See [its page](k8s-cronjob.md#verification) |
| Kubernetes discovery | The same k3s cluster live: recognised without a token, then read with the read-only service account with and without its authority (pinned without), for every namespace but the system ones, for named ones, and with a refused token; a few proposed sensors polled as proposed. Its recorded answers test the rest (other servers on the port, a missing permission, a node not ready, the bounds of 100 nodes and 250 workloads). Not seen: a managed cluster, port 443. See [Kubernetes](kubernetes.md#discovery) |
| `docker_container` | Answers recorded from a real Docker Engine 26.1 daemon (running, healthy, unhealthy and exited containers, CPU and memory under limits), and that daemon live over TLS with client certificates from a lab authority, with refused certificates, a wrong pin and plain HTTP sent to the TLS port. Not seen: Windows hosts, cgroup v1, authorisation plugins. See its Verification section |
| `prometheus` | A local exporter started by the test, and scripted bodies |
| `rest_json` | A local server, and scripted answers |
| `http_transaction` | A real Keycloak identity server: the whole authorisation code flow (page, login form, code from the redirect, token, user record) with a good and with a wrong password, and a real go-httpbin for cookies set by a redirect and values carried into a bearer token; scripted web servers for the rest (form reader, cookie rules, same-host rule, encodings, no secret in any message). Not seen: sign-in built by JavaScript, one-time codes, multipart bodies, client certificates. See its Verification section |
| `http_page_load` | A real nginx site over HTTPS (pinned lab certificate) with a page, a stylesheet, a script, two images and a one-second iframe, and scripted web servers for failed assets, the asset and byte limits and other hosts. Not seen: very large pages, HTTP/2 specifics. See its Verification section |
| `win_process`, `win_file` | WS-Man responses recorded from a real Windows Server 2022 domain controller (lab files of known ages, an empty folder, the running processes with two counter readings), and that machine live over NTLM with message encryption. Not seen: a read-only account, native WMI over DCOM, a folder of thousands of files, a target whose clock disagrees with the probe's other than the lab's own |
| `win_cpu`, `win_memory`, `win_disk`, `win_service`, `win_services`, `win_eventlog`, `win_uptime`, `win_update_age` | WS-Man responses recorded from a real Windows 11 machine, and that machine live over NTLM with message encryption. Kerberos against an MIT KDC and an MIT GSSAPI endpoint, and against the key distribution centre and WinRM service of a real Windows Server 2022 domain controller (login, sealed messages in both directions, the kept session and ticket, a wrong password, an unregistered service principal) The whole Windows live suite (`tests/winrm_live.rs`: every kind above, the role sensors, discovery and the failure cases) also passes over Kerberos against a real Windows Server 2022 domain controller, with its realm and key distribution centre. |
| `win_perf`, `win_wql` | WS-Man responses recorded from a real Windows Server 2022 domain controller, and that server live over NTLM with message encryption. Native WMI only through the shared client interface, not against a Windows probe |
| `combined`, `business_process` | The engine on a simulated clock (rules, functions, failure count, incident and recovery, unknown, paused, stale and deleted sources, circles, restart, pause), and a real server on PostgreSQL with scripted sources, a webhook and a manual clock; the API on PostgreSQL for the sources' existence, their visibility to a branch operator and circles. Pictures: ordinary HTTP and TCP sensors on the e2e runtime's own targets, one of them down. Not seen: sources on a remote probe in a test (the engine reads them the same way), thousands of derived sensors |
| `win_iis`, `win_sqlserver`, `win_ad_replication` | WS-Man responses recorded from a real Windows Server 2022 domain controller that also runs IIS 10 and a default SQL Server 2022 instance (the rate counters read twice, eight seconds apart), and that machine live over NTLM with message encryption. Replication was **broken on purpose** on the lab's second controller and watched live (error 8457, the failure count growing, the age of the last success growing) and then repaired; the recorded answers are of the healthy state, and the broken, stopped-pool, stopped-service and missing-database states are **written by hand** in the tests, which say so. The IIS stopped-pool state and the offline-database behaviour were each seen live once. Not seen: a busy server, a deadlock, several sites, named SQL Server instances, a non-administrator account, more than two controllers, and native WMI over DCOM |
| `win_hyperv_host`, `win_hyperv_vm`, `win_hyperv_storage` | WS-Man responses recorded from a real Windows Server 2022 Hyper-V host (itself a virtual machine under KVM, so the role runs nested) with one small Linux guest, running and turned off, the load counters read twice; and that host live over NTLM with message encryption: the guest running, stopped (turned off while the tests ran) and started again, and a disk read. The unhealthy, lost-heartbeat, replication, share-path, missing-file and stopped-service states are **written by hand** in the tests, which say so. Fragmentation of a disk file is not reported: only a method gives it. Not seen: a clustered host, load, a Windows guest, dynamic memory pressure, replication, snapshots, Cluster Shared Volumes, a non-administrator account, and native WMI over DCOM. See [the Hyper-V storage page](win-hyperv-storage.md#verification) |
| `postgres_query` | Real PostgreSQL 18 servers: one with TLS and a self-signed certificate, and the development database of the test suite. Rows, values, the read-only transaction, errors, the timeout, encryption and pinning. See its Verification section |
| `mysql_query` | A real MySQL 8.4 and a real MariaDB 11.4 server in containers, with TLS. Not seen: MySQL 5.7 and 9, MariaDB 10, the first login with `caching_sha2_password` over plain text (refused on purpose) |
| `mssql_query` | A real SQL Server 2022 Developer instance on Windows Server 2022, with a SQL login that only reads and with a domain account over NTLM, with and without encryption. Not seen: SQL Server 2016 to 2019, Azure SQL, Force Encryption, Kerberos (not spoken) |
| `smtp`, `imap`, `pop3`, `mail_roundtrip` | Scripted servers on the loopback interface for the protocol steps (STARTTLS, the downgrade and injection cases, AUTH PLAIN and LOGIN, IMAP literals, POP3 deletion on sign-out, certificate and pin failures), and a real Postfix and Dovecot in a lab (SMTP on 25, 465 and 587, IMAP on 143 and 993, POP3 on 110 and 995, with a lab authority): every way of connecting, wrong passwords, a wrong name, an untrusted authority, a pin, round trips over IMAP and POP3 that left the mailbox as it was, and leftovers of failed runs cleaned up. Not seen: a server that throttles or greylists, a mailbox of thousands of messages, Exchange or a hosted mail service |
| `mqtt_broker`, `mqtt_topic` | Mosquitto in a container on a lab network, on a plain and a TLS port with a certificate from the lab's own authority: login, refusal of anonymous clients and of a wrong password, a retained number, wildcards, retained messages skipped, the round trip, the certificate checked, refused and pinned; a broker written for the tests for the packets and the refusal codes. Not seen: a broker other than Mosquitto, MQTT 5 features, a bridge or cluster |
| `modbus` | A Modbus TCP simulator on a lab machine (holding and input registers of known values, a float) in both word orders, an address it does not have, and a server written for the tests for coils, discrete inputs, exceptions, garbage and silence. Not seen: a real device, a gateway, coils and discrete inputs on a real device |
| `opcua` | The open source OPC PLC simulator with security None: server state, ServiceLevel, its own nodes, a node that does not exist; a server written for the tests for the chunked session answer, an opaque session token, refusals and silence. **Secured policies and user name login are not implemented**, and no server other than the simulator was seen. See [why](opcua.md#why-only-security-none-and-what-that-means) |
| `ftp`, `sftp` | A small scripted FTP server (MLSD, LIST with MDTM, missing items, logins), and a real vsftpd with explicit FTPS and an OpenSSH SFTP-only chrooted account in a lab, with files 0, 1, 7 and 30 days old. Not seen: implicit FTPS against a real server, active mode, a server that requires TLS session reuse, a folder of thousands of files, an SFTP server other than OpenSSH |
| `snmp_trap`, `syslog` | A MikroTik RouterOS Cloud Hosted Router and a VyOS router in a lab, sending v2c traps and syslog to a probe on ports 162 and 514 (link up and down of an interface that was added, switched and removed, a restart of the SNMP service, SSH logins and failed logins), read live. On loopback: the SNMP library's own sender for v2c traps, informs (acknowledged) and v3 traps at authPriv and authNoPriv; hand-built v1 traps; real UDP and TCP syslog in both formats with both framings; a flood cut by the rate limit; ports held by another program. The store, retention and limits with a scripted clock; the filters and events against a scripted receiver; the whole path through the runtime on PostgreSQL. **Not seen:** v1 or v3 traps from a real device, informs from a real device, RFC 5424 or TCP syslog from a real device, TLS (not implemented), IPv6 senders |
| `netflow` | A MikroTik RouterOS 7 Cloud Hosted Router exporting IPFIX to a probe on port 2055, read live (its two templates, data before the first template counted as `undecoded`, traffic of many short connections). Hand-made NetFlow v5, v9 and IPFIX datagrams byte by byte, every truncation of them and 60,000 mutated and random ones without a panic; real loopback sockets; the store with a scripted clock. **Not seen:** NetFlow v5 or v9 from a real device, IPFIX from another make, IPv6 flows from a real device, IPFIX over TCP, a remote probe's collector |
| `sflow` | A VyOS router sampling one packet in 64 and sending counter samples, exported to a probe on port 6343, read live for the whole device and for one interface with its counters. Hand-made flow and counter samples, every truncation and 80,000 mutated and random datagrams without a panic; real loopback sockets. **Not seen:** other makes, expanded or IPv6 samples from a real device, extended records, a remote probe's collector |
| `win_net`, `win_disk_io` | WS-Man responses recorded from a real Windows Server 2022 domain controller (one virtual Intel adapter, one disk), and that machine live over NTLM with message encryption, polled twice for the rates. **Byte counts of the adapter are written by hand** in the tests: that virtual adapter reports none. Not seen: several adapters, a teamed or Hyper-V virtual adapter, a disk array with several physical disks, and native WMI over DCOM (the sensors use the same client interface as the other Windows sensors, which is tested on Linux only) |

## How a sensor reports

- A poll either **succeeds** and returns channel values, or it **fails** and returns a failure with a kind.
  Failure kinds are `timeout`, `unreachable`, `auth_failed`, `protocol`, `config` and `internal`.
  A failed poll is a collection failure: the last good value stays visible with its age, and the sensor's
  health is not changed by it. Consecutive failed polls open an incident once the failure count is
  reached (default 2).
- A successful poll may still be **Down** when the sensor itself judges so (an unexpected HTTP status, an
  expired certificate) or when a channel crosses an error limit. A warning limit gives **Warning**, which
  shows in the tree but does not page unless a notification rule opts in.
- Limits are per channel: `warn_max` and `error_max` trigger when the value rises above them,
  `warn_min` and `error_min` when it falls below. The defaults on each page are the template's; you can
  override them per sensor.
- Every poll has a timeout (default 10 s, always shorter than the interval). Sensors that do several
  steps share it.

## Credentials

Sensors that need a credential take it from the sensor, or else from the nearest group, device or probe
above it that has one set (inheritance). Discovery attaches the credentials you give it to the
devices it finds.

- **SNMP** sensors need an `snmp_v2c` credential (community) or an `snmp_v3` credential (user name,
  security level, authentication and privacy protocols and passwords).
- **SSH** sensors need an `ssh_password` or an `ssh_key` credential. Use a read-only account.
- **Windows** sensors need a `windows` credential (user name, password, and a domain for NTLM or a realm
  for Kerberos), inherited through the Windows credential setting. The account's rights are in the set-up
  guides for [WinRM](../setup/windows-winrm.md) and [native WMI](../setup/windows-wmi.md).
- **RADIUS** sensors need a `radius` credential: the shared secret, and the user name and password of the
  login to try. It is inherited through the RADIUS credential setting.
- **Docker** sensors need a `tls_client` credential (client certificate, its key and optionally the authority of the daemon's certificate), inherited through the TLS client credential setting. It is not needed when the sensor is set to plain HTTP. See [Docker container](docker-container.md#the-credential-a-client-certificate).
- **Kubernetes** sensors need a `kubernetes` credential (a service account token and optionally the cluster's certificate
  authority), inherited through the Kubernetes credential setting. The account needs only the read-only role on
  [the Kubernetes page](kubernetes.md#the-service-account).
- **vSphere** sensors need a `vsphere` credential (user name and password of a read-only account on the ESXi host
  or vCenter), inherited through the vSphere credential setting. See [VMware vSphere](vmware.md#the-account).
- **AWS** sensors need an `aws` credential (access key id, secret access key and, for temporary credentials, a session
  token), inherited through the AWS credential setting. The IAM policy needs `cloudwatch:GetMetricData` and
  `cloudwatch:ListMetrics` only. See [AWS CloudWatch](aws-cloudwatch.md#the-access-key).
- **Login** sensors (mail, round trip, FTP, MQTT and Veeam) take a `login` credential: a user name and password, inherited as the
  **login credential** of the sensor, its device or a group above it. The SMTP, IMAP, POP3, FTP and MQTT sensors use it only
  when told to sign in (`authenticate`, or not `anonymous`); the mail round trip and the Veeam job sensor always do. SFTP uses the SSH
  credential. A login is never sent over an unprotected connection unless the sensor says so explicitly.
- **Secret** sensors (Proxmox, Redfish, and optionally HTTP content, REST, Prometheus, LDAP and scripts) take a
  credential of kind `secret`: a token or a `user:password`, depending on the sensor. It is assigned the same
  way, as the **secret credential** of the sensor, its device or a group above it. The value is sent in a
  request header or an environment variable and never appears in parameters, messages or logs.

A sensor with the wrong credential kind, or none, fails with kind `config` and a message that says which.
A sensor that only uses a secret when it has one (marked "optional secret" above) runs without when none is set.
Credential values are stored encrypted and are never shown by the API; see [security](../security.md).

## Target-side prerequisites in short

| Protocol | The probe host must reach | The target must allow |
| :--- | :--- | :--- |
| ICMP | the address | echo requests, in both directions |
| TCP, HTTP, TLS | the port | connections from the probe host |
| SNMP | UDP 161 (or the port you set) | the community or v3 user, read access to the standard MIBs |
| WinRM | TCP 5985 or 5986, and TCP 88 to a domain controller for Kerberos | WinRM login and remote WMI read access; see [the setup guide](../setup/windows-winrm.md) |
| Native WMI (Windows probe only) | TCP 135 and the dynamic RPC range, or a fixed WMI port | DCOM and remote WMI read access; see [the setup guide](../setup/windows-wmi.md) |
| SSH | TCP 22 (or the port you set) | login with the credential; a POSIX shell with `cat`, `getconf` or `grep`, `df`, `env`, `ps` and, for the service sensor, `systemctl` |
| DNS | UDP and TCP 53 of the resolver | answering the probe host |
| HTTP content, REST, Prometheus | the port | a path that answers; for a secret, the token or login the sensor sends |
| Proxmox VE | TCP 8006 | an API token with the `PVEAuditor` role |
| Veeam Backup & Replication | TCP 9419 of the backup server | an account with the Veeam Backup Viewer role; see [Veeam backup job](veeam-job.md#the-account) |
| VMware vSphere | TCP 443 of the ESXi host or vCenter | a read-only account; see [VMware vSphere](vmware.md#the-account) |
| Docker | TCP 2376 of the Docker host | the daemon started with `--tlsverify`, and a client certificate its authority issued; see [Docker container](docker-container.md#on-the-target) |
| Kubernetes | TCP 6443 of the API server (often 443 for a managed cluster) | a service account bound to the read-only cluster role; see [Kubernetes](kubernetes.md#the-service-account) |
| AWS CloudWatch | TCP 443 of the regional endpoint, a VPC endpoint or an emulator | an IAM key with `cloudwatch:GetMetricData` and `cloudwatch:ListMetrics`; see [AWS CloudWatch](aws-cloudwatch.md#the-access-key) |
| Redfish | TCP 443 of the management controller | a read-only account |
| MQTT | TCP 1883, or 8883 for TLS | the client, and the topic it subscribes to or publishes the round trip to |
| Modbus TCP | TCP 502 (or the port you set) | connections from the probe host; nothing else, the sensor only reads |
| OPC UA | TCP 4840 (or the port you set) | an endpoint with security None that allows anonymous users |
| Script, Nagios plugin | nothing on the target | the program and its runtime on the probe host, in `PROBEWARD_SCRIPT_DIR` |
| SSH script | TCP 22 (or the port you set) | the program on the target and an account with a POSIX-like or fish login shell; see [SSH script](ssh-script.md#on-the-target) |

How to set the targets up: [SNMP](../setup/snmp.md), [Linux over SSH](../setup/linux-ssh.md),
[Windows over WinRM](../setup/windows-winrm.md) or [native WMI](../setup/windows-wmi.md), [Proxmox](proxmox.md#the-token), [VMware vSphere](vmware.md#the-account), [Redfish](redfish.md),
[scripts and plugins](../scripts.md).

Ping needs one kernel setting on the Probeward host; the Compose file and the package both make it. See
[install](../install.md#ping-sensors).

## Device templates

Discovery decides which sensors to attach with these templates (`crates/probeward-sensors/templates/devices`):

| Template | Matches | Attaches |
| :--- | :--- | :--- |
| SNMP device | the device answers SNMP | ping, uptime, CPU, memory and one interface sensor per interface, as far as the device offers the objects |
| Linux host (net-snmp) | net-snmp agent, or a `sysDescr` starting with `Linux ` | the same as an SNMP device, named for what it is |
| Linux host (SSH) | SSH login works and `uname` says Linux | ping, load, one disk sensor per real disk |
| Windows host (WinRM) | a Windows credential logs in over WinRM and the operating system's name contains "Windows" | ping, CPU, memory, uptime, one disk sensor per fixed volume, one network sensor per connected physical adapter, one summary of the automatic services that are not running, one service sensor per server role present (DNS, DHCP, AD DS, IIS, SQL Server, Hyper-V, Exchange, print server), System log errors, installed update age; IIS, SQL Server and one replication sensor per partner where those roles are present; on a Hyper-V host a host sensor, a virtual disk sensor and one sensor per virtual machine (those that are off are listed, not selected) |
| Linux host extras (SSH) | add-on to a Linux host that accepts SSH | memory, inodes of each real disk, and the well-known services that are running and enabled (at most eight) |
| SNMP disks | add-on to a device whose agent lists fixed disks | one disk sensor per disk, leaving out pseudo and container filesystems (at most twelve) |
| UPS (SNMP) | add-on to a device that answers the UPS-MIB battery status | one UPS sensor |
| Web server | port 80 or 443 open | an HTTP sensor for each, and a TLS certificate sensor when 443 is open |
| Proxmox VE | 8006 open | a TCP check and a certificate check for the web interface; with an API token offered as a secret credential, also the cluster, each node, each enabled storage, each node's backups and each running guest (stopped guests and templates are listed, not selected), pinned to the certificate seen. See [Proxmox VE](proxmox.md#discovery) |
| VMware vSphere | 443 answers the vSphere API | a TCP check and a certificate check; with a `vsphere` credential offered, also each connected host, each datastore and each powered-on virtual machine (machines that are off and templates are listed, not selected), pinned to the certificate seen. See [VMware vSphere](vmware.md#discovery) |
| Docker host | 2376 accepts a TLS connection | a TCP check; with a `tls_client` credential offered, also one sensor per container (stopped containers are listed, not selected), pinned to the certificate seen. See [Docker container](docker-container.md#discovery-one-sensor-per-container) |
| Well-known TCP services | any of 21, 22, 25, 53, 110, 143, 389, 445, 465, 587, 993, 995, 1433, 3306, 3389, 5432, 6379 open | one TCP port sensor per open port |
| Reachability only | the address answers ping and nothing else is known | ping; the device is labelled "reachability only" |

The [template format](../templates.md) says how to add your own in the template directory, and
[LibreNMS import](../librenms-import.md) converts the device definitions of a LibreNMS checkout into
more of them.
