# Changelog

All notable changes to Probeward are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

Milestones M2 (first public release) and M3 (broader site support). The version in `Cargo.toml` is
0.3.0. No release has been tagged yet; M1 was built as 0.1.0.

### Added

- Credentials kept in OpenBao. A credential can be a reference to a secret in OpenBao (or another server with the
  Vault HTTP API, through its KV version 2 engine) instead of a value held in the vault: the mount, the path and the
  key of the secret that fills each field, with plain settings such as an SNMPv3 level allowed in the reference.
  Only the reference is stored; the value is read at poll time, re-read every 60 seconds so a rotation needs no
  change in Probeward, and kept in memory only. While the store cannot be read the last value is used for 15
  minutes, then the sensor is `Unknown` with the reason, keeps its health, counts no failure and pages nobody.
  The core logs in with AppRole, a TLS client certificate or a token file (`PROBEWARD_OPENBAO_*`). A remote probe
  with settings of its own reads its sensors' secrets with its own identity, so the core never sees them; an older
  probe, or one without settings, is sent the value the core read. Exports carry the reference under
  `external_store`, never a value. See [OpenBao credentials](docs/setup/openbao.md) and
  [security](docs/security.md#credentials-kept-in-openbao).
- A start delay for the Warden policy: how long an incident must stay open before a maintenance session is queued
  for it, 5 minutes unless the policy says otherwise, from 0 (at once) to 24 hours. A backup, reboot or failover
  that heals within it costs no session, no model tokens, no credential release and no approval request, and the
  sensor's timeline says the incident closed before the Warden delay. The device limits and the session deadlines
  count from when the session is queued. It is the fourth field of the Warden policy row, is inherited with the
  policy as a whole and survives export and import. A policy set before this change has no delay stored and now
  waits 5 minutes; set `start_delay_secs` to 0 to keep queueing at once. See
  [the Warden](docs/warden.md#setting-a-policy).
- Slack notification destinations. A destination of kind `slack` posts to a channel through a Slack incoming
  webhook, whose URL is kept in the vault like any other secret: the summary as a heading, the status, the device,
  the sensor and the other facts, and a link to the incident, laid out with blocks within Slack's limits. Opened,
  reminder, recovered, simulated and test messages are sent, a burst goes out as one message with each line linked to
  its incident, and a rate-limit answer is retried no sooner than the `Retry-After` time Slack names. See
  [first alert](docs/first-alert.md#2-add-a-notification-destination).
- Microsoft Teams destination. It posts to a channel through a Teams workflow webhook ("When a Teams webhook
  request is received") as an Adaptive Card: the summary coloured by severity, the device, sensor, status and the
  other facts, and an **Open incident** button. The retired Office 365 connector card is not used. A burst is one
  card within the 28 KB card limit, with the rest counted; simulated and test notifications stay marked; a 429 is
  retried after its `Retry-After`. The workflow URL is kept in the vault and never appears in a log, an API
  response, an export or a card. See [first alert](docs/first-alert.md#microsoft-teams).
- Kubernetes monitoring, starting with the `k8s_cluster` sensor: API server readiness and the names of failing checks,
  version, days left on the serving certificate, nodes not ready or cordoned, pods pending or failed in every namespace
  or one, and CPU and memory of the nodes' allocatable where the cluster has the metrics API. It reads with a
  service account token held in the new `kubernetes` credential kind (with an optional certificate authority),
  inherited through the `kubernetes_credential` setting; the read-only cluster role to bind it to is on
  [the Kubernetes page](docs/sensors/kubernetes.md).
- The `k8s_node` sensor: one Kubernetes node's Ready condition, memory, disk and PID pressure, whether it is cordoned
  (a warning by default, as cordoning is usually deliberate), pods against its capacity, and its CPU and memory from
  the metrics API where the cluster has it. A node that no longer exists is Down.
- The `k8s_workload` sensor: one Deployment, StatefulSet or DaemonSet, with replicas wanted, ready, available and
  updated, and its rollout complete, paused, under way or stalled (Kubernetes' own deadline for a Deployment, one the
  sensor keeps for the other two). None ready is Down, a stalled rollout a warning, a workload scaled to zero a
  reading. The message names the pods that are not ready and why.
- Kubernetes volume and job sensors. `k8s_pod` follows the pods a label selector matches in a namespace: how many are
  ready, their phases, restarts since the previous poll, crash loops, images that cannot be pulled, configuration
  errors and unschedulable pods, how a container last ended (out of memory among the reasons), and CPU and memory
  from the metrics API; a selector that matches fewer pods than `min_pods` is Down. `k8s_pvc` reports whether a claim
  is bound, waiting for its first pod or failing to be provisioned, and how full its volume is from the kubelet of a
  node that mounts it, saying when that is the node's disk rather than the claim (local-path, hostPath).
  `k8s_cronjob` reports whether a cron job's last run failed and why, the time since its last success and since it
  was scheduled, and whether it is suspended. See [pods](docs/sensors/k8s-pod.md),
  [volume claim](docs/sensors/k8s-pvc.md) and [cron job](docs/sensors/k8s-cronjob.md).
- The six Kubernetes sensors are tested in CI against a single-node k3s cluster that the test starts in a container,
  with the read-only account from the documentation and a failing pod, a stalled rollout, a pending claim, a failing
  cron job and a cordoned node; `just k3s-test` runs it locally, and the fixtures' recording script records from the
  same cluster. See [live tests](docs/dev/live-tests.md#kubernetes-in-a-container).
- Discovery of Kubernetes clusters. Port 6443 is among the default ports, and an API server is recognised by its answer
  to `/version` without a token. With a `kubernetes` credential offered, discovery proposes the `k8s_cluster` sensor,
  one `k8s_node` per node (nodes not ready are listed but not selected) and one `k8s_workload` per Deployment,
  StatefulSet and DaemonSet in every namespace but `kube-system`, `kube-public` and `kube-node-lease`, or in the
  namespaces the job names (`options.kubernetes_namespaces`, and the wizard's Kubernetes namespaces field). At most 100
  nodes and 250 workloads per cluster. The certificate is checked against the credential's authority; it is pinned only
  when the credential has none and nothing else vouches for it. Applying stores the credential as the device's
  Kubernetes credential. See [the Kubernetes page](docs/sensors/kubernetes.md#discovery).
- Installing from a published release with one command. `install.sh`, attached to every release, downloads the
  release's Compose files into `/opt/probeward`, checks them against `SHA256SUMS` (and its signature, where `cosign`
  is installed), and starts the stack with the image `ghcr.io/probeward/probeward`, which the release workflow now
  pushes for x86-64 and ARM64. Nothing is built on the host. Running it again updates, after a backup;
  `--auto-update daily` or `hourly` installs a systemd timer that does so by itself; `--import DIR` takes over an
  installation made from a checkout; `--install-docker` installs Docker first. See
  [`docs/install.md`](docs/install.md#quick-install) and [`docs/upgrade.md`](docs/upgrade.md#automatic-updates).
- Installing a remote probe with one command: `install-probe.sh` for Linux (the static binary as the systemd service
  `probeward-probe`, the pairing token left in a file the probe deletes) and `install-probe.ps1` for Windows (downloads
  and checks the MSI). The pairing dialog shows the Linux command with the token and the core's address filled in.
- The edge channel: every push to `main` that passes CI is published as version `<next>-dev.<commits>`, as the image
  tag `edge` and the rolling pre-release `edge`, with the same files a release has. An installation made with the edge
  installer follows it. See [`docs/releasing.md`](docs/releasing.md#the-edge-channel).
- The published image carries the probe binaries of its own version for every platform and offers them to its probes,
  so probes update themselves when the core is updated, with no directory to fill.
- The Warden: a separate process, `probeward warden`, that runs beside a probe. When an incident opens on a sensor
  whose inherited `warden` policy asks for it, the core queues a maintenance session; the Warden takes it up, gets
  the session's SSH credentials sealed to a one-time key, and lets a coding harness (Claude Code or Codex)
  investigate through a broker that holds the credentials, so the harness never sees one. Modes `off`, `report`,
  `propose` (an administrator approves one playbook action) and `fix` (actions marked automatic run at once). Only
  SSH credentials marked for release are handed out, once per step and never after the deadline, and everything
  that leaves the broker is scrubbed. The web UI has Settings, Wardens and Playbooks, the Warden policy in node
  settings, a release switch on SSH credentials, and the sessions, report, trail and approval on the incident
  page. Migration 0015, routes under `/api/v1/wardens`, `/api/v1/playbooks`, `/api/v1/maintenance-sessions` and
  `/api/v1/warden`. See [`docs/warden.md`](docs/warden.md).
- A Warden session's result is sent to the destinations the incident's opening went to: `warden_report` with the
  report, `warden_proposal` when an action waits for approval, and `warden_failed` when a session fails or expires.
  The webhook payload gains the optional `warden` object. See [`docs/warden.md`](docs/warden.md#notifications).
- The Warden's `units` check lists every service unit, running or stopped, optionally filtered by a piece of its name,
  and `listeners` names the program behind each socket. A service stopped on purpose is not failed, so before this a
  harness could only guess its unit name.
- Sensor `veeam_job`: the result and age of the last run of one Veeam Backup & Replication job, read from its REST API
  (version 13.x) with a read-only account, with the duration of the last run, the failed runs in a look-back window
  and whether a run is in progress. A failed last run is Down; a disabled job, or one that never ran, is a warning.
  It takes a `login` credential, pins the server's self-signed certificate with `tls_fingerprint`, and sends the
  `api_version` parameter as `x-api-version`. See [`docs/sensors/veeam-job.md`](docs/sensors/veeam-job.md).
- A dependency explains a failure only if it last had a good poll within 15 minutes before the failure began (the
  cause window). A check that never answers, or has been down for hours, no longer silences the sensors behind it
  for ever; a sensor already suppressed stays suppressed for as long as the same dependency keeps failing, also
  across a restart. The timeline says when a failing dependency was ignored and why.
- Settling. The inherited setting `settle_secs` (0 to 3600, default 0 which is off) holds back new incidents on a
  device's sensors other than its master check for that long after its master check or something it depends on
  recovers, or one of its sensors reports a restart (the `restart_channel` of the SNMP and Windows uptime
  templates). Failures are still counted and shown, the timeline says why no page went out, and a sensor still
  failing when settling ends pages once. See [`docs/dependencies-and-settling.md`](docs/dependencies-and-settling.md).
- Grouped notifications. An email, Telegram or Discord destination sends one message instead of one each when more
  than its `group_above` (default 5, 0 never groups, at most 100) notifications fall due at once: a count in the
  subject, the notifications listed by kind with their sensor, device, group path and incident link, at most 50 of
  them and within the channel's limit, then "and N more". Each event keeps its own delivery, which shows it was sent
  in a group of N; a group is retried, and taken over after a restart, as a whole. Notifications that have not been
  tried yet are held `PROBEWARD_NOTIFY_GROUP_WAIT_SECS` (default 5, 0 to 60) so that a burst is found whole.
  Webhooks are never grouped and their payload is unchanged.
- Topology proposals. Probeward reads the LLDP, CDP, bridge forwarding and ARP tables of the devices that answer SNMP,
  works out which device each one sits behind, and lists the proposed parent with its evidence (protocol, port,
  confidence) on a new **Topology** page. Accepting a proposal adds the parent's master check to the device's
  dependencies through the usual access, existence and cycle checks, and is audited; nothing is applied by the scan. The
  latest scans of each scope are kept (migration 0013). Scans run on the server, so remote probes are not covered yet.
  Routes under `/api/v1/topology/scans`. See [`docs/topology.md`](docs/topology.md).
- MIB import. A user can give a device a MIB file (SMIv2, with the SMIv1 constructs still in use), see its scalars and
  tables, and have `snmp_custom_oid` and `snmp_custom_table` sensors made for the ones chosen, with names, units,
  scales and state names (with a health where the name says one) filled in from the MIB. Imports resolve against a
  small set of built-in standard modules (condensed rewrites of IETF definitions); no vendor MIB is bundled. The
  reader refuses hostile input: size, token, nesting, name-chain and enumeration limits, with fuzz-style tests and a
  run over a real corpus of about 4,900 vendor MIBs, 99.5 % of which are read. Two routes, `POST
  /api/v1/devices/{id}/mib/inspect` and `.../mib/drafts`, and an **Import from MIB** dialog on the device page. See
  [`docs/mib-import.md`](docs/mib-import.md).
- Vendor SNMP sensors. `snmp_hardware` reads the health of a device's hardware from its vendor's MIB: Cisco
  (environment monitor and entity sensors, with their alarms), Dell iDRAC, HPE iLO and the CPQ array MIB, NetApp,
  Synology and QNAP, and any device with the standard entity sensors; one status, the hottest temperature and a
  count of problem fans, power supplies, voltages and disks, with the parts at fault named. `snmp_cisco_qos` reads
  one class of a Cisco service policy (traffic offered, sent and dropped, drop share and rate), found by name on
  every poll. `snmp_printer` reads Printer-MIB: status, each supply's level, the waste container, paper, alerts and
  the page count. `snmp_environment` reads temperature and humidity probes of APC devices, the standard entity
  sensors and net-snmp sensors. Eight device templates attach them in discovery. The Cisco, Dell and NetApp
  sensors are verified against scripted answers only; the pages say which recordings the others were read against.
  See [`snmp-hardware.md`](docs/sensors/snmp-hardware.md), [`snmp-cisco-qos.md`](docs/sensors/snmp-cisco-qos.md),
  [`snmp-printer.md`](docs/sensors/snmp-printer.md) and [`snmp-environment.md`](docs/sensors/snmp-environment.md).
- The `ssh_script` sensor runs one program that already exists on the monitored machine over SSH and reads its result
  in Probeward's native format or in the incumbent's custom sensor format (JSON or XML), with the parsers of the
  `script` sensor. Only administrators can create it. The command is a fixed absolute path, and each argument is sent
  as one single-quoted word of the one `exec` request, so no parameter can become more than one argument. The server's
  host key has to be pinned (`host_key`) or trust on first use has to be switched on by name, and a sensor that trusts
  on first use says so in every message. It uses the SSH credential and the SSH client of the other SSH sensors. See
  [`docs/sensors/ssh-script.md`](docs/sensors/ssh-script.md) and [scripts](docs/scripts.md).
- The `docker_container` sensor reports the state, health check, restarts, uptime, CPU and memory of one container
  from the Docker Engine API, over TLS on port 2376 with a client certificate. The new `tls_client` credential kind
  (certificate, key and optionally the authority of the daemon's certificate) is inherited as the TLS client
  credential setting. Plain HTTP needs `allow_insecure` on the sensor, is discouraged on its page and is flagged in
  every message. See [`docs/sensors/docker-container.md`](docs/sensors/docker-container.md).
- Two derived sensors that are computed from other sensors instead of being polled. `combined` computes
  channels from chosen channels of other sensors (sum, average, minimum, maximum, or the difference of two) and
  takes its state from its sources and its own limits. `business_process` takes its state from rules over a set
  of sensors ("down when at least two of three are down", "warning when any is") and reports how many of them are
  up, in warning, down and unknown. Both are evaluated by the engine on a simulated-clock-tested path, with
  unknown, paused, stale and deleted sources handled by a setting, circles refused at save time, and pickers in
  the form for the sources and their channels. See [`docs/sensors/combined.md`](docs/sensors/combined.md),
  [`docs/sensors/business-process.md`](docs/sensors/business-process.md) and "Derived sensors" in
  [`docs/architecture.md`](docs/architecture.md).
- AWS CloudWatch sensor `aws_cloudwatch`, with the new `aws` credential kind (access key id, secret access key and an
  optional session token) and its own inherited setting. Requests are signed with SigV4 by a small signer on the hashing
  crates the product already has, and sent over the product's own HTTP client, so certificate checking and pinning work as
  for every other sensor. One `GetMetricData` request reads up to 20 queries (namespace, metric, dimensions, statistic,
  period), one channel each, with unit mapping; a metric with no datapoint in the look-back window is unknown, not zero, and
  `ListMetrics` says whether it exists. The endpoint can be overridden for emulators and VPC endpoints and must be https
  unless asked otherwise. See [`docs/sensors/aws-cloudwatch.md`](docs/sensors/aws-cloudwatch.md).
- Network quality sensors. `ping` gains a `jitter_ms` channel (the mean difference between consecutive round-trip
  times, with a warning-only default limit of 30 ms, so existing ping sensors gain it without a new page).
  `traceroute` finds the path with probes of growing time to live over unprivileged ICMP or UDP sockets on a Linux
  probe, and reports the hop count, whether the target was reached, whether the path changed since the last poll and
  optionally that a named router is on it. `tcp_port_range` tries a list or range of up to 1024 ports with bounded
  concurrency and reports open, closed and filtered counts, checked against the ports that must be open or closed.
  `qos` sends a stream of numbered UDP packets and reports round-trip time, jitter, loss and out-of-order packets,
  and with the new `probeward reflector` command at the other end the delay, jitter and loss of each direction
  (the absolute one-way delays need synchronised clocks, and the page says so). See
  [`docs/sensors/ping.md`](docs/sensors/ping.md), [`traceroute.md`](docs/sensors/traceroute.md),
  [`tcp-port-range.md`](docs/sensors/tcp-port-range.md) and [`qos.md`](docs/sensors/qos.md).
- SNMP trap and syslog receivers, as two new sensor kinds. `snmp_trap` counts the traps and informs (v1, v2c and v3)
  a device sent in a sliding window, with filters on the trap OID and on variable bindings; `syslog` counts syslog
  messages (RFC 3164 and RFC 5424, over UDP and TCP) with filters on facility, severity, program and text. Each can
  leave the state to the channel limits or set the sensor to Warning or Down while a match is in the window. The
  probe (the core's local probe or a remote one) opens UDP 162 and UDP and TCP 514 when the first such sensor is
  polled, matches each message to a device by its source address, keeps a bounded in-memory store with a rate limit
  per source, a byte budget, a retention time and a limit on the devices watched (`PROBEWARD_RECEIVER_*`), and drops
  what nobody watches before reading it. The matches are kept in a new table, `sensor_events` (migration 0011), listed
  on the sensor's page and served at `GET /api/v1/sensors/{id}/events`, and pruned with the timeline. A poll can now
  carry such messages in its result. The ports are `PROBEWARD_TRAP_LISTEN` and `PROBEWARD_SYSLOG_LISTEN`, and port
  162 and 514 need `CAP_NET_BIND_SERVICE` or an unprivileged port. A new `OptionalSnmp` credential requirement lets
  the trap sensor read v3 traps with the inherited SNMPv3 credential. Syslog over TLS is not implemented. See
  [`docs/receivers.md`](docs/receivers.md), [`snmp-trap.md`](docs/sensors/snmp-trap.md) and
  [`syslog.md`](docs/sensors/syslog.md).
- NetFlow, IPFIX and sFlow collectors, as two new sensor kinds. `netflow` reads NetFlow v5, NetFlow v9 and IPFIX (with
  template caches per exporter and observation domain, template expiry and withdrawal, options templates for the sampling
  interval, variable-length and enterprise fields); `sflow` reads sFlow v5 flow samples and counter samples, scaled by the
  sampling rate. The decoders are written for this project and tested with hand-made, truncated, mutated and random
  datagrams. Like the trap and syslog receivers, the probe opens UDP 2055 and 6343 (`PROBEWARD_FLOW_LISTEN`,
  `PROBEWARD_SFLOW_LISTEN`) when the first such sensor is polled and drops what nobody watches before decoding it. A flow
  is never kept: each exporter's traffic is summed per interval into bounded tables by host, conversation and service,
  only the top entries of finished intervals stay in memory (`PROBEWARD_FLOW_*` limits: datagram rate, exporters, keys,
  entries, retention, bytes), and the database receives channel values and one summary event of who talked per poll. A
  sensor covers a device or one interface in one direction and reports traffic, packets, flows, the top source,
  destination, conversation and service as rates and shares, the TCP, UDP, ICMP and other split, active sources, the
  time since the last flow, and drops, losses and unreadable datagrams, all with limits. The sensor's page lists the
  summaries as "Who talked". See [`architecture.md`](docs/architecture.md#flow-collectors),
  [`netflow.md`](docs/sensors/netflow.md) and [`sflow.md`](docs/sensors/sflow.md).
- Four industrial protocol sensors. `mqtt_broker` connects to an MQTT broker (plain or TLS, with the `login`
  credential if told to) and reports the connect time and, optionally, the round trip of a message published to the
  broker and received back. `mqtt_topic` subscribes to a topic and reports whether a message arrived, how long it
  took, whether it was retained, the number in it (the payload, or a value at a JSON path, with a scale) and its age
  when the payload carries a time. `modbus` reads holding or input registers, coils or discrete inputs of a Modbus TCP
  device by unit id and address, decoded as 16-bit or 32-bit integers or floats in either word order with a scale and
  an offset, and never writes. `opcua` reads the server state and the values of the nodes you name from an OPC UA
  server with security None and an anonymous user; secured policies are not implemented, and the page says why. The
  MQTT and OPC UA clients and the Modbus client are written in the sensors crate with no new dependency, and MQTT over
  TLS follows the web sensors' pinning rules. See [`docs/sensors/mqtt-broker.md`](docs/sensors/mqtt-broker.md),
  [`mqtt-topic.md`](docs/sensors/mqtt-topic.md), [`modbus.md`](docs/sensors/modbus.md) and
  [`opcua.md`](docs/sensors/opcua.md).
- Two web sensors. `http_transaction` runs a sequence of HTTP steps as one test: cookies are kept between them,
  values taken from one answer (a header, a JSON value, a regular expression match, a form input or a parameter of
  the `Location` header) are used in later steps, a form on the previous page can be submitted, and every step is
  checked for its status and content. It reports the time of each step and in total and which step failed, and
  can sign in with the inherited `login` credential, for example through an authorisation code flow, without the
  password ever being a parameter. It sends only to the device it is on, and only administrators can attach it.
  `http_page_load` fetches a page and the stylesheets, scripts, images and frames it references, with bounded
  concurrency and limits on the number and total size of assets, and reports the total time, the slowest asset,
  the asset count, the bytes and the failed assets. It does not run JavaScript. The web client gained a generic
  request body and the `PUT` and `PATCH` methods. See [`docs/sensors/http-transaction.md`](docs/sensors/http-transaction.md)
  and [`docs/sensors/http-page-load.md`](docs/sensors/http-page-load.md).
- Six mail and file transfer sensors. `smtp`, `imap` and `pop3` connect (plain, STARTTLS or STLS, or TLS from the
  first byte), check the greeting, optionally sign in, report the response time and the days the certificate
  lasts, and for IMAP and POP3 count the messages. `mail_roundtrip` sends a tagged message over submission, finds
  it over IMAP or POP3, reports the time it took and deletes it, along with the leftovers of earlier failed runs.
  `ftp` (explicit or implicit FTPS, passive or active) and `sftp` (over the SSH session and credential of the other
  SSH sensors) sign in and optionally check a file's existence, size and age, or count the files of a folder. A new
  `login` credential kind (user name and password) and a `login_credential` setting, inherited like the others,
  carry the login of the mail and FTP sensors. See [`docs/sensors/smtp.md`](docs/sensors/smtp.md),
  [`imap.md`](docs/sensors/imap.md), [`pop3.md`](docs/sensors/pop3.md),
  [`mail-roundtrip.md`](docs/sensors/mail-roundtrip.md), [`ftp.md`](docs/sensors/ftp.md) and
  [`sftp.md`](docs/sensors/sftp.md).
- Five network protocol sensors. `ldap` binds anonymously or with an account over plain LDAP, StartTLS or LDAPS,
  runs a search with a base, filter and scope, and reports the response time, the number of entries, whether an
  attribute has an expected value and, over TLS, the days until the certificate expires, with the same pinning and
  `verify_tls` rules as the web sensors. `radius` logs in with PAP or CHAP and reports the answer, with the healthy
  answer configurable so that a deliberately refused login can be the check. `ntp` reports a server's offset from the
  probe's clock, its delay, stratum and leap state. `dhcp` broadcasts a DISCOVER, never a REQUEST, and reports the
  offer, its server and its time; it needs UDP port 68, and the page says what the probe has to be allowed.
  `sip` sends OPTIONS over UDP, TCP or TLS and reports the status code and time. A new credential kind, `radius`
  (shared secret, user name and password), has its own inherited setting, `radius_credential`. The LDAP sensor
  takes its bind login from the secret credential as `bind name:password`. See
  [`docs/sensors/ldap.md`](docs/sensors/ldap.md), [`radius.md`](docs/sensors/radius.md),
  [`ntp.md`](docs/sensors/ntp.md), [`dhcp.md`](docs/sensors/dhcp.md) and [`sip.md`](docs/sensors/sip.md).
- Three Hyper-V sensors over WinRM and native WMI, read from the host with nothing in the guests, from
  `root\virtualization\v2`. `win_hyperv_host` reports the management service, the host's health, how many
  virtual machines exist, run and are unhealthy, the hypervisor's own processor load (not the root operating
  system's) and memory. `win_hyperv_vm` reports one machine's state, health, uptime, load, memory, heartbeat and,
  when replication is set up, its health and age. `win_hyperv_storage` reports the virtual disks' file sizes,
  the sizes they may grow to (known while a machine runs), missing files and the free space on the volumes
  behind them; fragmentation is not available to a query and is not reported. The Windows device template adds
  the host and disk sensors when the management service is installed and one machine sensor for each machine,
  through a new `windows_hyperv_vms` expansion. See [`docs/sensors/win-hyperv-host.md`](docs/sensors/win-hyperv-host.md),
  [`win-hyperv-vm.md`](docs/sensors/win-hyperv-vm.md) and [`win-hyperv-storage.md`](docs/sensors/win-hyperv-storage.md).
- Three Windows sensors over WinRM and native WMI for server roles. `win_iis` reports the state of the web
  service and the process activation service, the connections and the requests, bytes and not-found errors per
  second of one site or all of them, and how many application pools are not running. `win_sqlserver` reads
  the default SQL Server instance from its own performance counters, with no database login: service state,
  batch requests, user connections, buffer cache hit ratio, page life expectancy, deadlocks, blocked processes
  and whether the databases you list are online. `win_ad_replication` reads the inbound replication links of
  a domain controller (`MSAD_ReplNeighbor`): failing links, the count of failures in a row, the error code and
  how long ago the oldest link last succeeded, for every partner or one. The Windows device template adds
  the first two when the role's service is installed and one replication sensor for each partner, through a new
  `windows_service` condition and a `windows_replication_partners` expansion. See
  [`docs/sensors/win-iis.md`](docs/sensors/win-iis.md), [`docs/sensors/win-sqlserver.md`](docs/sensors/win-sqlserver.md)
  and [`docs/sensors/win-ad-replication.md`](docs/sensors/win-ad-replication.md).
- Kerberos is now tested against the key distribution centre and WinRM service of a Windows Server 2022
  domain controller, not only against MIT Kerberos.
- VMware vSphere sensors, over the vSphere Web Services API with a read-only account, from an ESXi host (the free
  edition included) or from vCenter. `vmware_host` reports whether a host is connected, the health vSphere gives it,
  CPU, memory, uptime and maintenance mode; `vmware_vm` reports a machine's power state, health, CPU, memory, disk
  space and the disk and network rates; `vmware_datastore` reports whether a datastore is accessible, how full it is
  and how much of it the thin disks could still claim. They need a new credential kind, `vsphere` (user name and
  password), inherited through a new `vsphere_credential` setting. Discovery recognises the API on port 443 and,
  given a `vsphere` credential, proposes a sensor for each connected host, each datastore and each powered-on
  machine, pinned to the certificate it saw. The tests start the vSphere simulator `vcsim` in a container. See
  [`docs/sensors/vmware.md`](docs/sensors/vmware.md).
- Three database query sensors: `postgres_query`, `mysql_query` (MySQL and MariaDB) and `mssql_query` (SQL Server, with
  a SQL login or a Windows account over NTLM). Each connects, runs one read-only query of your own and reports the
  response time, the number of rows and one value from the first row, which can be held to limits or required to
  equal an expected value. The query runs in a read-only transaction where the engine has one, is checked to be a
  single read-only statement, and is bounded by the poll's timeout and a row limit. TLS follows the web sensors'
  rules: the system trust store, `verify_tls`, or a pinned `tls_fingerprint`. The login is a `secret` credential
  holding `user:password`, and only administrators can attach the sensors. See
  [`docs/sensors/postgres-query.md`](docs/sensors/postgres-query.md),
  [`docs/sensors/mysql-query.md`](docs/sensors/mysql-query.md) and
  [`docs/sensors/mssql-query.md`](docs/sensors/mssql-query.md).
- Two Windows sensors, over WinRM and native WMI. `win_perf` reads named properties of one performance counter
  instance from a `Win32_PerfFormattedData_*` or `Win32_PerfRawData_*` class, with the channel name and unit
  you choose, and turns cumulative raw counters into a rate per second or a percentage between two polls
  (unknown for the first poll and after a counter reset). `win_wql` runs a WQL `SELECT` of your own, in any
  namespace, and maps numeric properties of the first row, or of the row a key property picks, to channels,
  with a value map and an expected value. It accepts one plain `SELECT` and nothing else, and only
  administrators can attach it. See [`docs/sensors/win-perf.md`](docs/sensors/win-perf.md) and
  [`docs/sensors/win-wql.md`](docs/sensors/win-wql.md).
- The sensor form shows a list of objects (counters, channels, a value map) as JSON text, so the kinds that take
  one can be created from the interface.
- Two Windows sensors over WinRM: `win_process` counts the processes that match an image name or a regular
  expression (on the name or the command line) and reports their working set and their CPU use between two
  polls, and `win_file` checks that a file or a folder exists and reports its size and age, and for a folder the
  number of files, optionally matching a name filter, and the age of the newest. By default a missing item, an
  empty folder, a missing process or a newest file older than two days is an error, which suits "did the backup
  run". See [`docs/sensors/win-process.md`](docs/sensors/win-process.md) and
  [`docs/sensors/win-file.md`](docs/sensors/win-file.md).
- **New credential** beside the credential picker in a node's settings, for administrators: add a credential of a
  fitting kind without leaving the page, then save it on the node.
- **Don't show again** on the warning that no heartbeat destination is set, for administrators. The choice is
  stored on the server and applies to everyone; Settings, Global brings the warning back, and so does saving
  a heartbeat and removing it later.
- Certificate expiry on the HTTP status and content sensors: over HTTPS they report `cert_days_remaining` and
  `chain_days_remaining`, with the meaning and the limits of the TLS certificate sensor (warning below 21 days,
  error below 7), read from the connection of the first request, also when `verify_tls` is off or a pin is
  set. Over plain HTTP the channels are absent. `check_certificate: false` turns them off. See
  [`docs/sensors/http-status.md`](docs/sensors/http-status.md#certificate-expiry).
- Optional export of Probeward's own logs, metrics and traces to an OpenTelemetry collector over OTLP/HTTP
  (protobuf), for the core and for remote probes. Off unless `OTEL_EXPORTER_OTLP_ENDPOINT` is set: nothing is
  created and no connection is made otherwise. Standard `OTEL_*` variables, `PROBEWARD_OTEL_SIGNALS` to choose
  the signals, parent-based sampling at one trace in a hundred by default, bounded queues that drop the oldest
  data and count it, one log line when export fails and one when it recovers, a line on the system status
  page, and no credential, token, URL path or query ever exported. See [`docs/telemetry.md`](docs/telemetry.md).
  `deploy/compose.telemetry.yml` adds a collector to try it with.
- Export and import of the tree as files, for configuration kept in Git: a deterministic YAML format in a
  directory or a single file, ids that keep history across renames and moves, references by name, no secrets
  ever, an import that shows a plan before it changes anything and applies exactly that plan in one
  transaction, `prune` and `clone`, `probeward admin export` and `import`, and Export and Import in the UI. See
  [`docs/export-import.md`](docs/export-import.md).
- Names and units for channels that are only known at run time: script and plugin channels, push
  values, and the channels a Prometheus, REST or custom SNMP sensor's parameters define. They come
  from the parameters, the sensor kind's template or what the polls reported, and show in the
  channel table, graphs, tree rows and limits editor. See [`docs/sensors`](docs/sensors/README.md).
- deb packages for Debian and Ubuntu on amd64 and arm64, built in containers from a static binary,
  with a hardened systemd unit, a service user, an environment file and a vault key created on first
  installation that upgrades and removal never touch. See [`docs/install.md`](docs/install.md).
- Release tooling: `just deb`, `just release-artifacts` and a GitHub Actions workflow that builds
  and attaches the artefacts to a tagged release. See [`docs/releasing.md`](docs/releasing.md).
- Rollups of scan history into 5-minute and hourly buckets, with late samples folded in and
  separate retention for each resolution, and long-term graphs with a range picker, the resolution
  shown and availability. `probeward admin rollup` runs the job to completion.
- Personal API tokens for scripts, and HTTP push sensors: a job or script reports its result to the
  sensor's URL, and silence becomes staleness.
- Windows monitoring without an agent over WinRM, with NTLMv2 and Kerberos, sessions and tickets
  kept between polls, a Windows credential kind inherited down the tree, a Windows device template
  and WinRM discovery. Sensors: `win_cpu`, `win_memory`, `win_disk`, `win_service`, `win_services`,
  `win_eventlog`, `win_uptime`, `win_update_age`. Set-up with read-only accounts and a group policy
  is described in [`docs/setup/windows-winrm.md`](docs/setup/windows-winrm.md).
- Windows network adapter traffic (`win_net`) and disk activity (`win_disk_io`) sensors, read over WinRM or native
  WMI without SNMP or an agent: traffic in and out, errors, discards, link speed and utilisation of one adapter,
  and read and write throughput, operations, queue length and busy time of one logical or physical disk. Rates are
  averages between two polls from the raw performance counters, unknown for the first poll and across a counter
  reset or a restart. Discovery adds one `win_net` sensor for each connected physical adapter of a Windows host.
  See [`docs/sensors/win-net.md`](docs/sensors/win-net.md) and
  [`docs/sensors/win-disk-io.md`](docs/sensors/win-disk-io.md).
- More sensors: `dns`, `http_content`, `snmp_disk`, `snmp_custom_oid`, `snmp_custom_table`,
  `snmp_ups`, `ssh_memory`, `ssh_inodes`, `ssh_systemd`, `ssh_process`, `proxmox_node`,
  `proxmox_guest`, `proxmox_storage`, `redfish`, `script`,
  `nagios_plugin`, `prometheus` and `rest_json`. Each has a page under
  [`docs/sensors/`](docs/sensors/README.md).
- A secret credential kind for API tokens and passwords of web-based sensors, and one directory
  (`PROBEWARD_SCRIPT_DIR`) from which administrators may let the script and Nagios plugin sensors run
  programs. See [`docs/scripts.md`](docs/scripts.md).
- Contribution, security and conduct documents, issue and pull request templates, and a check for
  broken links between documents (`just docs-check`).
- A `templates` volume in the Compose reference installation, mounted at `/var/lib/probeward/templates`
  with `PROBEWARD_TEMPLATE_DIR` set to it, so device templates survive recreating the container and
  upgrades. `backup.sh` archives it as `templates.tar` and `restore.sh` puts it back.
- `install.sh --with-librenms TAG` downloads that LibreNMS release from GitHub at the administrator's
  request, prints its SHA-256 (checked against `--librenms-sha256 HEX` when given), and imports its device
  definitions into the templates volume; run it again with a newer tag to re-import. Probeward still ships
  nothing from LibreNMS. See [`docs/librenms-import.md`](docs/librenms-import.md).

### Changed

- Settings, System and the status API report the version of the build (`0.3.0-dev.412` for a build of the main
  branch) and no longer only the workspace version.
- `compose.probes.yml` no longer mounts `deploy/probe-binaries` into the container: the published image has the
  probe binaries built in. An installation that filled that directory by hand mounts it with an override file.
- A pre-release deb package carries a Debian pre-release version (`0.3.0~rc.1`), which sorts before its release.

- A new icon, an asymmetric green sunburst, replaces the amber rings as the favicon of the product and of
  the documentation site, and replaces the amber dot beside the name in the sidebar and on the sign-in pages.
- A right click on the sunburst selects the piece as well as opening its menu.
- The status filter buttons are no longer shown above the sunburst, whose legend already counts each state. The
  list keeps them.
- Native WMI connects to the device's address and no longer to its host name, which Windows resolved on
  its own, so a host name could send the credential's NTLM login to a machine outside the credential's
  allowed ranges. Nor does the host name make a target the probe's own machine any more; only a loopback
  address or one of the machine's addresses does. See [`docs/setup/windows-wmi.md`](docs/setup/windows-wmi.md).

- The web server template no longer proposes a separate TLS certificate sensor for port 443: its HTTPS check
  reports the certificate itself, so one certificate does not page twice. Existing sensors are not changed, and
  an existing HTTPS check now reports its certificate too; where a device already has a `tls_cert` sensor for
  the same port, remove it or set `check_certificate: false` on the HTTPS check. `tls_cert` stays for TLS
  services that are not HTTP. See [`docs/sensors/tls-cert.md`](docs/sensors/tls-cert.md#when-to-use-it).
- The sensor catalogue lists 39 sensor kinds, up from 10.
- Certificate pinning: a `tls_fingerprint` parameter on the HTTP status and content, REST JSON, Prometheus,
  Redfish and Proxmox sensors accepts exactly one certificate by its SHA-256 fingerprint, whatever its chain, dates or
  name say. A mismatch shows the presented and the pinned fingerprint. See
  [`docs/certificate-pinning.md`](docs/certificate-pinning.md).
- Discovery with a Proxmox VE API token: a `secret` credential can be offered to a discovery job, and a host whose
  port 8006 answers as Proxmox is read for nodes, guests and storages and proposed with its certificate pinned.
  Proposed sensors can be listed but not selected (stopped guests, templates), and `apply` creates them only when
  named in `include`.
- Sensors `proxmox_backup` (age and size of the newest backup, failed backup jobs, guests with no backup) and
  `proxmox_cluster` (quorum and nodes online; a single node reads as healthy and standalone). The backup sensor works from the
  backup task history and logs, because a `PVEAuditor` token cannot see backup volumes; both were run against a real
  host. Only the clustered answers are hand-written fixtures.
- Discovery no longer proposes a tmpfs such as `/tmp` as an SNMP disk. The SNMP setup page warns that
  `net-snmp-create-v3-user` adds an unrestricted `rouser` line that lets the user read everything without privacy.
- A notice, in the device form and in the Windows documentation, that native WMI against other Windows machines
  with a device credential is not yet verified.
- The Proxmox sensors were checked against a Proxmox VE 9.1 host and the Linux sensors against Debian 13,
  Alpine 3.24 and Rocky Linux 10 containers on it, and their fixtures are now recordings. A virtual machine
  no longer reads as 0 B of disk used; refusals carry Proxmox's explanation; a token without `Sys.Audit` is
  told what it lacks; the node sensor reads the root disk; a guest's CPU has no error limit; a failed
  certificate check says what to do; the process sensor works on BusyBox, with its CPU unknown, and the
  systemd sensor says when a target has no systemd; discovery recognises port 8006. See
  [`docs/sensors/proxmox.md`](docs/sensors/proxmox.md).
- A Windows device only proposes service sensors for server roles, and a summary sensor covers the
  automatic services that are not running.
- Applying discovery no longer merges into a device the caller may not change. A user without `administer`
  who scans the address of a device in another branch is refused that address, and the preview marks it as
  outside their access without naming the device or listing its sensors. See
  [`docs/access-control.md`](docs/access-control.md).

### Fixed

- The deb and Windows build containers install the UI's dependencies again: they did not copy `pnpm-workspace.yaml`,
  whose overrides the lock file was made with, so `just release-artifacts` stopped with a lock file mismatch.
- `snmp_ups` and discovery, checked against recordings of real UPSes: APC management cards that serve only the
  PowerNet MIB are read (they were refused, and discovery did not offer the sensor for them); the load of a
  three-phase UPS whose agent does not count its output lines is the busiest phase's, not the first's; a battery
  temperature of 0, which several agents answer for a missing probe, is unknown. The verification table is in
  [`docs/sensors/snmp-ups.md`](docs/sensors/snmp-ups.md). A design note records why there is no Oracle query
  sensor yet: [`docs/sensors/oracle-query.md`](docs/sensors/oracle-query.md).
- The reference installation can be opened by IP address: the TLS handshake failed because clients send no
  server name for an address. On an existing installation, update the files and run
  `docker compose up -d --force-recreate caddy`.
- The reference installation starts inside a user namespace (unprivileged LXC, rootless Docker): the ping group
  range now names only the container's group id.

### Security

- A device's host name could send an inherited credential somewhere its allowed address ranges never
  checked: web sensors put the host name in the URL, and a host name that was an IP address (in any spelling,
  or behind `user@`) made the connection go there instead of to the stored address. Host names must now be
  plain DNS names, checked in the API, in configuration import and again by every web sensor before it
  sends anything, and the web clients refuse a request whose URL could connect anywhere but the stored
  address. A device already saved with such a host name fails its web sensors as a configuration error
  until the host name is corrected. See [`docs/access-control.md`](docs/access-control.md).
- The deb package's configure step no longer follows links in `/var/lib/probeward`, which the service
  user owns. Code running as that user could link the vault key or its directory to a system file and
  have the next upgrade give that file to the service user. The package now locks the vault directory
  before it checks or creates the key, and refuses to go on when it finds a link, a key that is not a
  regular file or one with a second hard link. See [`docs/install.md`](docs/install.md#the-vault-key).

## [0.1.0] - 2026-11-28

Milestone M1, the single-site pilot. It was an internal pilot build, not a public release.

### Added

- A Linux core with the web interface embedded and one local probe, serving a REST API described by
  OpenAPI.
- The ten pilot sensors: ping, TCP port, HTTP status, TLS certificate expiry, SNMP interface
  traffic, SNMP CPU, SNMP memory, SNMP uptime, Linux disk space over SSH and Linux load over SSH.
- A tree of probes, groups, devices and sensors; settings that inherit down the tree and show their
  source; limits; device master checks and dependencies, with suppression of dependent alerts.
- Incidents that open after a configurable number of failing polls, repeat while unacknowledged and
  close on recovery, with notifications by email, webhook, Discord and Telegram, retried with
  backoff and recorded. Webhooks carry a documented, schema-described payload and an optional
  signature.
- Subnet discovery with ICMP, TCP banners and SNMP fingerprinting, and templates that propose
  sensors; instant controls (scan now, acknowledge, pause, simulate error); an audit log.
- A credential vault: credentials are encrypted under a master key kept in a file outside the
  database; local users with roles and optional TOTP two-factor login; session limits and a login
  throttle.
- A heartbeat URL that is fetched only while Probeward can actually alert, so an outside service
  notices when it cannot.
- A reference installation with Docker Compose, PostgreSQL 18 and Caddy, with backup and restore
  scripts and a recorded restore rehearsal.
- Documentation: install, first alert, sensors, configuration, security, backup and restore.

[Unreleased]: https://github.com/Probeward/probeward/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Probeward/probeward/releases/tag/v0.1.0
