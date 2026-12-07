# Probeward - agentless monitoring tool

[![CI](https://github.com/Probeward/probeward/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Probeward/probeward/actions/workflows/ci.yml)
[![Nightly security scan](https://github.com/Probeward/probeward/actions/workflows/nightly-security.yml/badge.svg?branch=main)](https://github.com/Probeward/probeward/actions/workflows/nightly-security.yml)
[![Documentation](https://github.com/Probeward/probeward/actions/workflows/docs.yml/badge.svg?branch=main)](https://probeward.github.io/probeward/)
[![Licence: AGPL-3.0-only](https://img.shields.io/badge/licence-AGPL--3.0--only-blue)](LICENSE)
[![Rust 2024](https://img.shields.io/badge/rust-2024_edition-orange)](Cargo.toml)
[![PostgreSQL 18](https://img.shields.io/badge/PostgreSQL-18-336791)](docs/install.md)
[![Discord](https://img.shields.io/badge/Discord-join-5865F2?logo=discord&logoColor=white)](https://discord.gg/2xvpH5K9Kq)
[![Reddit](https://img.shields.io/badge/Reddit-r%2FProbeward-FF4500?logo=reddit&logoColor=white)](https://www.reddit.com/r/Probeward)

Probeward is an open-source **agentless** network and infrastructure monitoring tool. It keeps a
tree of probes, groups, devices and sensors whose settings inherit downwards, finds devices on a subnet
and proposes sensors for them, and notifies you when a sensor fails and again when it recovers. It is one
binary plus PostgreSQL 18, with its own web interface and REST API, under the AGPL, with no sensor limits
and no paid edition.

![The overview: a sunburst of the whole estate, coloured by status](ui/e2e/screenshots/sunburst-dark.png)

## What it monitors

Nothing is installed on the monitored machines. Probeward reads them over the protocols they already speak.

| Area | Sensors |
| :--- | :--- |
| Network | ping with jitter, TCP port and port range, traceroute, UDP quality (round trip, jitter, loss), DNS |
| Web | HTTP status and content, multi-step HTTP transactions, full page load with every stylesheet, script and image, TLS certificate expiry |
| Network services | LDAP, RADIUS, NTP, DHCP, SIP |
| Mail and file transfer | SMTP, IMAP, POP3, a mail round trip, FTP, SFTP |
| SNMP v2c and v3 | interface traffic, CPU, memory, disk, uptime, UPS, hardware health, printers, temperature and humidity probes, Cisco QoS classes, any OID or table, with [sensors drafted from the device's MIB](docs/mib-import.md) |
| Linux over SSH | load, memory, disk, inodes, systemd unit, process, your own scripts |
| Windows over WinRM, or native WMI from a Windows probe | CPU, memory, disk space and I/O, network, services, event log, uptime, update age, performance counters, WQL, processes, files |
| Windows server roles | IIS, SQL Server, Active Directory replication, Hyper-V host, virtual machines and virtual disks |
| Databases | PostgreSQL, MySQL and MariaDB, SQL Server: a read-only query and its values |
| Virtualisation and containers | Proxmox VE node, guest, storage, cluster quorum and backups; VMware vSphere host, virtual machine and datastore; Docker containers; Kubernetes clusters, pods, volume claims and cron jobs |
| Cloud | AWS CloudWatch metrics |
| Hardware | Redfish health |
| Industrial and IoT | MQTT broker and topic, Modbus TCP, OPC UA |
| Received, not polled | SNMP traps, syslog, NetFlow, IPFIX and sFlow, HTTP push |
| Built from other sensors | combined sensors and business processes |
| Your own checks | scripts, unchanged Nagios plugins, Prometheus exporters, JSON over REST |

And much, much more: 97 sensor kinds in all, most of them proposed for you by [discovery](docs/first-alert.md).
The [sensor catalogue](docs/sensors/README.md) lists each one, what it reads and how it was tested.

[Remote probes](docs/probes.md), on Linux or Windows, dial out to the core and poll sites behind NAT.

The [Warden](docs/warden.md) is an optional process beside a probe: when an incident opens, a coding harness
investigates the hosts over SSH through a broker that holds the credentials, writes a report and, if you allow it,
proposes one action from your playbook for you to approve.

[Topology](docs/topology.md) reads the LLDP, CDP and MAC tables of your switches over SNMP and proposes which device sits
behind which, so an outage upstream pages once. You accept the proposals; nothing is applied by itself.

## Why try it

- **Small to run.** One static binary and a PostgreSQL 18 database. A Compose file with Caddy for HTTPS,
  or a deb package with a hardened systemd unit.
- **An overview you can read.** The tree page is a [sunburst](docs/overview.md) of the whole estate,
  coloured by status, that you zoom into.
- **Alerting with calendars.** Incidents, reminders and recoveries by email, webhook, Discord, Telegram,
  Slack and Microsoft Teams, with [notification schedules and maintenance windows](docs/schedules-and-maintenance.md).
- **Access for a team.** [Single sign-on](docs/sso.md) with OpenID Connect, and
  [roles scoped to a part of the tree](docs/access-control.md), for people and API tokens alike.
- **Your configuration as files.** [Export and import the tree as YAML](docs/export-import.md) and keep
  it in Git. [Import device definitions from LibreNMS](docs/librenms-import.md).
- **Watchable itself.** Optional [OpenTelemetry export](docs/telemetry.md) of logs, metrics and traces,
  off unless you name an endpoint.

## Quick start

On a Linux host, as root. Add `--install-docker` if the host has no Docker yet:

```sh
curl -fsSL https://github.com/Probeward/probeward/releases/latest/download/install.sh \
    | sudo sh -s -- --domain 192.168.1.200
```

Give `--domain` the address you will open it at from your own machine: the server's IP address, as here,
or its DNS name. The command downloads the release's Compose files into `/opt/probeward`, writes `.env` with
a random database password, pulls the image, starts PostgreSQL, Probeward and Caddy, and prints the URL (here
`https://192.168.1.200`). Nothing is built on the host. For an IP address or an internal name Caddy makes its
own certificate, so the browser asks you to accept it once; a public DNS name gets a real certificate. Open
the URL, create the first administrator, and follow [your first alert](docs/first-alert.md).

Until the first release is tagged, use the builds of the main branch: the same command with
`releases/download/edge/install.sh`. Running the command again updates; `--auto-update daily` makes the
installation update itself, and `--probes` turns on the listener for [remote probes](docs/probes.md), which
install with one command too. [Install](docs/install.md#quick-install) has the options, and how to build
from a checkout instead.

With the deb package on Debian 13 or Ubuntu 24.04, given a PostgreSQL 18 database:

```sh
sudo apt install ./probeward_<version>_amd64.deb
sudoedit /etc/probeward/probeward.env      # set PROBEWARD_DATABASE_URL and PROBEWARD_PUBLIC_URL
sudo systemctl enable --now probeward
```

No release has been published yet, so build the package with `just deb` (Docker is all it needs). The
server listens on `127.0.0.1:8080` and expects a reverse proxy for TLS.
[Install](docs/install.md#install-with-the-deb-package) covers the database, the proxy and the vault key.

## Status

Version 0.3.0, not yet released. The [changelog](CHANGELOG.md) lists what is in it. Migrations only go forward, so take a backup
before you [upgrade](docs/upgrade.md).

What is known to be missing or unproven:

- Native WMI from a Windows probe to *another* machine is [not yet verified](docs/setup/windows-wmi.md#not-yet-verified).
  Use WinRM for remote Windows hosts.
- The UPS sensor has been tested against scripted answers and recordings, not a live UPS.
- Proxmox was checked against a single node. Clusters of several nodes and shared storage were not available.
- The ARM64 builds have not been run on real hardware. Release signing has not yet run on a real release,
  and there is no apt repository.
- The [capacity figures](docs/capacity.md) come from five-minute runs on one machine with simulated polls.

## Documentation

The documentation is published at <https://probeward.github.io/probeward/>. The same pages are in [`docs/`](docs/) in this repository.

1. [Install](https://probeward.github.io/probeward/install.html), [your first alert](https://probeward.github.io/probeward/first-alert.html) and [configuration](https://probeward.github.io/probeward/configuration.html)
2. [Sensors](https://probeward.github.io/probeward/sensors/README.html), and the target set-up for [SNMP](https://probeward.github.io/probeward/setup/snmp.html),
   [Linux over SSH](https://probeward.github.io/probeward/setup/linux-ssh.html) and Windows over [WinRM](https://probeward.github.io/probeward/setup/windows-winrm.html) or
   [WMI](https://probeward.github.io/probeward/setup/windows-wmi.html)
3. [Remote probes](https://probeward.github.io/probeward/probes.html) and [Windows probes](https://probeward.github.io/probeward/probes-windows.html)
4. [Device templates](https://probeward.github.io/probeward/templates.html) and [LibreNMS import](https://probeward.github.io/probeward/librenms-import.html)
5. [Security](https://probeward.github.io/probeward/security.html), [backup and restore](https://probeward.github.io/probeward/backup-restore.html), [upgrade](https://probeward.github.io/probeward/upgrade.html)
6. [API](https://probeward.github.io/probeward/api.html): OpenAPI at `/api/v1/openapi.json` on a running instance, rendered at `/api/docs`
7. [Architecture](https://probeward.github.io/probeward/architecture.html), for contributors

## Contributing

Bug reports, device recordings and patches are welcome. [`CONTRIBUTING.md`](CONTRIBUTING.md) covers building,
testing, adding a sensor and the sign-off every commit needs. Report security problems privately, as
[`SECURITY.md`](SECURITY.md) describes. Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).

## Licence

AGPL-3.0-only; see [`LICENSE`](LICENSE). Scripts and templates you write for your own installation are your
own work and not covered by it. The packages and release artefacts list the licences of the libraries
Probeward contains.
