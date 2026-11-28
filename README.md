# Probeward

Probeward is open-source network and infrastructure monitoring for the on-premises sysadmin. It keeps a
tree of probes, groups, devices and sensors whose settings inherit downwards, finds devices on a subnet
and proposes sensors for them, and notifies you when a sensor fails and again when it recovers. It is one
binary plus PostgreSQL 18, with its own web interface and REST API, under the AGPL, with no sensor limits
and no paid edition.

![The overview: a sunburst of the whole estate, coloured by status](ui/e2e/screenshots/sunburst-dark.png)

## What it monitors

Nothing is installed on the monitored machines. Probeward reads them over the protocols they already speak.

| Area | Sensors |
| :--- | :--- |
| Basics | ping, TCP port, DNS, HTTP status and content, TLS certificate expiry |
| SNMP v2c and v3 | interface traffic, CPU, memory, disk, uptime, UPS, any OID or table |
| Linux over SSH | load, memory, disk, inodes, systemd unit, process |
| Windows over WinRM, or native WMI from a Windows probe | CPU, memory, disk, services, event log, uptime, update age |
| Proxmox VE | node, guest, storage, cluster quorum, age of the last successful backup task |
| Hardware | Redfish health |
| Your own checks | scripts, unchanged Nagios plugins, Prometheus exporters, JSON over REST, HTTP push |

[Remote probes](docs/probes.md), on Linux or Windows, dial out to the core and poll sites behind NAT.

## Why try it

- **Small to run.** One static binary and a PostgreSQL 18 database. A Compose file with Caddy for HTTPS,
  or a deb package with a hardened systemd unit.
- **An overview you can read.** The tree page is a [sunburst](docs/overview.md) of the whole estate,
  coloured by status, that you zoom into.
- **Alerting with calendars.** Incidents, reminders and recoveries by email, webhook, Discord and Telegram,
  with [notification schedules and maintenance windows](docs/schedules-and-maintenance.md).
- **Access for a team.** [Single sign-on](docs/sso.md) with OpenID Connect, and
  [roles scoped to a part of the tree](docs/access-control.md), for people and API tokens alike.
- **Your configuration as files.** [Export and import the tree as YAML](docs/export-import.md) and keep
  it in Git. [Import device definitions from LibreNMS](docs/librenms-import.md).
- **Watchable itself.** Optional [OpenTelemetry export](docs/telemetry.md) of logs, metrics and traces,
  off unless you name an endpoint.

## Quick start

With Docker and the Compose plugin (v2.20 or later) on a Linux host:

```sh
git clone https://github.com/Probeward/probeward.git
cd probeward/deploy
./install.sh
```

The script writes `deploy/.env` with a random database password, builds the image, starts PostgreSQL,
Probeward and Caddy, and prints the URL (`https://localhost` by default). Open it, create the first
administrator, and follow [your first alert](docs/first-alert.md). The first build takes several
minutes.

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

Version 0.3.0, not yet released. The [changelog](CHANGELOG.md) lists what is in it and the
[product requirements](PRD.md) what is still to come. Migrations only go forward, so take a backup
before you [upgrade](docs/upgrade.md).

What is known to be missing or unproven:

- Native WMI from a Windows probe to *another* machine is [not yet verified](docs/setup/windows-wmi.md#not-yet-verified).
  Use WinRM for remote Windows hosts.
- Kerberos has been tested against an MIT Kerberos lab, not against Active Directory. The UPS sensor has
  only been tested against scripted answers.
- Proxmox was checked against a single node. Clusters of several nodes and shared storage were not available.
- The ARM64 builds have not been run on real hardware. Release signing has not yet run on a real release,
  and there is no apt repository.
- The [capacity figures](docs/capacity.md) come from five-minute runs on one machine with simulated polls.

## Documentation

The documentation will be published at <https://probeward.github.io/probeward/>. Until then, read it here:

1. [Install](docs/install.md), [your first alert](docs/first-alert.md) and [configuration](docs/configuration.md)
2. [Sensors](docs/sensors/README.md), and the target set-up for [SNMP](docs/setup/snmp.md),
   [Linux over SSH](docs/setup/linux-ssh.md) and Windows over [WinRM](docs/setup/windows-winrm.md) or
   [WMI](docs/setup/windows-wmi.md)
3. [Remote probes](docs/probes.md) and [Windows probes](docs/probes-windows.md)
4. [Security](docs/security.md), [backup and restore](docs/backup-restore.md), [upgrade](docs/upgrade.md)
5. [API](docs/api.md): OpenAPI at `/api/v1/openapi.json` on a running instance, rendered at `/api/docs`
6. [Architecture](docs/architecture.md), for contributors

## Contributing

Bug reports, device recordings and patches are welcome. [`CONTRIBUTING.md`](CONTRIBUTING.md) covers building,
testing, adding a sensor and the sign-off every commit needs. Report security problems privately, as
[`SECURITY.md`](SECURITY.md) describes. Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).

## Licence

AGPL-3.0-only; see [`LICENSE`](LICENSE). Scripts and templates you write for your own installation are your
own work and not covered by it. The packages and release artefacts list the licences of the libraries
Probeward contains.
