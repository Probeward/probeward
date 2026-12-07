---
layout: home
title: Probeward
hero:
  name: Probeward
  text: Agentless monitoring from the server room to the cloud
  tagline: One binary and PostgreSQL 18. Open source under the AGPL, with no sensor limits and no paid edition.
  actions:
    - theme: brand
      text: Install
      link: /install
    - theme: alt
      text: Sensors
      link: /sensors/README
    - theme: alt
      text: Your first alert
      link: /first-alert
features:
  - title: Nothing to install on the targets
    details: SNMP, SSH, WinRM or native WMI, HTTP, DNS, Proxmox VE, VMware vSphere, Redfish and AWS CloudWatch, read over the protocols the machines already speak.
    link: /sensors/README
    linkText: The sensors
  - title: Your own checks
    details: Scripts, unchanged Nagios plugins, Prometheus exporters, JSON over REST and HTTP push.
    link: /scripts
    linkText: Scripts and plugins
  - title: Remote sites
    details: Probes on Linux or Windows dial out to the core, poll sites behind NAT and buffer while cut off.
    link: /probes
    linkText: Remote probes
  - title: A Warden for incidents
    details: A separate process lets a coding harness investigate an incident over SSH through a broker that holds the credentials, and proposes a fix you approve.
    link: /warden
    linkText: The Warden
  - title: Alerting with calendars
    details: Email, webhook, Discord, Telegram, Slack and Microsoft Teams, with notification schedules and maintenance windows.
    link: /schedules-and-maintenance
    linkText: Schedules and maintenance
  - title: Anomaly detection
    details: Each port learns what is usual for its time of the week; a value outside it is shown, never paged.
    link: /anomaly-detection
    linkText: Anomaly detection
  - title: Access for a team
    details: Single sign-on with OpenID Connect, and roles scoped to a part of the tree, for people and API tokens alike.
    link: /access-control
    linkText: Access control
  - title: Configuration as files
    details: Export the tree as YAML, keep it in Git, plan and apply changes. Import device definitions from LibreNMS.
    link: /export-import
    linkText: Export and import
---

## What it is

Probeward keeps a tree of probes, groups, devices and sensors whose settings inherit downwards. It finds
devices on a subnet and proposes sensors for them, opens an incident when a sensor fails, and notifies you
then and again when it recovers. The tree page is a [sunburst](overview.md) of the whole estate, coloured by
status.

![The overview: a sunburst of the whole estate, coloured by status](../ui/e2e/screenshots/sunburst-dark.png)

## Where to start

- **Trying it out:** [install](install.md) with Docker Compose, then [your first alert](first-alert.md).
- **Running it for real:** the deb package in [install](install.md#install-with-the-deb-package), then
  [security](security.md), [backup and restore](backup-restore.md) and [upgrade](upgrade.md).
- **Adding devices:** the [sensor reference](sensors/README.md) and the target set-up for
  [SNMP](setup/snmp.md), [Linux over SSH](setup/linux-ssh.md) and Windows over
  [WinRM](setup/windows-winrm.md) or [native WMI](setup/windows-wmi.md).
- **Having an incident looked into for you:** [the Warden](warden.md), after reading what it may and may not do.
- **Scripting it:** the [API](api.md), described by OpenAPI at `/api/v1/openapi.json` on a running instance.

## Status

Version 0.3.0, not yet released. Native WMI from a Windows probe to another machine is
[not yet verified](setup/windows-wmi.md#not-yet-verified); use WinRM for remote Windows hosts. The
[changelog](https://github.com/Probeward/probeward/blob/main/CHANGELOG.md) lists what is in this version.
