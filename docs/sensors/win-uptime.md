# Windows uptime over WinRM (`win_uptime`)

Reads the last boot time from `Win32_OperatingSystem` over WinRM and reports the uptime, and whether the
machine restarted since the previous poll.

**Transport.** Under a [Windows probe](../probes-windows.md#native-wmi) the device can be set to read
this sensor over native WMI instead of WinRM; the query and the result are the same. The target is then
set up as in [the WMI setup guide](../setup/windows-wmi.md) instead.

## What it looks like

![The page of a win_uptime sensor in the light theme](../../ui/e2e/screenshots/sensors/win_uptime-sensor-light.png)

The sensor's page after a few polls, watching a Windows Server domain controller reached over WinRM. In the dark theme:
[the sensor's page](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/win_uptime-sensor-dark.png). The form for adding it, with its parameters filled in:
[light](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/win_uptime-form-light.png), [dark](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/win_uptime-form-dark.png).

## Channels

| Key | Name | Unit | Default limits |
| :--- | :--- | :--- | :--- |
| `uptime_s` | Uptime | s | none |
| `last_boot` | Last boot (Unix time) | s | none |
| `restarted` | Restarted since the previous poll | | 1 (Yes) is Warning |

A restart also starts the device's settling time, when one is set: its other sensors, except the master check, do
not open new incidents while the device comes back. See [dependencies and settling](../dependencies-and-settling.md).

## Parameters

| Parameter | Default | Meaning |
| :--- | :--- | :--- |
| `port` | 5985, or 5986 with `https` | TCP port of the WinRM listener. |
| `https` | false | Use the HTTPS listener instead of HTTP with message encryption. |
| `accept_self_signed` | false | Accept an HTTPS certificate that cannot be verified. The credential has the same switch; either one is enough. |

Suggested interval: 300 seconds. Credential: Windows. Discovery adds it to every Windows host.

## How it is measured

The uptime is the target's own `LocalDateTime` minus its `LastBootUpTime`, so a clock difference between
Probeward and the target does not shift it. A boot time that moved since the previous poll means the machine
restarted. With Fast Startup switched on, shutting down and starting again is a resume from hibernation and
does not change the boot time; only a restart does.

## On the target

WinRM enabled and an account set up as in [the WinRM setup guide](../setup/windows-winrm.md).

## Failures

The WinRM failures every Windows sensor shares are listed in
[the setup guide](../setup/windows-winrm.md#troubleshooting). Specific to this sensor:

| Message | Meaning |
| :--- | :--- |
| `WMI returned no operating system object` (kind `protocol`) | WMI answered the query with nothing. |
| `Win32_OperatingSystem has no readable LastBootUpTime` (kind `protocol`) | The boot time is missing or in a form the sensor does not know. |
