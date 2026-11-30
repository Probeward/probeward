# Windows disk space over WinRM (`win_disk`)

Reads the size and free space of one volume by drive letter from `Win32_LogicalDisk` over WinRM.

**Transport.** Under a [Windows probe](../probes-windows.md#native-wmi) the device can be set to read
this sensor over native WMI instead of WinRM; the query and the result are the same. The target is then
set up as in [the WMI setup guide](../setup/windows-wmi.md) instead.

## What it looks like

![The page of a win_disk sensor in the light theme](../../ui/e2e/screenshots/sensors/win_disk-sensor-light.png)

The sensor's page after a few polls, watching a Windows Server domain controller reached over WinRM. In the dark theme:
[the sensor's page](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/win_disk-sensor-dark.png). The form for adding it, with its parameters filled in:
[light](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/win_disk-form-light.png), [dark](https://github.com/Probeward/probeward/blob/main/ui/e2e/screenshots/sensors/win_disk-form-dark.png).

## Channels

| Key | Name | Unit | Default limits |
| :--- | :--- | :--- | :--- |
| `used_pct` | Used | % | warning above 85, error above 95 |
| `free_bytes` | Free | B | none |
| `total_bytes` | Size | B | none |

## Parameters

| Parameter | Default | Meaning |
| :--- | :--- | :--- |
| `volume` | required | Drive letter with a colon, such as `C:`. `c:` and `C:\` mean the same volume and the same sensor. |
| `port` | 5985, or 5986 with `https` | TCP port of the WinRM listener. |
| `https` | false | Use the HTTPS listener instead of HTTP with message encryption. |
| `accept_self_signed` | false | Accept an HTTPS certificate that cannot be verified. The credential has the same switch; either one is enough. |

Suggested interval: 300 seconds. Credential: Windows. Discovery adds one sensor for each fixed volume
(`DriveType` 3) that reports a size. Removable, network and optical drives are not proposed. Volumes
mounted on a folder rather than a drive letter are not covered by this sensor.

## On the target

WinRM enabled and an account set up as in [the WinRM setup guide](../setup/windows-winrm.md).

## Failures

The WinRM failures every Windows sensor shares are listed in
[the setup guide](../setup/windows-winrm.md#troubleshooting). Specific to this sensor:

| Message | Meaning |
| :--- | :--- |
| `the volume X: does not exist on the target` (kind `config`) | No volume has that drive letter any more. Remove the sensor or change the letter. |
| `the volume X: reports no size; it may be an empty drive` (kind `protocol`) | The letter exists but has no medium or no file system. |
