/**
 * The notice shown where a device's Windows transport is set to native WMI. It says the same as the
 * "Not yet verified" section of docs/setup/windows-wmi.md and docs/probes-windows.md.
 */
export const WMI_NOTICE_TITLE = 'Not yet verified.'
export const WMI_NOTICE_TEXT =
  "Native WMI is verified only on the Windows probe's own machine. Against other Windows machines with a device credential it has not been verified, and the library may run such queries as the probe's service account instead of that credential. WinRM is the recommended transport for remote Windows hosts for now."
export const WMI_NOTICE_LINK =
  'https://github.com/Probeward/probeward/blob/main/docs/setup/windows-wmi.md#not-yet-verified'
