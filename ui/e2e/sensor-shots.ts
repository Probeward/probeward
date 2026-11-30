/**
 * The sensor kinds that are photographed for their documentation page, one entry each.
 *
 * Adding the pictures for a new sensor kind means adding an entry here and nothing else:
 * 91-sensor-screenshots.spec.ts creates the sensor on the named target, waits for it to have
 * polled, and writes `screenshots/sensors/<kind>-form-<theme>.png` (the "Add sensor" form
 * filled in) and `screenshots/sensors/<kind>-sensor-<theme>.png` (its page, with channels and
 * chart). Then embed the light picture in the kind's `docs/sensors/<page>.md`; scripts/docs-check.py
 * checks that the link resolves.
 *
 * A target is where the sensor looks. `none` is a target the e2e runtime starts itself (the web
 * and TCP targets in harness.ts), so those cases always run. The others are lab machines described
 * by environment variables; a case whose target is not configured is skipped with the reason.
 * Targets are defined in sensor-targets.ts; a new kind of lab machine is one more entry there.
 */
import type { Page } from '@playwright/test'
import type { LocalTargets } from './sensor-targets'

export type TargetName = 'none' | 'winrm'

/** An ordinary sensor a derived sensor reads, made on the case's device before the case runs. */
export interface SourceSensor {
  /** The key the case's `params` and `fill` find its id under. */
  key: string
  kind: string
  name: string
  /** A source that is meant to be failing: it never has a good poll to wait for. */
  down?: boolean
  params: (local: LocalTargets) => Record<string, unknown>
}

export interface SensorShot {
  /** The sensor kind key, as `GET /api/v1/sensor-kinds` lists it. */
  kind: string
  target: TargetName
  /** The sensor's name; the kind's display name when left out. */
  name?: string
  /** Sensors this one reads (a combined sensor, a business process), made first. */
  sources?: SourceSensor[]
  /** The parameters, built from the ports the runtime picked for the local targets and the ids of the sources by key. */
  params: (local: LocalTargets, sources: Record<string, string>) => Record<string, unknown>
  /**
   * Fills the open "Add sensor" form through the interface, for a kind whose parameters are
   * chosen with pickers and cannot be typed field by field.
   */
  fill?: (page: Page, sources: Record<string, string>) => Promise<void>
}

const noParams = () => ({})

/** The sources of the two derived kinds: ordinary sensors on the e2e runtime's own targets. */
const DEVICE = 'Web server'
const webSource: SourceSensor = {
  key: 'web',
  kind: 'http_status',
  name: 'Web front',
  params: (t) => ({ scheme: 'http', port: t.httpPort, path: '/' }),
}
const sqlSource: SourceSensor = {
  key: 'sql',
  kind: 'tcp_port',
  name: 'SQL port',
  params: (t) => ({ port: t.tcpPort }),
}
// Port 9 (discard) is closed on any ordinary machine: one source that is down, so the picture
// shows the process doing what it is for.
const closedSource: SourceSensor = {
  key: 'backup',
  kind: 'tcp_port',
  name: 'Backup port',
  down: true,
  params: () => ({ port: 9 }),
}

async function pick(page: Page, label: string, search: string, id: string) {
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel(label).fill(search)
  await dialog.getByTestId(`pick-${id}`).click()
}

export const SENSOR_SHOTS: SensorShot[] = [
  // Local targets: the e2e runtime's own web and TCP targets.
  {
    kind: 'http_status',
    target: 'none',
    params: (t) => ({ scheme: 'http', port: t.httpPort, path: '/' }),
  },
  {
    kind: 'http_content',
    target: 'none',
    params: (t) => ({ scheme: 'http', port: t.httpPort, path: '/', must_contain: 'ok' }),
  },
  { kind: 'tcp_port', target: 'none', params: (t) => ({ port: t.tcpPort }) },

  // Derived sensors read ordinary sensors, which they are shown watching here.
  {
    kind: 'business_process',
    target: 'none',
    name: 'Online shop',
    sources: [webSource, sqlSource, closedSource],
    params: (_t, s) => ({
      sources: [s.web, s.sql, s.backup],
      down_when: { states: ['down'], at_least: 2 },
      warning_when: { states: ['warning', 'down'], at_least: 1 },
      unknown_as: 'warning',
    }),
    fill: async (page, s) => {
      for (const [key, name] of [
        ['web', 'Web front'],
        ['sql', 'SQL port'],
        ['backup', 'Backup port'],
      ] as const)
        await pick(page, 'Add a sensor to the process', name, s[key]!)
      await page.getByRole('dialog').getByTestId('down-rule').locator('input').fill('2')
    },
  },
  {
    kind: 'combined',
    target: 'none',
    name: 'Total response time',
    sources: [webSource, sqlSource],
    params: (_t, s) => ({
      channels: [
        {
          key: 'total_ms',
          name: 'Total time',
          unit: 'ms',
          function: 'sum',
          inputs: [
            { sensor: s.web, channel: 'response_ms' },
            { sensor: s.sql, channel: 'connect_ms' },
          ],
        },
        {
          key: 'slowest_ms',
          name: 'Slowest',
          unit: 'ms',
          function: 'max',
          inputs: [
            { sensor: s.web, channel: 'response_ms' },
            { sensor: s.sql, channel: 'connect_ms' },
          ],
        },
      ],
    }),
    fill: async (page, s) => {
      const dialog = page.getByRole('dialog')
      const label = 'Add an input to channel 1'
      // The sensor's own Name comes first; the channel's is the second.
      await dialog
        .getByLabel(/^Name(?: \*)?$/)
        .nth(1)
        .fill('Total time')
      await dialog.getByLabel('Key', { exact: true }).first().fill('total_ms')
      await dialog.getByLabel('Unit').first().fill('ms')
      await pick(page, label, 'Web front', s.web!)
      await dialog
        .getByLabel(`Channel of ${DEVICE} / Web front`)
        .selectOption({ label: 'Response time (ms)' })
      await pick(page, label, 'SQL port', s.sql!)
      await dialog
        .getByLabel(`Channel of ${DEVICE} / SQL port`)
        .selectOption({ label: 'Connect time (ms)' })
    },
  },

  // A Windows Server over WinRM.
  { kind: 'win_cpu', target: 'winrm', params: () => ({ per_core: true }) },
  { kind: 'win_memory', target: 'winrm', params: noParams },
  { kind: 'win_disk', target: 'winrm', params: () => ({ volume: 'C:' }) },
  { kind: 'win_service', target: 'winrm', params: () => ({ name: 'Netlogon' }) },
  {
    kind: 'win_services',
    target: 'winrm',
    // A lab machine has an automatic service stopped now and then; tolerating a few keeps the
    // picture healthy without hiding what the sensor counts.
    params: () => ({ max_not_running: 3 }),
  },
  {
    kind: 'win_eventlog',
    target: 'winrm',
    params: () => ({ log: 'System', levels: ['error', 'warning'] }),
  },
  { kind: 'win_uptime', target: 'winrm', params: noParams },
  { kind: 'win_update_age', target: 'winrm', params: noParams },
  {
    kind: 'win_perf',
    target: 'winrm',
    params: () => ({
      class: 'Win32_PerfRawData_PerfOS_Memory',
      counters: [
        { key: 'available', property: 'AvailableMBytes', name: 'Available memory', unit: 'MB' },
        {
          key: 'page_faults',
          property: 'PageFaultsPersec',
          mode: 'rate',
          name: 'Page faults',
          unit: '/s',
        },
      ],
    }),
  },
  {
    kind: 'win_wql',
    target: 'winrm',
    params: () => ({
      query: 'SELECT DeviceID,FreeSpace,Size FROM Win32_LogicalDisk',
      key_property: 'DeviceID',
      key_value: 'C:',
      channels: [
        { key: 'free', property: 'FreeSpace', name: 'Free space', unit: 'B' },
        { key: 'size', property: 'Size', name: 'Size', unit: 'B' },
      ],
    }),
  },
  {
    kind: 'win_net',
    target: 'winrm',
    // The lab server's one adapter; Windows lists it under this name on most virtual machines.
    params: () => ({ adapter: 'Intel(R) PRO/1000 MT Network Connection' }),
  },
  { kind: 'win_disk_io', target: 'winrm', params: () => ({ disk: 'C:' }) },
  {
    kind: 'win_process',
    target: 'winrm',
    params: () => ({ match_by: 'name', pattern: 'lsass.exe' }),
  },
  {
    kind: 'win_file',
    target: 'winrm',
    // A folder the lab server keeps with a week of nightly backups.
    params: () => ({ item: 'folder', path: 'C:\\Backups', filter: '*.bak' }),
  },
]
