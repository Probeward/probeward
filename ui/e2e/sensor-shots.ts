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
import type { LocalTargets } from './sensor-targets'

export type TargetName = 'none' | 'winrm'

export interface SensorShot {
  /** The sensor kind key, as `GET /api/v1/sensor-kinds` lists it. */
  kind: string
  target: TargetName
  /** The sensor's name; the kind's display name when left out. */
  name?: string
  /** The parameters, built from the ports the runtime picked for the local targets. */
  params: (local: LocalTargets) => Record<string, unknown>
}

const noParams = () => ({})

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
]
