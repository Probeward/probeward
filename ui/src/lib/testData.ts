/** Builders for test fixtures. Not imported by the app. */
// Relative, so the development performance runs under e2e/ can import it too.
import type { SensorStatus, TreeResponse } from '../api/types'

export function status(over: Partial<SensorStatus> = {}): SensorStatus {
  return {
    health: 'up',
    freshness: 'fresh',
    acknowledged: false,
    anomalies: [],
    paused: false,
    suppressed: false,
    simulated: false,
    consecutive_failures: 0,
    last_values: [],
    missed_intervals: 0,
    updated_at: '2026-11-27T12:00:00Z',
    ...over,
  }
}

/**
 * probe
 *   Servers (group)
 *     web-01 (device): ping up, disk warning
 *     db-01 (device): ping down
 *   Network (group)
 *     sw-01 (device): ping unknown
 */
export function sampleTree(): TreeResponse {
  const base = { version: 1, position: 0, actions: ['read' as const] }
  return {
    revision: 5,
    probes: [
      { id: 'p', name: 'Local probe', is_local: true, connection: 'local', paused: false, ...base },
    ],
    groups: [
      { id: 'g1', name: 'Servers', parent: { type: 'probe', id: 'p' }, paused: false, ...base },
      {
        id: 'g2',
        name: 'Network',
        parent: { type: 'probe', id: 'p' },
        paused: false,
        ...base,
        position: 1,
      },
    ],
    devices: [
      {
        id: 'd1',
        name: 'web-01',
        address: '192.0.2.10',
        parent: { type: 'group', id: 'g1' },
        paused: false,
        protocol: 'ssh',
        ...base,
      },
      {
        id: 'd2',
        name: 'db-01',
        address: '192.0.2.11',
        parent: { type: 'group', id: 'g1' },
        paused: false,
        protocol: 'ssh',
        ...base,
        position: 1,
      },
      {
        id: 'd3',
        name: 'sw-01',
        address: '192.0.2.2',
        parent: { type: 'group', id: 'g2' },
        paused: false,
        protocol: 'snmp',
        ...base,
      },
    ],
    sensors: [
      {
        id: 's1',
        device_id: 'd1',
        name: 'Ping',
        kind: 'ping',
        enabled: true,
        paused: false,
        status: status(),
        ...base,
      },
      {
        id: 's2',
        device_id: 'd1',
        name: 'Disk /',
        kind: 'ssh_disk',
        enabled: true,
        paused: false,
        status: status({ health: 'warning' }),
        ...base,
        position: 1,
      },
      {
        id: 's3',
        device_id: 'd2',
        name: 'Ping',
        kind: 'ping',
        enabled: true,
        paused: false,
        status: status({ health: 'down' }),
        ...base,
      },
      {
        id: 's4',
        device_id: 'd3',
        name: 'Ping',
        kind: 'ping',
        enabled: true,
        paused: false,
        status: null,
        ...base,
      },
    ],
    dependencies: [],
  }
}

/** A node in a hand-written test tree: a group with children, or a device with sensors. */
export interface Spec {
  name: string
  children?: Spec[]
  /** Makes the node a device; one entry per sensor, `null` for never polled. */
  sensors?: (SensorStatus | null)[]
  paused?: boolean
}

// Read only, as in sampleTree: what the caller may do is not what these trees are about.
const READ = ['read' as const]

const probe = (name = 'Local probe') => ({
  actions: READ,
  id: 'p',
  name,
  is_local: true,
  connection: 'local' as const,
  paused: false,
  version: 1,
  position: 0,
})

/** A tree under one probe from a nested description. Ids are the names. */
export function treeFrom(specs: Spec[]): TreeResponse {
  const t: TreeResponse = {
    revision: 1,
    probes: [probe()],
    groups: [],
    devices: [],
    sensors: [],
    dependencies: [],
  }
  const walk = (s: Spec, parent: { type: 'probe' | 'group'; id: string }, position: number) => {
    const paused = Boolean(s.paused)
    if (s.sensors) {
      t.devices.push({
        actions: READ,
        id: s.name,
        name: s.name,
        address: '192.0.2.1',
        parent,
        paused,
        version: 1,
        position,
      })
      s.sensors.forEach((st, i) =>
        t.sensors.push({
          actions: READ,
          id: `${s.name}/s${i}`,
          device_id: s.name,
          name: `s${i}`,
          kind: 'ping',
          enabled: true,
          paused,
          status: st,
          version: 1,
          position: i,
        }),
      )
      return
    }
    t.groups.push({ actions: READ, id: s.name, name: s.name, parent, paused, version: 1, position })
    s.children?.forEach((c, i) => walk(c, { type: 'group', id: s.name }, i))
  }
  specs.forEach((s, i) => walk(s, { type: 'probe', id: 'p' }, i))
  return t
}

/** `n` sensors that are all up. */
export function ups(n: number): SensorStatus[] {
  return Array.from({ length: n }, () => status())
}

const SENSOR_NAMES = ['Ping', 'CPU', 'Memory', 'Disk /', 'Uptime', 'Interface 1', 'Interface 2']

/**
 * A large estate for layout tests and the performance runs: sites, groups of forty devices,
 * ten sensors a device, and a realistic share of problems. The same for a given seed.
 */
export function generateTree(sensors: number, seed = 1): TreeResponse {
  let x = seed >>> 0 || 1
  const rnd = () => {
    // xorshift32: small, fast and the same everywhere.
    x ^= x << 13
    x ^= x >>> 17
    x ^= x << 5
    return (x >>> 0) / 4294967296
  }
  const t: TreeResponse = {
    revision: 1,
    probes: [probe()],
    groups: [],
    devices: [],
    sensors: [],
    dependencies: [],
  }
  const perDevice = 10
  const devices = Math.ceil(sensors / perDevice)
  const groups = Math.ceil(devices / 40)
  const sites = Math.ceil(groups / 10)
  const base = { paused: false, version: 1, actions: READ }
  for (let s = 0; s < sites; s++)
    t.groups.push({
      ...base,
      id: `site-${s}`,
      name: `Site ${s + 1}`,
      parent: { type: 'probe', id: 'p' },
      position: s,
    })
  for (let g = 0; g < groups; g++)
    t.groups.push({
      ...base,
      id: `group-${g}`,
      name: `Group ${g + 1}`,
      parent: { type: 'group', id: `site-${g % sites}` },
      position: g,
    })
  let made = 0
  for (let d = 0; d < devices; d++) {
    const paused = rnd() < 0.01
    t.devices.push({
      ...base,
      paused,
      id: `device-${d}`,
      name: `host-${String(d).padStart(5, '0')}`,
      address: `10.${(d >> 16) & 255}.${(d >> 8) & 255}.${d & 255}`,
      parent: { type: 'group', id: `group-${d % groups}` },
      protocol: 'snmp',
      position: d,
    })
    for (let i = 0; i < perDevice && made < sensors; i++, made++) {
      const r = rnd()
      t.sensors.push({
        ...base,
        paused,
        id: `sensor-${made}`,
        device_id: `device-${d}`,
        name: SENSOR_NAMES[i % SENSOR_NAMES.length]! + (i >= SENSOR_NAMES.length ? ` ${i}` : ''),
        kind: 'ping',
        enabled: true,
        status: status({
          health: r < 0.02 ? 'down' : r < 0.05 ? 'warning' : 'up',
          freshness: r > 0.99 ? 'collection_failure' : r > 0.98 ? 'unknown' : 'fresh',
          last_values: [{ key: 'rtt_avg_ms', value: Math.round(rnd() * 400) / 10 }],
        }),
        position: i,
      })
    }
  }
  return t
}
