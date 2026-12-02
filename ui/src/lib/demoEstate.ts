/**
 * A made-up estate for demonstrations and screenshots: a small company with a head office,
 * two branches and a few things in the cloud, caught at a believable moment. Deterministic:
 * the same `now` gives the same estate.
 *
 * Not imported by the app. The development demo server (dev/demoServer.ts) and the screenshot
 * scenario import it; the production build must not contain it.
 *
 * Every address is from the documentation ranges (192.0.2.0/24, 198.51.100.0/24 and
 * 203.0.113.0/24), every name is invented, and the domain is under the reserved `.example`.
 */
// Relative, so code outside src/ (the dev server, the e2e scenarios) can import it.
import type {
  AnomaliesResponse,
  ActiveAnomaly,
  ChannelValue,
  Dependency,
  Incident,
  MaintenanceWindow,
  SensorChannelNames,
  SensorKindInfo,
  SensorStatus,
  TreeDevice,
  TreeGroup,
  TreeProbe,
  TreeResponse,
  TreeSensor,
} from '../api/types'

export const DEMO_DOMAIN = 'hollin-pryce.example'

/** Small, fast and seeded: the same sequence every time. */
function mulberry32(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

interface ChannelDef {
  key: string
  name: string
  unit: string
  value_map?: { value: number; label: string; health?: string }[]
}

const UPDOWN = [
  { value: 1, label: 'Up', health: 'up' },
  { value: 2, label: 'Down', health: 'down' },
]

/** The kinds the estate uses, with the channels their templates describe. */
const KINDS: Record<string, { name: string; reachability?: boolean; channels: ChannelDef[] }> = {
  ping: {
    name: 'Ping',
    reachability: true,
    channels: [
      { key: 'rtt_avg_ms', name: 'Round-trip time (average)', unit: 'ms' },
      { key: 'loss_pct', name: 'Packet loss', unit: '%' },
    ],
  },
  snmp_uptime: {
    name: 'SNMP uptime',
    channels: [{ key: 'uptime_s', name: 'Uptime', unit: 's' }],
  },
  snmp_cpu: { name: 'SNMP CPU', channels: [{ key: 'cpu_pct', name: 'CPU load', unit: '%' }] },
  snmp_memory: {
    name: 'SNMP memory',
    channels: [{ key: 'used_pct', name: 'Memory used', unit: '%' }],
  },
  snmp_interface: {
    name: 'SNMP interface traffic',
    channels: [
      { key: 'in_bps', name: 'Traffic in', unit: 'bit/s' },
      { key: 'out_bps', name: 'Traffic out', unit: 'bit/s' },
      { key: 'oper_status', name: 'Operational status', unit: '', value_map: UPDOWN },
    ],
  },
  snmp_disk: {
    name: 'SNMP disk',
    channels: [
      { key: 'used_pct', name: 'Space used', unit: '%' },
      { key: 'free_bytes', name: 'Free space', unit: 'B' },
    ],
  },
  snmp_ups: {
    name: 'SNMP UPS',
    channels: [
      {
        key: 'on_battery',
        name: 'On battery',
        unit: '',
        value_map: [
          { value: 0, label: 'No', health: 'up' },
          { value: 1, label: 'Yes', health: 'warning' },
        ],
      },
      { key: 'charge_pct', name: 'Battery charge', unit: '%' },
      { key: 'runtime_min', name: 'Runtime', unit: 'min' },
      { key: 'load_pct', name: 'Output load', unit: '%' },
    ],
  },
  snmp_custom_oid: {
    name: 'SNMP custom OID',
    channels: [{ key: 'value', name: 'Value', unit: '' }],
  },
  win_cpu: { name: 'Windows CPU', channels: [{ key: 'cpu_pct', name: 'CPU load', unit: '%' }] },
  win_memory: {
    name: 'Windows memory',
    channels: [{ key: 'used_pct', name: 'Memory used', unit: '%' }],
  },
  win_disk: {
    name: 'Windows disk',
    channels: [
      { key: 'used_pct', name: 'Space used', unit: '%' },
      { key: 'free_bytes', name: 'Free space', unit: 'B' },
    ],
  },
  win_uptime: {
    name: 'Windows uptime',
    channels: [{ key: 'uptime_s', name: 'Uptime', unit: 's' }],
  },
  win_update_age: {
    name: 'Windows update age',
    channels: [{ key: 'days_since_update', name: 'Days since the last update', unit: 'd' }],
  },
  win_eventlog: {
    name: 'Windows event log',
    channels: [{ key: 'events', name: 'Matching events', unit: 'events' }],
  },
  win_service: {
    name: 'Windows service',
    channels: [
      {
        key: 'state',
        name: 'State',
        unit: '',
        value_map: [
          { value: 1, label: 'Stopped', health: 'down' },
          { value: 4, label: 'Running', health: 'up' },
        ],
      },
    ],
  },
  ssh_load: {
    name: 'Linux load',
    channels: [
      { key: 'load1', name: 'Load (1 minute)', unit: '' },
      { key: 'load_per_core', name: 'Load per core', unit: '' },
    ],
  },
  ssh_memory: {
    name: 'Linux memory',
    channels: [{ key: 'used_pct', name: 'Memory used', unit: '%' }],
  },
  ssh_disk: {
    name: 'Linux disk',
    channels: [
      { key: 'used_pct', name: 'Space used', unit: '%' },
      { key: 'free_bytes', name: 'Free space', unit: 'B' },
    ],
  },
  ssh_inodes: {
    name: 'Linux inodes',
    channels: [{ key: 'used_pct', name: 'Inodes used', unit: '%' }],
  },
  ssh_systemd: {
    name: 'systemd unit',
    channels: [
      {
        key: 'state',
        name: 'Unit state',
        unit: '',
        value_map: [{ value: 1, label: 'Active', health: 'up' }],
      },
    ],
  },
  proxmox_node: {
    name: 'Proxmox node',
    channels: [
      { key: 'cpu_pct', name: 'CPU load', unit: '%' },
      { key: 'mem_used_pct', name: 'Memory used', unit: '%' },
    ],
  },
  proxmox_guest: {
    name: 'Proxmox guest',
    channels: [
      {
        key: 'status',
        name: 'Status',
        unit: '',
        value_map: [{ value: 1, label: 'Running', health: 'up' }],
      },
      { key: 'cpu_pct', name: 'CPU load', unit: '%' },
      { key: 'mem_used_pct', name: 'Memory used', unit: '%' },
    ],
  },
  proxmox_storage: {
    name: 'Proxmox storage',
    channels: [{ key: 'used_pct', name: 'Space used', unit: '%' }],
  },
  http_status: {
    name: 'HTTP status',
    channels: [
      { key: 'status_code', name: 'Status code', unit: '' },
      { key: 'response_ms', name: 'Response time', unit: 'ms' },
    ],
  },
  http_content: {
    name: 'HTTP content',
    channels: [
      { key: 'status_code', name: 'Status code', unit: '' },
      { key: 'response_ms', name: 'Response time', unit: 'ms' },
    ],
  },
  tls_cert: {
    name: 'TLS certificate',
    channels: [{ key: 'days_remaining', name: 'Days until expiry', unit: 'days' }],
  },
  dns: {
    name: 'DNS',
    channels: [
      { key: 'response_ms', name: 'Response time', unit: 'ms' },
      { key: 'answer_count', name: 'Answers', unit: '' },
    ],
  },
  tcp_port: {
    name: 'TCP port',
    channels: [{ key: 'connect_ms', name: 'Connect time', unit: 'ms' }],
  },
  http_push: { name: 'HTTP push', channels: [] },
}

type Problem =
  | { kind: 'warning'; message: string; values?: Record<string, number> }
  | { kind: 'down'; message: string; values?: Record<string, number> }
  | { kind: 'failure'; message: string; streak: number }
  | { kind: 'stale'; message: string }
  | { kind: 'anomaly'; channel: string; breach: 'above' | 'below'; since: number }

interface SensorSpec {
  kind: string
  name: string
  values?: Record<string, number>
  problem?: Problem
  paused?: string
  /** Channel names this sensor gives its values, beyond the kind's own. */
  channels?: ChannelDef[]
}

export interface DemoEstate {
  now: Date
  tree: TreeResponse
  incidents: Incident[]
  windows: MaintenanceWindow[]
  kinds: SensorKindInfo[]
  channelNames: SensorChannelNames[]
}

const READ = ['read' as const]

/** Builds the estate as it stands at `now`. */
export function demoEstate(now: Date = new Date()): DemoEstate {
  const rnd = mulberry32(20261124)
  const between = (lo: number, hi: number, digits = 0) => {
    const f = 10 ** digits
    return Math.round((lo + rnd() * (hi - lo)) * f) / f
  }
  const ago = (secs: number) => new Date(now.getTime() - secs * 1000).toISOString()

  let serial = 0
  const id = (prefix: string) => {
    serial++
    return `00000000-0000-4000-8000-${prefix}${serial.toString(16).padStart(12 - prefix.length, '0')}`
  }

  const probes: TreeProbe[] = []
  const groups: TreeGroup[] = []
  const devices: TreeDevice[] = []
  const sensors: TreeSensor[] = []
  const dependencies: Dependency[] = []
  const incidents: Incident[] = []
  const windows: MaintenanceWindow[] = []
  const channelNames: SensorChannelNames[] = []
  const position = new Map<string, number>()
  const nextPosition = (parent: string) => {
    const p = position.get(parent) ?? 0
    position.set(parent, p + 1)
    return p
  }

  const probe = (name: string, local: boolean): string => {
    const pid = id('a')
    probes.push({
      actions: READ,
      id: pid,
      name,
      is_local: local,
      connection: local ? 'local' : 'connected',
      paused: false,
      position: probes.length,
      version: 1,
    })
    return pid
  }

  const group = (name: string, parent: { type: 'probe' | 'group'; id: string }): string => {
    const gid = id('b')
    groups.push({
      actions: READ,
      id: gid,
      name,
      parent,
      paused: false,
      position: nextPosition(parent.id),
      version: 1,
    })
    return gid
  }

  const valuesFor = (kind: string): Record<string, number> => {
    switch (kind) {
      case 'ping':
        return { rtt_avg_ms: between(0.3, 4, 1), loss_pct: 0 }
      case 'snmp_uptime':
      case 'win_uptime':
        return { uptime_s: Math.round(between(4, 180)) * 86400 + between(0, 86399) }
      case 'snmp_cpu':
      case 'win_cpu':
        return { cpu_pct: between(2, 38) }
      case 'snmp_memory':
      case 'win_memory':
      case 'ssh_memory':
        return { used_pct: between(28, 74) }
      case 'snmp_interface':
        return {
          in_bps: between(2e5, 9e7),
          out_bps: between(2e5, 6e7),
          oper_status: 1,
        }
      case 'snmp_disk':
      case 'win_disk':
      case 'ssh_disk':
        return { used_pct: between(18, 71), free_bytes: between(40, 900) * 1e9 }
      case 'ssh_inodes':
        return { used_pct: between(3, 22) }
      case 'snmp_ups':
        return {
          on_battery: 0,
          charge_pct: 100,
          runtime_min: between(24, 48),
          load_pct: between(18, 46),
        }
      case 'snmp_custom_oid':
        return { value: between(30, 95) }
      case 'win_update_age':
        return { days_since_update: between(3, 19) }
      case 'win_eventlog':
        return { events: 0 }
      case 'win_service':
        return { state: 4 }
      case 'ssh_load': {
        const per = between(0.05, 0.6, 2)
        return { load1: Math.round(per * 4 * 100) / 100, load_per_core: per }
      }
      case 'ssh_systemd':
        return { state: 1 }
      case 'proxmox_node':
        return { cpu_pct: between(9, 41), mem_used_pct: between(52, 78) }
      case 'proxmox_guest':
        return { status: 1, cpu_pct: between(1, 30), mem_used_pct: between(35, 82) }
      case 'proxmox_storage':
        return { used_pct: between(31, 68) }
      case 'http_status':
      case 'http_content':
        return { status_code: 200, response_ms: between(80, 640) }
      case 'tls_cert':
        return { days_remaining: between(38, 340) }
      case 'dns':
        return { response_ms: between(2, 38), answer_count: between(1, 4) }
      case 'tcp_port':
        return { connect_ms: between(1, 45) }
      case 'http_push':
        return { duration_s: between(300, 5400), transferred_gb: between(4, 220, 1) }
      default:
        return {}
    }
  }

  const sensorOf = (deviceId: string, spec: SensorSpec, pos: number): TreeSensor => {
    const sid = id('c')
    const values = { ...valuesFor(spec.kind), ...spec.values }
    const p = spec.problem
    if (p && (p.kind === 'warning' || p.kind === 'down')) Object.assign(values, p.values)
    const pollSecs = between(4, 58)
    const status: SensorStatus = {
      health: 'up',
      freshness: 'fresh',
      acknowledged: false,
      anomalies: [],
      paused: Boolean(spec.paused),
      suppressed: false,
      simulated: false,
      consecutive_failures: 0,
      missed_intervals: 0,
      last_values: Object.entries(values).map(([key, value]): ChannelValue => ({ key, value })),
      last_poll_at: ago(pollSecs),
      last_good_at: ago(pollSecs),
      updated_at: ago(spec.kind === 'http_push' ? between(3600, 30000) : between(3600, 86400 * 9)),
    }
    if (p?.kind === 'warning' || p?.kind === 'down') {
      status.health = p.kind
      status.message = p.message
      status.updated_at = ago(between(1800, 14000))
    } else if (p?.kind === 'failure') {
      status.freshness = 'collection_failure'
      status.freshness_reason = p.message
      status.message = p.message
      status.consecutive_failures = p.streak
      status.last_good_at = ago(p.streak * 60 + 40)
      status.updated_at = ago(p.streak * 60 - 20)
    } else if (p?.kind === 'anomaly') {
      // Health stays Up: an anomaly is shown, never paged.
      status.anomalies = [{ channel: p.channel, breach: p.breach, since: ago(p.since) }]
    } else if (p?.kind === 'stale') {
      status.freshness = 'unknown'
      status.freshness_reason = p.message
      status.missed_intervals = 2
      status.last_poll_at = null
      status.last_good_at = ago(26 * 3600 + 1140)
      status.updated_at = ago(2 * 3600 + 1140)
    }
    if (spec.channels)
      channelNames.push({
        sensor_id: sid,
        channels: spec.channels.map((c) => ({ ...c, value_map: c.value_map ?? [] })),
      })
    const sensor: TreeSensor = {
      actions: READ,
      id: sid,
      device_id: deviceId,
      name: spec.name,
      kind: spec.kind,
      enabled: true,
      paused: Boolean(spec.paused),
      position: pos,
      status,
      version: 1,
    }
    sensors.push(sensor)
    return sensor
  }

  const device = (
    parent: string,
    name: string,
    address: string,
    protocol: string,
    specs: SensorSpec[],
  ): { id: string; sensors: TreeSensor[] } => {
    const did = id('d')
    const made = specs.map((s, i) => sensorOf(did, s, i))
    const master = made.find((s) => KINDS[s.kind]?.reachability)
    devices.push({
      actions: READ,
      id: did,
      name,
      address,
      parent: { type: 'group', id: parent },
      paused: false,
      position: nextPosition(parent),
      protocol,
      master_sensor_id: master?.id ?? null,
      version: 1,
    })
    return { id: did, sensors: made }
  }

  // ------------------------------------------------------------------ device recipes

  const ping = (): SensorSpec => ({ kind: 'ping', name: 'Ping' })
  const port = (name: string): SensorSpec => ({ kind: 'snmp_interface', name })
  const sw = (ports: string[]): SensorSpec[] => [
    ping(),
    { kind: 'snmp_uptime', name: 'Uptime' },
    { kind: 'snmp_cpu', name: 'CPU' },
    { kind: 'snmp_memory', name: 'Memory' },
    ...ports.map(port),
  ]
  const accessPorts = (n: number) => [
    'Uplink 1',
    'Uplink 2',
    ...Array.from({ length: n }, (_, i) => `Port ${i + 1}`),
  ]
  const ap = (): SensorSpec[] => [
    ping(),
    { kind: 'snmp_uptime', name: 'Uptime' },
    port('LAN'),
    port('Radio 2.4 GHz'),
    port('Radio 5 GHz'),
    { kind: 'snmp_custom_oid', name: 'Wireless clients', values: { value: between(2, 38) } },
  ]
  const camera = (): SensorSpec[] => [
    ping(),
    { kind: 'http_status', name: 'Web interface' },
    { kind: 'tcp_port', name: 'Video stream (554)' },
  ]
  const TONER = { key: 'value', name: 'Toner level', unit: '%' }
  const printer = (toner?: Problem): SensorSpec[] => [
    ping(),
    { kind: 'snmp_uptime', name: 'Uptime' },
    ...['black', 'cyan', 'magenta', 'yellow'].map((c, i): SensorSpec => ({
      kind: 'snmp_custom_oid',
      name: `Toner ${c}`,
      channels: [TONER],
      ...(toner && i === 0 ? { problem: toner } : {}),
    })),
    {
      kind: 'snmp_custom_oid',
      name: 'Pages printed',
      values: { value: Math.round(between(8000, 240000)) },
      channels: [{ key: 'value', name: 'Pages', unit: '' }],
    },
  ]
  const windows_ = (
    disks: string[],
    services: string[],
    extra: { disk?: Problem; paused?: string } = {},
  ): SensorSpec[] => [
    ping(),
    { kind: 'win_cpu', name: 'CPU' },
    { kind: 'win_memory', name: 'Memory' },
    ...disks.map((d, i): SensorSpec => ({
      kind: 'win_disk',
      name: `Disk ${d}`,
      ...(extra.disk && i === disks.length - 1 ? { problem: extra.disk } : {}),
    })),
    { kind: 'win_uptime', name: 'Uptime' },
    { kind: 'win_update_age', name: 'Updates' },
    { kind: 'win_eventlog', name: 'System errors (last hour)' },
    { kind: 'win_service', name: 'Service: Remote management' },
    { kind: 'win_service', name: 'Service: Backup agent' },
    ...services.map((s, i): SensorSpec => ({
      kind: 'win_service',
      name: `Service: ${s}`,
      ...(extra.paused && i === services.length - 1 ? { paused: extra.paused } : {}),
    })),
  ]
  const linux = (disks: string[], units: string[]): SensorSpec[] => [
    ping(),
    { kind: 'ssh_load', name: 'Load' },
    { kind: 'ssh_memory', name: 'Memory' },
    ...disks.map((d): SensorSpec => ({ kind: 'ssh_disk', name: `Disk ${d}` })),
    { kind: 'ssh_inodes', name: 'Inodes /' },
    ...[...units, 'sshd', 'chrony'].map((u): SensorSpec => ({
      kind: 'ssh_systemd',
      name: `Unit ${u}`,
    })),
  ]
  const nas = (volumes: string[]): SensorSpec[] => [
    ping(),
    { kind: 'snmp_uptime', name: 'Uptime' },
    { kind: 'snmp_cpu', name: 'CPU' },
    { kind: 'snmp_memory', name: 'Memory' },
    ...volumes.map((v): SensorSpec => ({ kind: 'snmp_disk', name: `Volume ${v}` })),
    port('LAN 1'),
    port('LAN 2'),
    {
      kind: 'snmp_custom_oid',
      name: 'RAID status',
      values: { value: 1 },
      channels: [
        {
          key: 'value',
          name: 'Array state',
          unit: '',
          value_map: [
            { value: 1, label: 'Normal', health: 'up' },
            { value: 2, label: 'Degraded', health: 'warning' },
          ],
        },
      ],
    },
  ]
  const router = (wan: string[], lan: SensorSpec[]): SensorSpec[] => [
    ping(),
    { kind: 'snmp_uptime', name: 'Uptime' },
    { kind: 'snmp_cpu', name: 'CPU' },
    { kind: 'snmp_memory', name: 'Memory' },
    ...wan.map(port),
    ...lan,
    { kind: 'tcp_port', name: 'Site-to-site VPN (500)' },
  ]
  const ups = (): SensorSpec[] => [
    ping(),
    { kind: 'snmp_ups', name: 'Battery and load' },
    { kind: 'snmp_uptime', name: 'Uptime' },
    {
      kind: 'snmp_custom_oid',
      name: 'Battery self-test',
      values: { value: 1 },
      channels: [
        {
          key: 'value',
          name: 'Last self-test',
          unit: '',
          value_map: [{ value: 1, label: 'Passed', health: 'up' }],
        },
      ],
    },
  ]
  const cert = (host: string, problem?: Problem): SensorSpec => ({
    kind: 'tls_cert',
    name: `Certificate ${host}`,
    ...(problem ? { problem } : {}),
  })
  const web = (path: string): SensorSpec => ({ kind: 'http_status', name: `GET ${path}` })

  const HO = '192.0.2'
  const ML = '198.51.100'
  const HB = '198.51.100'
  const PUB = '203.0.113'
  const D = DEMO_DOMAIN

  // ------------------------------------------------------------------ head office

  const ho = probe('Head office', true)
  const hoRef = { type: 'probe' as const, id: ho }

  const net = group('Network', hoRef)
  const core = group('Core', { type: 'group', id: net })
  device(
    core,
    'fw-ho-01',
    `${HO}.1`,
    'snmp',
    router(
      ['WAN fibre', 'WAN backup'],
      [
        port('LAN trunk'),
        {
          ...port('DMZ'),
          problem: { kind: 'anomaly', channel: 'out_bps', breach: 'above', since: 2400 },
        },
      ],
    ),
  )
  device(
    core,
    'core-sw-01',
    `${HO}.2`,
    'snmp',
    sw([
      'Uplink firewall',
      'Stack link',
      'Server trunk 1',
      'Server trunk 2',
      'Storage 1',
      'Storage 2',
      'Access trunk A',
      'Access trunk B',
    ]),
  )
  device(
    core,
    'core-sw-02',
    `${HO}.3`,
    'snmp',
    sw([
      'Uplink firewall',
      'Stack link',
      'Server trunk 1',
      'Server trunk 2',
      'Storage 1',
      'Storage 2',
      'Access trunk A',
      'Access trunk B',
    ]),
  )
  const access = group('Access switches', { type: 'group', id: net })
  for (let i = 1; i <= 11; i++)
    device(
      access,
      `sw-ho-acc-${String(i).padStart(2, '0')}`,
      `${HO}.${10 + i}`,
      'snmp',
      sw(accessPorts(i % 3 === 0 ? 8 : 6)),
    )
  const wifi = group('Wireless', { type: 'group', id: net })
  for (let i = 1; i <= 16; i++)
    device(wifi, `ap-ho-${String(i).padStart(2, '0')}`, `${HO}.${30 + i}`, 'snmp', ap())
  const cams = group('Cameras', { type: 'group', id: net })
  for (let i = 1; i <= 14; i++) {
    const specs = camera()
    // A camera being moved to the new loading bay: paused rather than left to fail.
    if (i === 7) specs.forEach((s) => (s.paused = 'Being moved to the loading bay'))
    device(cams, `cam-ho-${String(i).padStart(2, '0')}`, `${HO}.${50 + i}`, 'http', specs)
  }
  const phones = group('Phone system', { type: 'group', id: net })
  device(phones, 'pbx-ho-01', `${HO}.71`, 'ssh', [
    ...linux(['/', '/var/spool'], ['pbx', 'fail2ban']),
    { kind: 'tcp_port', name: 'SIP (5060)' },
    { kind: 'snmp_custom_oid', name: 'Active calls', values: { value: between(0, 14) } },
  ])
  device(phones, 'sip-trunk', `${PUB}.70`, 'tcp', [
    ping(),
    { kind: 'tcp_port', name: 'SIP (5060)' },
  ])
  for (let i = 1; i <= 4; i++)
    device(phones, `dect-ho-0${i}`, `${HO}.${71 + i}`, 'http', [
      ping(),
      { kind: 'http_status', name: 'Base station page' },
    ])

  const servers = group('Servers', hoRef)
  const virt = group('Virtualisation', { type: 'group', id: servers })
  const guests = [
    ['dc-01', 'dc-02', 'fs-01', 'sql-01'],
    ['print-01', 'rds-01', 'app-01', 'web-01'],
    ['web-02', 'relay-01', 'backup-01', 'proxy-01', 'mon-01'],
  ]
  guests.forEach((g, i) =>
    device(virt, `pve-0${i + 1}`, `${HO}.${100 + i + 1}`, 'https', [
      ping(),
      { kind: 'proxmox_node', name: 'Node' },
      { kind: 'proxmox_storage', name: 'Storage local-lvm' },
      { kind: 'proxmox_storage', name: 'Storage ceph-pool' },
      ...g.map((n): SensorSpec => ({ kind: 'proxmox_guest', name: `Guest ${n}` })),
    ]),
  )
  const win = group('Windows', { type: 'group', id: servers })
  device(
    win,
    'dc-01',
    `${HO}.111`,
    'winrm',
    windows_(
      ['C:'],
      [
        'Directory service',
        'DNS server',
        'DFS Replication',
        'Kerberos key distribution',
        'Netlogon',
        'Time service',
      ],
    ),
  )
  device(
    win,
    'dc-02',
    `${HO}.112`,
    'winrm',
    windows_(
      ['C:'],
      [
        'Directory service',
        'DNS server',
        'DFS Replication',
        'Kerberos key distribution',
        'Netlogon',
        'Time service',
      ],
    ),
  )
  device(
    win,
    'fs-01',
    `${HO}.113`,
    'winrm',
    windows_(['C:', 'D: (Shares)', 'E: (Projects)'], ['Server', 'DFS Namespace', 'Shadow Copy'], {
      disk: {
        kind: 'warning',
        message: 'Space used 88.4% is over the warning limit of 85%',
        values: { used_pct: 88.4, free_bytes: 232e9 },
      },
    }),
  )
  device(
    win,
    'sql-01',
    `${HO}.114`,
    'winrm',
    windows_(
      ['C:', 'D: (Data)', 'L: (Logs)'],
      ['Database engine', 'Database agent', 'Database browser'],
    ),
  )
  device(
    win,
    'print-01',
    `${HO}.115`,
    'winrm',
    windows_(['C:'], ['Print Spooler', 'Print scan server', 'Fax'], {
      paused: 'Fax line retired, removing next week',
    }),
  )
  const rds = device(
    win,
    'rds-01',
    `${HO}.116`,
    'winrm',
    windows_(
      ['C:', 'D: (Profiles)'],
      ['Remote desktop', 'Remote desktop gateway', 'Remote desktop licensing'],
    ),
  )
  device(
    win,
    'app-01',
    `${HO}.117`,
    'winrm',
    windows_(['C:', 'D: (Apps)'], ['Accounts API', 'Stock sync', 'Payroll export', 'Web server']),
  )
  const lin = group('Linux', { type: 'group', id: servers })
  device(
    lin,
    'web-01',
    `${HO}.121`,
    'ssh',
    linux(['/', '/var'], ['nginx', 'php-fpm', 'certbot.timer']),
  )
  device(
    lin,
    'web-02',
    `${HO}.122`,
    'ssh',
    linux(['/', '/var'], ['nginx', 'php-fpm', 'certbot.timer']),
  )
  device(
    lin,
    'relay-01',
    `${HO}.123`,
    'ssh',
    linux(['/', '/var/spool'], ['postfix', 'opendkim', 'rspamd']),
  )
  device(
    lin,
    'backup-01',
    `${HO}.124`,
    'ssh',
    linux(['/', '/srv/backup'], ['backup-agent', 'restic-prune.timer', 'smartd']),
  )
  device(lin, 'proxy-01', `${HO}.125`, 'ssh', linux(['/'], ['haproxy', 'keepalived']))
  device(lin, 'mon-01', `${HO}.126`, 'ssh', linux(['/', '/var/lib'], ['probeward', 'postgresql']))

  const storage = group('Storage and backup', hoRef)
  device(storage, 'nas-01', `${HO}.141`, 'snmp', nas(['Shares', 'Projects', 'Archive']))
  device(storage, 'nas-02', `${HO}.142`, 'snmp', nas(['Replica', 'Backups']))
  const jobs = [
    'dc-01 system state',
    'dc-02 system state',
    'fs-01 shares',
    'sql-01 databases',
    'sql-01 transaction logs',
    'rds-01 profiles',
    'app-01',
    'web-01 and web-02',
    'relay-01',
    'Mail archive',
    'nas-01 to nas-02 replication',
    'Offsite copy',
  ]
  const JOB_CHANNELS = [
    { key: 'duration_s', name: 'Duration', unit: 's' },
    { key: 'transferred_gb', name: 'Transferred', unit: 'GB' },
  ]
  const backupJobs = device(
    storage,
    'Backup jobs',
    `${HO}.124`,
    'push',
    jobs.map((j): SensorSpec => ({
      kind: 'http_push',
      name: `Nightly ${j}`,
      channels: JOB_CHANNELS,
      ...(j === 'sql-01 transaction logs'
        ? {
            problem: {
              kind: 'stale',
              message: 'No report for 26 hours; the job is expected every 24 hours',
            } as Problem,
          }
        : {}),
    })),
  )
  void backupJobs

  const power = group('Power', hoRef)
  device(power, 'ups-ho-01', `${HO}.151`, 'snmp', ups())
  device(power, 'ups-ho-02', `${HO}.152`, 'snmp', ups())

  const printers = group('Printers', hoRef)
  const printerNames = [
    'Reception',
    'Finance',
    'Sales',
    'Design A3',
    'Warehouse',
    'Board room',
    'Labels',
  ]
  printerNames.forEach((p, i) =>
    device(
      printers,
      `prn-ho-${String(i + 1).padStart(2, '0')} ${p}`,
      `${HO}.${161 + i}`,
      'snmp',
      printer(
        p === 'Finance'
          ? {
              kind: 'warning',
              message: 'Toner level 6% is under the warning limit of 10%',
              values: { value: 6 },
            }
          : undefined,
      ),
    ),
  )

  const services = group('Services', hoRef)
  device(services, 'Website', `${PUB}.10`, 'https', [
    web('/'),
    web('/products'),
    { kind: 'http_content', name: 'Contact form' },
    cert(`www.${D}`),
    { kind: 'dns', name: `A record www.${D}` },
  ])
  device(services, 'Mail', `${PUB}.20`, 'tcp', [
    { kind: 'tcp_port', name: 'SMTP (25)' },
    { kind: 'tcp_port', name: 'Submission (587)' },
    { kind: 'tcp_port', name: 'IMAPS (993)' },
    cert(`mail.${D}`),
    { kind: 'dns', name: `MX ${D}` },
    { kind: 'dns', name: `SPF ${D}` },
  ])
  device(services, 'DNS', `${HO}.111`, 'dns', [
    { kind: 'dns', name: `dc-01 resolves ${D}` },
    { kind: 'dns', name: `dc-02 resolves ${D}` },
    { kind: 'dns', name: 'dc-01 resolves outside names' },
    { kind: 'dns', name: 'dc-02 resolves outside names' },
    { kind: 'dns', name: `Public NS ${D}` },
  ])
  device(services, 'VPN', `${PUB}.30`, 'tcp', [
    { kind: 'tcp_port', name: 'Remote access (443)' },
    cert(`vpn.${D}`),
    { kind: 'snmp_custom_oid', name: 'Connected users', values: { value: between(6, 31) } },
  ])
  device(services, 'Certificates', `${HO}.1`, 'tls', [
    cert(`intranet.${D}`, {
      kind: 'warning',
      message: 'The certificate expires in 12 days, under the warning limit of 21 days',
      values: { days_remaining: 12 },
    }),
    cert(`rds.${D}`),
    cert(`files.${D}`),
    cert(`print.${D}`),
    cert(`helpdesk.${D}`),
    cert(`wiki.${D}`),
    cert(`autodiscover.${D}`),
  ])

  // ------------------------------------------------------------------ Mill Lane, over the VPN

  const mill = group('Mill Lane branch', hoRef)
  const millNet = group('Network', { type: 'group', id: mill })
  const ACCESS_DOWN = {
    kind: 'down' as const,
    message: 'Operational status is Down',
    values: { oper_status: 2, in_bps: 0, out_bps: 0 },
  }
  const millFw = device(
    millNet,
    'fw-ml-01',
    `${ML}.1`,
    'snmp',
    router(
      ['WAN fibre'],
      [
        port('LAN 1 (core switch)'),
        { kind: 'snmp_interface', name: 'LAN 2 (access switch)', problem: ACCESS_DOWN },
      ],
    ),
  )
  device(millNet, 'sw-ml-core', `${ML}.2`, 'snmp', sw(accessPorts(6)))
  const noReply = (addr: string) => `100% packet loss: no reply from ${addr} to 4 echo requests`
  const deadSwitch = `${ML}.3`
  const dead = device(
    millNet,
    'sw-ml-acc-01',
    deadSwitch,
    'snmp',
    sw(accessPorts(6)).map((s): SensorSpec => ({
      ...s,
      problem: {
        kind: 'failure',
        message: s.kind === 'ping' ? noReply(deadSwitch) : `No SNMP response from ${deadSwitch}`,
        streak: 23,
      },
    })),
  )
  const millBehind: { id: string; sensors: TreeSensor[] }[] = []
  const behind = (
    parent: string,
    name: string,
    addr: string,
    protocol: string,
    specs: SensorSpec[],
  ) => {
    const d = device(
      parent,
      name,
      addr,
      protocol,
      specs.map((s): SensorSpec => ({
        ...s,
        problem: {
          kind: 'failure',
          message: s.kind === 'ping' ? noReply(addr) : `No response from ${addr}`,
          streak: 22,
        },
      })),
    )
    millBehind.push(d)
    return d
  }
  behind(millNet, 'ap-ml-01', `${ML}.11`, 'snmp', ap())
  behind(millNet, 'ap-ml-02', `${ML}.12`, 'snmp', ap())
  device(millNet, 'ap-ml-03', `${ML}.13`, 'snmp', ap())
  behind(millNet, 'cam-ml-01', `${ML}.21`, 'http', camera())
  behind(millNet, 'cam-ml-02', `${ML}.22`, 'http', camera())
  device(millNet, 'cam-ml-03', `${ML}.23`, 'http', camera())
  const millOffice = group('Office', { type: 'group', id: mill })
  behind(millOffice, 'prn-ml-01 Front desk', `${ML}.31`, 'snmp', printer())
  device(millOffice, 'prn-ml-02 Workshop', `${ML}.32`, 'snmp', printer())
  device(millOffice, 'nas-ml-01', `${ML}.41`, 'snmp', nas(['Local copy']))
  behind(millOffice, 'door-ml-01', `${ML}.51`, 'http', [
    ping(),
    { kind: 'http_status', name: 'Controller page' },
  ])

  // The switch's other sensors wait on its ping as their master check; the devices behind it
  // depend on that ping explicitly. Everything there is failing and suppressed, not paging.
  const deadPing = dead.sensors[0]!
  for (const s of dead.sensors.slice(1)) s.status!.suppressed = true
  for (const d of millBehind) {
    for (const s of d.sensors) s.status!.suppressed = true
    dependencies.push({
      id: id('e'),
      created_at: ago(86400 * 120),
      dependent: { type: 'device', id: d.id },
      health_check: deadPing.id,
    })
  }
  deadPing.status!.acknowledged = true
  const ackIncident = id('f')
  deadPing.status!.open_incident_id = ackIncident
  incidents.push({
    id: ackIncident,
    opened_at: ago(23 * 60 - 40),
    probe_id: ho,
    device_id: dead.id,
    sensor_id: deadPing.id,
    severity: 'down',
    simulated: false,
    summary: `sw-ml-acc-01 / Ping: ${noReply(deadSwitch)}`,
    facts: {},
    acknowledged_at: ago(11 * 60),
    acknowledged_by_name: 'Priya Okafor',
    ack_note: 'Switch is dead, replacement on the way from head office.',
  })
  const portDown = millFw.sensors.find((s) => s.name === 'LAN 2 (access switch)')!
  const portIncident = id('f')
  portDown.status!.open_incident_id = portIncident
  portDown.status!.consecutive_failures = 22
  incidents.push({
    id: portIncident,
    opened_at: ago(21 * 60),
    probe_id: ho,
    device_id: millFw.id,
    sensor_id: portDown.id,
    severity: 'down',
    simulated: false,
    summary: 'fw-ml-01 / LAN 2 (access switch): Operational status is Down',
    facts: {},
  })

  // ------------------------------------------------------------------ Harbour Road, own probe

  const hb = probe('Harbour Road branch', false)
  const hbRef = { type: 'probe' as const, id: hb }
  const hbNet = group('Network', hbRef)
  device(
    hbNet,
    'fw-hb-01',
    `${HB}.129`,
    'snmp',
    router(['WAN fibre', 'WAN 4G backup'], [port('LAN trunk')]),
  )
  // Two ports that are busy at this hour have gone quiet with their links still up.
  device(
    hbNet,
    'sw-hb-core',
    `${HB}.130`,
    'snmp',
    sw(accessPorts(6)).map((s): SensorSpec =>
      s.name === 'Port 3' || s.name === 'Port 4'
        ? { ...s, problem: { kind: 'anomaly', channel: 'in_bps', breach: 'below', since: 1500 } }
        : s,
    ),
  )
  for (let i = 1; i <= 3; i++)
    device(hbNet, `sw-hb-acc-0${i}`, `${HB}.${130 + i}`, 'snmp', sw(accessPorts(6)))
  for (let i = 1; i <= 8; i++) device(hbNet, `ap-hb-0${i}`, `${HB}.${140 + i}`, 'snmp', ap())
  for (let i = 1; i <= 7; i++) device(hbNet, `cam-hb-0${i}`, `${HB}.${150 + i}`, 'http', camera())
  const hbServers = group('Servers', hbRef)
  device(
    hbServers,
    'fs-hb-01',
    `${HB}.161`,
    'winrm',
    windows_(['C:', 'D: (Shares)'], ['Server', 'DFS Replication', 'Print Spooler']),
  )
  device(hbServers, 'nas-hb-01', `${HB}.162`, 'snmp', nas(['Shares', 'Local copy']))
  device(hbServers, 'probe-hb', `${HB}.163`, 'ssh', linux(['/'], ['probeward-probe']))
  const hbPrinters = group('Printers', hbRef)
  ;['Counter', 'Back office', 'Dispatch labels'].forEach((p, i) =>
    device(hbPrinters, `prn-hb-0${i + 1} ${p}`, `${HB}.${171 + i}`, 'snmp', printer()),
  )

  // ------------------------------------------------------------------ cloud, own probe

  const cl = probe('Cloud probe', false)
  const cloud = group('Cloud', { type: 'probe', id: cl })
  device(cloud, 'Website from outside', `${PUB}.10`, 'https', [
    web('/'),
    web('/shop'),
    cert(`www.${D}`),
    { kind: 'dns', name: `A record www.${D}` },
  ])
  device(cloud, 'Online shop', `${PUB}.11`, 'https', [
    web('/'),
    { kind: 'http_content', name: 'Checkout page' },
    { kind: 'http_content', name: 'Payment provider callback' },
    cert(`shop.${D}`),
  ])
  device(cloud, 'Hosted CRM', `${PUB}.50`, 'https', [
    web('/login'),
    web('/api/health'),
    cert(`crm.${D}`),
  ])
  device(cloud, 'Payroll portal', `${PUB}.60`, 'https', [web('/'), cert(`payroll.${D}`)])
  device(cloud, 'Mail from outside', `${PUB}.20`, 'tcp', [
    { kind: 'tcp_port', name: 'SMTP (25)' },
    { kind: 'tcp_port', name: 'IMAPS (993)' },
    cert(`mail.${D}`),
  ])
  device(cloud, 'VPN from outside', `${PUB}.30`, 'tcp', [
    ping(),
    { kind: 'tcp_port', name: 'Remote access (443)' },
    { kind: 'tcp_port', name: 'Site-to-site (500)' },
  ])
  device(cloud, 'Public DNS', `${PUB}.53`, 'dns', [
    { kind: 'dns', name: `NS ${D} (first)` },
    { kind: 'dns', name: `NS ${D} (second)` },
    { kind: 'dns', name: `MX ${D}` },
  ])
  device(cloud, 'probe-cloud', `${PUB}.40`, 'ssh', linux(['/'], ['probeward-probe']))

  // ------------------------------------------------------------------ the maintenance window

  // rds-01 is being patched: its window is open and polling carries on, so its state is
  // still measured but nothing pages.
  const windowId = id('9')
  const start = new Date(now.getTime() - 25 * 60 * 1000)
  const end = new Date(now.getTime() + 95 * 60 * 1000)
  windows.push({
    id: windowId,
    name: 'Monthly patching rds-01',
    reason: 'Cumulative update and reboot',
    node: { type: 'device', id: rds.id },
    node_name: 'rds-01',
    active: true,
    stop_polling: false,
    timing: { type: 'once', start: start.toISOString(), end: end.toISOString() },
    current: { start: start.toISOString(), end: end.toISOString() },
    upcoming: [],
    created_at: ago(86400 * 6),
    created_by_name: 'Priya Okafor',
    updated_at: ago(86400 * 6),
    version: 1,
  })
  for (const s of rds.sensors)
    s.status!.maintenance = {
      name: 'Monthly patching rds-01',
      window: windowId,
      until: end.toISOString(),
      stop_polling: false,
    }

  const used = new Set(sensors.map((s) => s.kind))
  const kinds: SensorKindInfo[] = Object.entries(KINDS)
    .filter(([k]) => used.has(k))
    .map(([kind, k]) => ({
      kind,
      display_name: k.name,
      description: '',
      failure_means: '',
      admin_only: false,
      reachability: Boolean(k.reachability),
      suggested_interval_secs: kind === 'http_push' ? 86400 : 60,
      params_schema: {},
      credential: null,
      channels: k.channels.map((c) => ({
        key: c.key,
        name: c.name,
        unit: c.unit,
        optional: false,
        value_map: c.value_map ?? [],
      })),
    }))

  return {
    now,
    tree: { revision: 1, probes, groups, devices, sensors, dependencies },
    incidents,
    windows,
    kinds,
    channelNames,
  }
}

/** One change the live demo plays: a sensor's new status. */
export interface DemoChange {
  sensorId: string
  status: SensorStatus
}

/**
 * The changes the live demo plays in turn, one every few seconds: ordinary things that come
 * and go (a busy processor, a slow page, a backup reporting in) while the main picture stays.
 * Each entry goes there and back, so the estate returns to where it started.
 */
export function demoChanges(
  estate: DemoEstate,
  clock: () => Date = () => new Date(),
): () => DemoChange {
  const { sensors, devices } = estate.tree
  const deviceName = new Map(devices.map((d) => [d.id, d.name]))
  const find = (device: string, sensor: string) =>
    sensors.find((s) => deviceName.get(s.device_id) === device && s.name === sensor)
  const steps: [TreeSensor | undefined, Partial<SensorStatus>][] = [
    [
      find('sql-01', 'CPU'),
      { health: 'warning', message: 'CPU load 91% is over the warning limit of 85%' },
    ],
    [
      find('Website from outside', 'GET /shop'),
      {
        health: 'warning',
        message: 'Response time 2,840 ms is over the warning limit of 2,000 ms',
      },
    ],
    [
      find('ap-ho-07', 'Ping'),
      {
        freshness: 'collection_failure',
        freshness_reason: '100% packet loss: no reply from 192.0.2.37 to 4 echo requests',
        consecutive_failures: 1,
      },
    ],
    [
      find('Backup jobs', 'Nightly sql-01 transaction logs'),
      {
        freshness: 'fresh',
        freshness_reason: null,
        missed_intervals: 0,
        message: 'Completed in 14 minutes',
      },
    ],
    [
      find('nas-01', 'Memory'),
      { health: 'warning', message: 'Memory used 87% is over the warning limit of 85%' },
    ],
  ]
  const usable = steps.filter((s): s is [TreeSensor, Partial<SensorStatus>] =>
    Boolean(s[0]?.status),
  )
  const original = new Map(usable.map(([s]) => [s.id, { ...s.status! }]))
  let i = 0
  return () => {
    const [sensor, change] = usable[Math.floor(i / 2) % usable.length]!
    const changed = i % 2 === 0
    i++
    const base = original.get(sensor.id)!
    const status: SensorStatus = {
      ...base,
      ...(changed ? change : {}),
      updated_at: clock().toISOString(),
    }
    sensor.status = status
    return { sensorId: sensor.id, status }
  }
}

/** What the demo answers to one API call; a `null` body means no content. */
export interface DemoAnswer {
  status: number
  body: unknown
}

const DEMO_USER = {
  id: '00000000-0000-4000-8000-00000000d3e0',
  username: 'demo',
  display_name: 'Demo viewer',
  role: 'viewer' as const,
  break_glass: false,
  disabled: false,
  has_password: false,
  totp_enabled: false,
  created_at: '2026-01-05T09:00:00Z',
  updated_at: '2026-01-05T09:00:00Z',
  version: 1,
}

/**
 * The API as far as the demo goes: the calls the shell, the overview, the list and the alarms
 * make. Everything is read-only; other pages are told they are not part of the demo.
 */
/**
 * The Anomalies page of the demo, built from the sensors that carry anomalies: a port that is
 * quiet against a busy usual range, or busy against a quiet one. The numbers are illustrative.
 */
function demoAnomalies(estate: DemoEstate): AnomaliesResponse {
  const { devices, sensors } = estate.tree
  const byDevice = new Map<string, ActiveAnomaly[]>()
  for (const s of sensors)
    for (const a of s.status?.anomalies ?? []) {
      const below = a.breach === 'below'
      const items = byDevice.get(s.device_id) ?? []
      items.push({
        sensor_id: s.id,
        sensor_name: s.name,
        channel: a.channel,
        channel_name: a.channel === 'in_bps' ? 'Traffic in' : 'Traffic out',
        unit: 'bit/s',
        breach: a.breach,
        since: a.since,
        value: below ? 12_000 : 412_000_000,
        lower: below ? 18_000_000 : 21_000_000,
        usual: below ? 46_000_000 : 44_000_000,
        upper: below ? 95_000_000 : 88_000_000,
      })
      byDevice.set(s.device_id, items)
    }
  return {
    devices: [...byDevice]
      .map(([id, anomalies]) => ({
        device_id: id,
        device_name: devices.find((d) => d.id === id)?.name ?? '',
        group_path: [],
        anomalies,
      }))
      .sort((x, y) => y.anomalies.length - x.anomalies.length),
  }
}

export function demoAnswer(estate: DemoEstate, method: string, url: string): DemoAnswer {
  const path = new URL(url, 'http://demo.invalid').pathname
  if (method !== 'GET') {
    if (path === '/api/v1/auth/logout') return { status: 204, body: null }
    return {
      status: 403,
      body: { error: { code: 'demo_read_only', message: 'The demo estate is read-only.' } },
    }
  }
  const { probes, devices, sensors } = estate.tree
  switch (path) {
    case '/api/v1/setup':
      return { status: 200, body: { needed: false } }
    case '/api/v1/auth/session':
      return {
        status: 200,
        body: {
          authenticated: true,
          second_factor_required: false,
          user: DEMO_USER,
          global_actions: ['read'],
          expires_at: null,
        },
      }
    case '/api/v1/tree':
      return { status: 200, body: estate.tree }
    case '/api/v1/incidents':
      return { status: 200, body: { items: estate.incidents, next_cursor: null } }
    case '/api/v1/maintenance-windows':
      return { status: 200, body: estate.windows }
    case '/api/v1/anomalies':
      return { status: 200, body: demoAnomalies(estate) }
    case '/api/v1/sensor-kinds':
      return { status: 200, body: estate.kinds }
    case '/api/v1/channel-names':
      return { status: 200, body: estate.channelNames }
    case '/api/v1/system/status':
      return {
        status: 200,
        body: {
          version: 'demo',
          database_ok: true,
          audit_misses: 0,
          heartbeat_missing: false,
          heartbeat_warning_dismissed: false,
          event_subscribers: 1,
          open_incidents: estate.incidents.length,
          probes: probes.length,
          devices: devices.length,
          sensors: sensors.length,
          started_at: new Date(estate.now.getTime() - 12 * 86400 * 1000).toISOString(),
          uptime_secs: 12 * 86400,
          runtime: { attached: true, healthy: true, detail: 'Demo estate, no runtime' },
        },
      }
    case '/api/v1/settings':
      return {
        status: 200,
        body: {
          audit_retention_days: 365,
          effective_public_url: 'http://localhost:5173',
          raw_retention_days: 30,
          rollup_5m_retention_days: 90,
          rollup_1h_retention_days: 730,
          timeline_retention_days: 365,
        },
      }
    case '/api/v1/credentials':
    case '/api/v1/destinations':
    case '/api/v1/schedules':
    case '/api/v1/users':
    case '/api/v1/deliveries/attention':
      return { status: 200, body: [] }
  }
  return {
    status: 404,
    body: { error: { code: 'not_found', message: 'This page is not part of the demo estate.' } },
  }
}
