import { describe, expect, it } from 'vitest'
import type { DiscoveryResult } from '@/api/types'
import { checkLabel, checksOf, identityOf, previewFor, reachabilityOnly } from './discovery'
import { readFacts } from './incidentFacts'
import { ROLE_ACTIONS } from './access'
import { actionsFor, describeDeletePreview, rememberVersion, versionFor } from './nodeActions'
import { sampleTree } from './testData'
import { buildTree } from './treeModel'

const result = (over: Partial<DiscoveryResult> = {}): DiscoveryResult => ({
  address: '192.0.2.10',
  responded: true,
  fingerprint: {},
  proposal: {
    device: { name: 'web-01', protocol: 'ssh' },
    sensors: [
      { discovery_key: 'ping', kind: 'ping', name: 'Ping' },
      { discovery_key: 'load', kind: 'ssh_load', name: 'Load' },
    ],
  },
  ...over,
})

describe('discovery results', () => {
  it('reads the per-check outcomes with the reason a check failed', () => {
    const checks = checksOf({
      checks: [
        { check: 'icmp', ok: true, detail: 'echo reply in 0.4 ms' },
        { check: 'snmp:v2c', ok: false, detail: 'authentication failed', failure: 'auth_failed' },
      ],
    })
    expect(checks).toEqual([
      { check: 'icmp', ok: true, detail: 'echo reply in 0.4 ms' },
      { check: 'snmp:v2c', ok: false, detail: 'authentication failed' },
    ])
    expect(checkLabel('tcp:443')).toBe('TCP port 443')
    expect(checkLabel('snmp:v2c')).toBe('SNMP v1/v2c')
    expect(checksOf({})).toEqual([])
    expect(checksOf(null)).toEqual([])
  })

  it('says what the device says it is', () => {
    expect(
      identityOf({
        snmp: { sys_name: 'sw-edge-04', sys_descr: 'Edge switch' },
        ssh: { uname: 'Linux 6.8' },
      }),
    ).toEqual(['sw-edge-04', 'Edge switch', 'Linux 6.8'])
  })

  it('labels an ICMP-only match as reachability only', () => {
    expect(
      reachabilityOnly(
        result({ proposal: { device: { name: 'x', protocol: 'icmp' }, sensors: [] } }),
      ),
    ).toBe(true)
    expect(reachabilityOnly(result())).toBe(false)
    expect(reachabilityOnly(result({ responded: false, proposal: null }))).toBe(false)
  })
})

describe('rediscovery preview', () => {
  const tree = buildTree(sampleTree())

  it('says a new address becomes a new device with every proposed sensor', () => {
    const p = previewFor(result({ address: '198.51.100.7' }), tree)!
    expect(p.state).toBe('new')
    expect(p.additions).toHaveLength(2)
    expect(p.optional).toHaveLength(0)
  })

  it('finds the existing device by address and proposes only what is missing', () => {
    // web-01 already has Ping and Disk /; the proposal has Ping and Load.
    const p = previewFor(result({ address: '192.0.2.10' }), tree)!
    expect(p.state).toBe('existing')
    expect(p.deviceName).toBe('web-01')
    expect(p.additions!.map((s) => s.name)).toEqual(['Load'])
    expect(p.unchanged!.map((s) => s.name)).toEqual(['Ping'])
  })

  it('lists parked guests as optional and does not add them unless asked', () => {
    const r = result({
      address: '198.51.100.7',
      proposal: {
        device: { name: 'pve' },
        sensors: [
          {
            discovery_key: 'proxmox_guest:100',
            kind: 'proxmox_guest',
            name: 'Guest 100',
            selected: true,
          },
          {
            discovery_key: 'proxmox_guest:102',
            kind: 'proxmox_guest',
            name: 'Guest 102',
            selected: false,
          },
        ],
      },
    })
    const p = previewFor(r, tree)!
    expect(p.additions!.map((s) => s.name)).toEqual(['Guest 100'])
    expect(p.optional!.map((s) => s.name)).toEqual(['Guest 102'])
  })

  it('has no preview when nothing was proposed', () => {
    expect(previewFor(result({ proposal: null }), tree)).toBeNull()
  })
})

describe('incident facts', () => {
  it('reads trigger, last good sample, dependency path and suppressed checks', () => {
    const f = readFacts({
      trigger: { type: 'error_limit', channel: 'cpu_pct', limit: 95 },
      last_good: { age_secs: 120, sample: { channels: [{ key: 'cpu_pct', value: 40 }] } },
      dependency_path: [
        { sensor: { name: 'Ping' }, device: { name: 'sw-01' }, status: { health: 'down' } },
      ],
      suppressed: [
        { sensor: { name: 'CPU' }, device: { name: 'sw-01' }, reason: 'master check down' },
      ],
    })
    expect(f.trigger[0]).toEqual({ label: 'Trigger', value: 'Error limit' })
    expect(f.trigger).toContainEqual({ label: 'Limit', value: '95' })
    expect(f.lastGood).toEqual({ values: [{ name: 'cpu_pct', text: '40' }], ageSecs: 120 })
    expect(f.dependencyPath).toEqual([{ sensor: 'Ping', device: 'sw-01', detail: 'down' }])
    expect(f.suppressed[0]!.detail).toBe('master check down')
  })

  it('reads the triggers the engine records in plain words', () => {
    const limit = readFacts({
      trigger: {
        type: 'limit',
        channel: 'response_ms',
        value: 812,
        bound: 'error_max',
        limit: 500,
        health: 'down',
      },
    })
    expect(limit.trigger[0]).toEqual({ label: 'Trigger', value: 'A channel crossed a limit' })
    expect(limit.trigger).toContainEqual({ label: 'Limit crossed', value: 'error maximum' })
    const sim = readFacts({ trigger: { type: 'simulated', by: '0190-user-id' } })
    expect(sim.trigger).toEqual([{ label: 'Trigger', value: 'Simulated error' }])
    const fail = readFacts({ trigger: { type: 'failure', kind: 'timeout', message: 'no answer' } })
    expect(fail.trigger).toContainEqual({ label: 'Failure', value: 'Timeout' })
  })

  it('renders what it has from a partial or empty record', () => {
    expect(readFacts({}).trigger).toEqual([])
    expect(readFacts(null).dependencyPath).toEqual([])
    expect(
      readFacts({ last_good: { sample: { channels: [{ key: 'x', value: null }] } } }).lastGood!
        .values[0]!.text,
    ).toBe('no value')
  })
})

describe('node actions', () => {
  type Subject = Omit<Parameters<typeof actionsFor>[0], 'actions'>
  const ids = (role: 'viewer' | 'operator' | null, s: Subject) => {
    const here = role ? ROLE_ACTIONS[role] : []
    return actionsFor({ ...s, actions: here }, here).map((a) => a.id)
  }

  it('offers a viewer nothing but opening the node', () => {
    expect(ids('viewer', { kind: 'sensor', paused: false })).toEqual(['open'])
    expect(ids(null, { kind: 'group', paused: false })).toEqual(['open'])
  })

  it('has one entry for the page, named after the node, and none for editing beside it', () => {
    for (const kind of ['probe', 'group', 'device', 'sensor'] as const) {
      const items = actionsFor({ kind, paused: false, actions: ['read', 'configure'] }, [
        'read',
        'configure',
      ])
      expect(items[0]).toMatchObject({ id: 'open', label: `Open ${kind} page` })
      expect(items.filter((i) => /^(open|edit)/i.test(i.label))).toHaveLength(1)
    }
  })

  it('follows the actions the API gives on the node, not a role', () => {
    const only = (here: Parameters<typeof actionsFor>[1]) =>
      actionsFor({ kind: 'sensor', paused: false, actions: here }, here).map((a) => a.id)
    expect(only(['read', 'control'])).toEqual(
      expect.arrayContaining(['scan_now', 'simulate', 'pause']),
    )
    expect(only(['read', 'control'])).not.toContain('delete')
    expect(only(['read', 'configure'])).toEqual(expect.arrayContaining(['delete']))
    expect(only(['read', 'configure'])).not.toContain('scan_now')
  })

  it('offers an operator the instant controls on a sensor', () => {
    const a = ids('operator', { kind: 'sensor', paused: false })
    expect(a).toEqual(expect.arrayContaining(['scan_now', 'simulate', 'pause', 'delete']))
    expect(a).not.toContain('acknowledge')
    expect(a).not.toContain('resume')
  })

  it('offers acknowledge only with an open incident, resume only when paused, clear only when simulated', () => {
    const a = ids('operator', {
      kind: 'sensor',
      paused: true,
      simulated: true,
      hasOpenIncident: true,
    })
    expect(a).toEqual(expect.arrayContaining(['acknowledge', 'resume', 'clear_simulation']))
    expect(a).not.toContain('pause')
    expect(a).not.toContain('simulate')
  })

  it('lets groups and probes add children, and devices add sensors', () => {
    expect(ids('operator', { kind: 'group', paused: false })).toEqual(
      expect.arrayContaining(['add_group', 'add_device', 'move']),
    )
    expect(ids('operator', { kind: 'device', paused: false })).toEqual(
      expect.arrayContaining(['add_sensor', 'move']),
    )
    expect(ids('operator', { kind: 'probe', paused: false })).not.toContain('delete')
  })
})

describe('delete preview', () => {
  it('lists exactly what will go and skips zeros', () => {
    expect(
      describeDeletePreview({
        groups: 0,
        devices: 1,
        sensors: 3,
        incidents: 0,
        scans: 12345,
        dependencies: 1,
      }),
    ).toEqual(['1 device', '3 sensors', '1 dependency', '12,345 stored scan results'])
  })
})

describe('versionFor', () => {
  it('sends the newest version this tab wrote, not an older copy a page still holds', () => {
    const t = { kind: 'sensor' as const, id: 'v1', version: 1 }
    expect(versionFor(t)).toBe(1)
    rememberVersion('sensor', 'v1', 2)
    expect(versionFor(t)).toBe(2)
    // A page that has caught up, or a change from elsewhere, wins when it is newer.
    expect(versionFor({ ...t, version: 5 })).toBe(5)
    rememberVersion('sensor', 'v1', 1)
    expect(versionFor(t)).toBe(2)
  })
})
