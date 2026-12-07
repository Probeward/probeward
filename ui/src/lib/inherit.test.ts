import { describe, expect, it } from 'vitest'
import type { EffectiveSettings, NodeRef } from '@/api/types'
import {
  clearPatch,
  credentialNote,
  describeSource,
  overridePatch,
  parseWhole,
  SETTING_DEFS,
  settingRows,
} from './inherit'

const group: NodeRef = { type: 'group', id: 'g1' }
const device: NodeRef = { type: 'device', id: 'd1' }
const defaults = { source: { from: 'default' as const } }
const fromGroup = { source: { from: 'node' as const, node: group, node_name: 'Servers' } }

function effective(over: Partial<EffectiveSettings> = {}): EffectiveSettings {
  return {
    interval_secs: { ...defaults, value: 60 },
    failure_count: { ...defaults, value: 3 },
    max_concurrent_polls: { ...defaults, value: 4 },
    settle_secs: { ...defaults, value: 0 },
    notify: { ...defaults, value: [] },
    repeat_interval_secs: { ...defaults, value: 1800 },
    snmp_credential: { ...defaults },
    ssh_credential: { ...defaults },
    windows_credential: { ...defaults },
    radius_credential: { ...defaults },
    vsphere_credential: { ...defaults },
    tls_client_credential: { ...defaults },
    aws_credential: { ...defaults },
    kubernetes_credential: { ...defaults },
    secret_credential: { ...defaults },
    login_credential: { ...defaults },
    monitoring_schedule: { ...defaults },
    warden: { ...defaults },
    timeout_clamped: false,
    timeout_ms: { ...defaults, value: 10_000 },
    ...over,
  }
}

const names = {
  credential: (id: string) => `cred ${id}`,
  destination: (id: string) => `dest ${id}`,
  schedule: (id: string) => `schedule ${id}`,
}

describe('describeSource', () => {
  it('says default for a built-in value', () => {
    expect(describeSource(defaults.source, device)).toEqual({
      tone: 'default',
      text: 'default',
      link: null,
    })
  })
  it('names the node an inherited value comes from, and links to it', () => {
    expect(describeSource(fromGroup.source, device)).toEqual({
      tone: 'inherited',
      text: 'inherited from group Servers',
      link: group,
    })
  })
  it('says set here when the node itself holds the value', () => {
    expect(describeSource(fromGroup.source, group)).toEqual({
      tone: 'own',
      text: 'set here',
      link: null,
    })
  })
  it('does not call another node of the same id but different type its own', () => {
    expect(
      describeSource(
        { from: 'node', node: { type: 'group', id: 'x' }, node_name: 'G' },
        { type: 'device', id: 'x' },
      ).tone,
    ).toBe('inherited')
  })
})

describe('settingRows', () => {
  it('shows the effective value and where it comes from', () => {
    const rows = settingRows(
      effective({ interval_secs: { ...fromGroup, value: 120 } }),
      {},
      device,
      names,
    )
    const interval = rows.find((r) => r.def.key === 'interval_secs')!
    expect(interval.effectiveText).toBe('2 m')
    expect(interval.source.text).toBe('inherited from group Servers')
    expect(interval.overridden).toBe(false)
  })

  it('marks a field the node overrides, and lets it be cleared', () => {
    const own = { interval_secs: 30 }
    const eff = effective({
      interval_secs: { source: { from: 'node', node: device, node_name: 'web-01' }, value: 30 },
    })
    const interval = settingRows(eff, own, device, names).find(
      (r) => r.def.key === 'interval_secs',
    )!
    expect(interval.overridden).toBe(true)
    expect(interval.source.tone).toBe('own')
    expect(interval.own).toBe(30)
    expect(clearPatch('interval_secs')).toEqual({ interval_secs: null })
  })

  it('writes an override as the value itself', () => {
    expect(overridePatch('failure_count', 5)).toEqual({ failure_count: 5 })
  })

  it('reports the timeout in seconds and notes when it was shortened', () => {
    const rows = settingRows(effective({ timeout_clamped: true }), {}, device, names)
    const t = rows.find((r) => r.def.key === 'timeout_secs')!
    expect(t.effectiveText).toBe('10 s')
    expect(t.note).toMatch(/interval/)
  })

  it('resolves credential and destination names', () => {
    const rows = settingRows(
      effective({
        snmp_credential: { ...fromGroup, value: 'c1' },
        notify: {
          ...fromGroup,
          value: [{ destination: 'n1', on_warning: true }, { destination: 'n2' }],
        },
      }),
      {},
      device,
      names,
    )
    expect(rows.find((r) => r.def.key === 'snmp_credential')!.effectiveText).toBe('cred c1')
    expect(rows.find((r) => r.def.key === 'ssh_credential')!.effectiveText).toBe('none')
    expect(rows.find((r) => r.def.key === 'windows_credential')!.effectiveText).toBe('none')
    expect(rows.find((r) => r.def.key === 'notify')!.effectiveText).toBe(
      'dest n1 (also on warning), dest n2',
    )
  })

  it('names schedules on rules and the monitoring schedule, with its source', () => {
    const rows = settingRows(
      effective({
        monitoring_schedule: { ...fromGroup, value: 's1' },
        notify: {
          ...defaults,
          value: [{ destination: 'n1', on_warning: true, schedule: 's2' }],
        },
      }),
      {},
      device,
      names,
    )
    const m = rows.find((r) => r.def.key === 'monitoring_schedule')!
    expect(m.effectiveText).toBe('schedule s1')
    expect(m.source.text).toBe('inherited from group Servers')
    expect(rows.find((r) => r.def.key === 'notify')!.effectiveText).toBe(
      'dest n1 (also on warning, during schedule s2)',
    )
  })

  it('shows an opt-out with always as set here', () => {
    const rows = settingRows(
      effective({ monitoring_schedule: { source: { from: 'node', node: device } } }),
      { monitoring_schedule: 'always' },
      device,
      names,
    )
    const m = rows.find((r) => r.def.key === 'monitoring_schedule')!
    expect(m.effectiveText).toBe('always monitored')
    expect(m.source.tone).toBe('own')
    expect(m.overridden).toBe(true)
  })

  it('says nobody when the list is empty', () => {
    expect(
      settingRows(effective(), { notify: [] }, device, names).find((r) => r.def.key === 'notify')!
        .effectiveText,
    ).toBe('nobody')
  })

  it('has a row for every setting the API accepts', () => {
    expect(SETTING_DEFS.map((d) => d.key).sort()).toEqual(
      [
        'aws_credential',
        'failure_count',
        'interval_secs',
        'kubernetes_credential',
        'login_credential',
        'max_concurrent_polls',
        'monitoring_schedule',
        'notify',
        'radius_credential',
        'repeat_interval_secs',
        'secret_credential',
        'settle_secs',
        'snmp_credential',
        'ssh_credential',
        'timeout_secs',
        'tls_client_credential',
        'vsphere_credential',
        'windows_credential',
      ].sort(),
    )
  })
})

describe('parseWhole', () => {
  const interval = SETTING_DEFS.find((d) => d.key === 'interval_secs')!
  it('accepts a whole number in range', () => {
    expect(parseWhole(' 60 ', interval)).toBe(60)
  })
  it('rejects text, fractions and out-of-range numbers', () => {
    expect(parseWhole('abc', interval)).toBeNull()
    expect(parseWhole('1.5', interval)).toBeNull()
    expect(parseWhole('-5', interval)).toBeNull()
    expect(parseWhole('1', interval)).toBeNull()
    expect(parseWhole('999999999', interval)).toBeNull()
  })
  it('allows zero where the field allows it', () => {
    expect(
      parseWhole(
        '0',
        SETTING_DEFS.find((d) => d.key === 'repeat_interval_secs')!,
      ),
    ).toBe(0)
  })
})

describe('credentialNote', () => {
  it('names the credential setting the kind reads', () => {
    expect(credentialNote('windows_credential')).toMatch(
      /^This sensor needs a Windows credential\./,
    )
    expect(credentialNote('radius_credential')).toMatch(/^This sensor needs a RADIUS credential\./)
    expect(credentialNote('vsphere_credential')).toMatch(
      /^This sensor needs a vSphere credential\./,
    )
    expect(credentialNote('tls_client_credential')).toMatch(
      /^This sensor needs a TLS client credential\./,
    )
    expect(credentialNote('aws_credential')).toMatch(/^This sensor needs an AWS credential\./)
    expect(credentialNote('kubernetes_credential')).toMatch(
      /^This sensor needs a Kubernetes credential\./,
    )
    expect(credentialNote('ssh_credential')).toMatch(/^This sensor needs an SSH credential\./)
    expect(credentialNote('snmp_credential')).toMatch(/^This sensor needs an SNMP credential\./)
    expect(credentialNote('secret_credential')).toMatch(/^This sensor needs a secret credential\./)
    expect(credentialNote('login_credential')).toMatch(/^This sensor needs a login credential\./)
  })

  it('says nothing for a source that is not a credential setting', () => {
    expect(credentialNote('interval_secs')).toBeNull()
    expect(credentialNote('params.credential')).toBeNull()
  })
})
