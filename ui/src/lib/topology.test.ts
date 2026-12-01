import { describe, expect, it } from 'vitest'
import type { TopologyProposal, TopologyScan } from '@/api/types'
import { sampleTree } from './testData'
import {
  devicesInScope,
  evidenceText,
  isActiveScan,
  latestFor,
  scopeOptions,
  whyNotAcceptable,
} from './topology'
import { buildTree } from './treeModel'

function proposal(over: Partial<TopologyProposal> = {}): TopologyProposal {
  return {
    device_id: 'd1',
    device_name: 'access',
    address: '192.0.2.3',
    read: true,
    parent_id: 'd2',
    parent_name: 'dist',
    protocol: 'lldp',
    parent_port: 'Gi2',
    child_port: 'Fa0',
    devices_on_port: 1,
    note: null,
    confidence: 'high',
    reason: null,
    parent_has_master_check: true,
    current: 'none',
    current_dependencies: [],
    ...over,
  }
}

describe('scopes', () => {
  const built = buildTree(sampleTree())

  it('offers the local probe and its groups, in the tree order', () => {
    const o = scopeOptions(built.roots)
    expect(o.map((x) => x.label)).toEqual(['Every device of the local probe', 'Servers', 'Network'])
    expect(o[0]).toMatchObject({ value: 'probe:p', groupId: null })
    expect(o[2]).toMatchObject({ value: 'group:g2', groupId: 'g2' })
  })

  it('leaves out a remote probe, which scans do not cover', () => {
    const t = sampleTree()
    t.probes[0]!.is_local = false
    expect(scopeOptions(buildTree(t).roots)).toEqual([])
  })

  it('lists the devices of a scope by name', () => {
    const o = scopeOptions(built.roots)
    expect(devicesInScope(built.roots, o[0]!).map((d) => d.name)).toEqual([
      'db-01',
      'sw-01',
      'web-01',
    ])
    expect(devicesInScope(built.roots, o[2]!).map((d) => d.name)).toEqual(['sw-01'])
  })

  it('finds the newest scan of exactly the scope', () => {
    const scan = (id: string, group: string | null) =>
      ({ id, probe_id: 'p', group_id: group, status: 'finished' }) as TopologyScan
    const scans = [scan('a', 'g1'), scan('b', null), scan('c', null)]
    const o = scopeOptions(built.roots)
    expect(latestFor(scans, o[0]!)?.id).toBe('b')
    expect(latestFor(scans, o[1]!)?.id).toBe('a')
    expect(latestFor(scans, o[2]!)).toBeNull()
  })
})

describe('proposals', () => {
  it('describes the link', () => {
    expect(evidenceText(proposal())).toBe('port Gi2 on dist, its port Fa0')
    expect(evidenceText(proposal({ child_port: null }))).toBe('port Gi2 on dist')
    expect(evidenceText(proposal({ parent_port: null }))).toBe('')
  })

  it('says why a proposal cannot be accepted', () => {
    expect(whyNotAcceptable(proposal())).toBeNull()
    expect(whyNotAcceptable(proposal({ current: 'different' }))).toBeNull()
    expect(whyNotAcceptable(proposal({ parent_id: null }))).toMatch(/No parent/)
    expect(whyNotAcceptable(proposal({ current: 'this_parent' }))).toMatch(/already set/)
    expect(whyNotAcceptable(proposal({ parent_has_master_check: false }))).toMatch(
      /dist has no master check/,
    )
    expect(whyNotAcceptable(proposal({ current: 'gone' }))).toMatch(/no longer exists/)
  })

  it('knows which scans are still running', () => {
    expect(isActiveScan({ status: 'queued' })).toBe(true)
    expect(isActiveScan({ status: 'running' })).toBe(true)
    expect(isActiveScan({ status: 'finished' })).toBe(false)
    expect(isActiveScan(null)).toBe(false)
  })
})
