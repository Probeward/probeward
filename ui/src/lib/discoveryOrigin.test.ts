import { describe, expect, it } from 'vitest'
import type { Action, TreeResponse } from '@/api/types'
import { discoveryOrigin } from './discovery'
import { actionsFor } from './nodeActions'
import { sampleTree } from './testData'
import { buildTree } from './treeModel'

const ALL: Action[] = ['read', 'configure']

function tree(change: (t: TreeResponse) => void = () => undefined) {
  const t = sampleTree()
  for (const n of [...t.probes, ...t.groups, ...t.devices]) n.actions = ALL
  change(t)
  return buildTree(t)
}

describe('starting discovery from a device', () => {
  it('fills in its address and group', () => {
    expect(discoveryOrigin(tree(), 'd1')).toEqual({ address: '192.0.2.10', groupId: 'g1' })
  })

  it('names no group for a device directly under the probe', () => {
    const t = tree((t) => (t.devices[0]!.parent = { type: 'probe', id: 'p' }))
    expect(discoveryOrigin(t, 'd1')).toEqual({ address: '192.0.2.10', groupId: '' })
  })

  it('is not offered where discovery cannot run', () => {
    const named = tree((t) => (t.devices[0]!.address = 'web-01.example'))
    expect(discoveryOrigin(named, 'd1')).toBeNull()
    const remote = tree((t) => (t.probes[0]!.is_local = false))
    expect(discoveryOrigin(remote, 'd1')).toBeNull()
    expect(discoveryOrigin(tree(), 'nothing')).toBeNull()
  })

  it('needs the right to configure both the device and its group', () => {
    const device = tree((t) => (t.devices[0]!.actions = ['read']))
    expect(discoveryOrigin(device, 'd1')).toBeNull()
    const group = tree((t) => (t.groups[0]!.actions = ['read']))
    expect(discoveryOrigin(group, 'd1')).toBeNull()
  })

  it('appears in a device menu only when it can run', () => {
    const ids = (discoverable: boolean) =>
      actionsFor({ kind: 'device', paused: false, actions: ALL, discoverable }, ALL).map(
        (a) => a.id,
      )
    expect(ids(true)).toContain('discover')
    expect(ids(false)).not.toContain('discover')
  })
})
