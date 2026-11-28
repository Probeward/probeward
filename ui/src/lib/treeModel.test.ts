import { describe, expect, it } from 'vitest'
import {
  ancestorKeys,
  applyStatus,
  buildTree,
  filterActive,
  flatten,
  nodeKey,
  suppressors,
  visibleRange,
  type SensorNode,
} from './treeModel'
import { sampleTree, status } from './testData'

const allExpanded = (t: ReturnType<typeof buildTree>) =>
  new Set([...t.byKey.values()].filter((n) => n.children.length).map((n) => n.key))

describe('buildTree', () => {
  it('nests probe, group, device and sensor and orders by position then name', () => {
    const t = buildTree(sampleTree())
    expect(t.roots).toHaveLength(1)
    const probe = t.roots[0]!
    expect(probe.children.map((c) => c.name)).toEqual(['Servers', 'Network'])
    const servers = probe.children[0]!
    expect(servers.children.map((c) => c.name)).toEqual(['web-01', 'db-01'])
    expect(servers.children[0]!.children.map((c) => c.name)).toEqual(['Ping', 'Disk /'])
    expect(probe.children[0]!.depth).toBe(1)
  })

  it('rolls status up to devices, groups and the probe with counts', () => {
    const t = buildTree(sampleTree())
    const web = t.byKey.get(nodeKey('device', 'd1'))!
    expect(web.counts).toMatchObject({ up: 1, warning: 1, total: 2 })
    const servers = t.byKey.get(nodeKey('group', 'g1'))!
    expect(servers.counts).toMatchObject({ up: 1, warning: 1, down: 1, total: 3 })
    expect(t.roots[0]!.counts).toMatchObject({ up: 1, warning: 1, down: 1, unknown: 1, total: 4 })
  })

  it('drops an orphan rather than showing it out of place', () => {
    const tree = sampleTree()
    tree.devices.push({
      id: 'x',
      name: 'lost',
      address: '1.1.1.1',
      parent: { type: 'group', id: 'gone' },
      paused: false,
      version: 1,
      actions: [],
      position: 0,
    })
    const t = buildTree(tree)
    expect([...t.byKey.values()].some((n) => n.name === 'lost')).toBe(true)
    expect(JSON.stringify(t.roots[0]!.children.map((c) => c.name))).not.toContain('lost')
  })

  it('treats everything under a paused node as paused', () => {
    const tree = sampleTree()
    tree.groups[0]!.paused = true
    const t = buildTree(tree)
    expect(t.byKey.get(nodeKey('sensor', 's1'))!.effectivelyPaused).toBe(true)
    expect(t.byKey.get(nodeKey('group', 'g1'))!.counts.paused).toBe(3)
    expect(t.byKey.get(nodeKey('sensor', 's4'))!.effectivelyPaused).toBe(false)
  })
})

describe('flatten', () => {
  it('shows only open nodes children', () => {
    const t = buildTree(sampleTree())
    expect(flatten(t.roots, new Set()).map((r) => r.node.name)).toEqual(['Local probe'])
    const open = new Set([nodeKey('probe', 'p'), nodeKey('group', 'g1')])
    const rows = flatten(t.roots, open)
    expect(rows.map((r) => r.node.name)).toEqual([
      'Local probe',
      'Servers',
      'web-01',
      'db-01',
      'Network',
    ])
    expect(rows.map((r) => r.depth)).toEqual([0, 1, 2, 2, 1])
    expect(rows[1]).toMatchObject({ expanded: true, hasChildren: true })
    expect(rows[2]).toMatchObject({ expanded: false, hasChildren: true })
  })

  it('lists every row of a fully open tree in order', () => {
    const t = buildTree(sampleTree())
    const rows = flatten(t.roots, allExpanded(t))
    expect(rows).toHaveLength(1 + 2 + 3 + 4)
    expect(rows.at(-1)!.node.name).toBe('Ping')
  })

  it('filters by status and opens the ancestors of a match', () => {
    const t = buildTree(sampleTree())
    const rows = flatten(t.roots, new Set(), { text: '', levels: new Set(['down']) })
    expect(rows.map((r) => r.node.name)).toEqual(['Local probe', 'Servers', 'db-01', 'Ping'])
    expect(filterActive({ text: '', levels: new Set(['down']) })).toBe(true)
  })

  it('filters by text on names and addresses', () => {
    const t = buildTree(sampleTree())
    const byName = flatten(t.roots, new Set(), { text: 'disk', levels: new Set() })
    expect(byName.map((r) => r.node.name)).toEqual(['Local probe', 'Servers', 'web-01', 'Disk /'])
    const byAddress = flatten(t.roots, new Set(), { text: '192.0.2.2', levels: new Set() })
    expect(byAddress.some((r) => r.node.name === 'sw-01')).toBe(true)
  })

  it('brings a whole subtree when the node itself matches the text', () => {
    const t = buildTree(sampleTree())
    const rows = flatten(t.roots, new Set(), { text: 'servers', levels: new Set() })
    expect(rows.map((r) => r.node.name)).toEqual([
      'Local probe',
      'Servers',
      'web-01',
      'Ping',
      'Disk /',
      'db-01',
      'Ping',
    ])
  })

  it('combines text and status', () => {
    const t = buildTree(sampleTree())
    const rows = flatten(t.roots, new Set(), { text: 'web', levels: new Set(['warning']) })
    expect(rows.map((r) => r.node.name)).toEqual(['Local probe', 'Servers', 'web-01', 'Disk /'])
  })

  it('returns nothing when nothing matches', () => {
    const t = buildTree(sampleTree())
    expect(flatten(t.roots, new Set(), { text: 'zzz', levels: new Set() })).toEqual([])
  })

  it('handles ten thousand sensors', () => {
    const tree = sampleTree()
    const base = { version: 1, position: 0, actions: ['read' as const] }
    for (let i = 0; i < 1000; i++) {
      tree.devices.push({
        id: `bd${i}`,
        name: `bulk-${i}`,
        address: '10.0.0.1',
        parent: { type: 'group', id: 'g1' },
        paused: false,
        ...base,
        position: 10 + i,
      })
      for (let j = 0; j < 10; j++) {
        tree.sensors.push({
          id: `bs${i}-${j}`,
          device_id: `bd${i}`,
          name: `S${j}`,
          kind: 'ping',
          enabled: true,
          paused: false,
          status: status(),
          ...base,
          position: j,
        })
      }
    }
    const t = buildTree(tree)
    const started = performance.now()
    const rows = flatten(t.roots, allExpanded(t))
    expect(rows.length).toBe(1 + 2 + 1003 + 10_004)
    expect(performance.now() - started).toBeLessThan(500)
  })
})

describe('visibleRange', () => {
  it('renders the viewport plus overscan', () => {
    expect(visibleRange(0, 300, 30, 1000, 5)).toEqual({ start: 0, end: 15 })
    expect(visibleRange(3000, 300, 30, 1000, 5)).toEqual({ start: 95, end: 115 })
  })
  it('clamps to the list', () => {
    // floor(29900 / 30) = 996, less the overscan of 5
    expect(visibleRange(29_900, 300, 30, 1000, 5)).toEqual({ start: 991, end: 1000 })
    expect(visibleRange(0, 300, 30, 3, 5)).toEqual({ start: 0, end: 3 })
  })
  it('is empty for an empty list', () => {
    expect(visibleRange(0, 300, 30, 0)).toEqual({ start: 0, end: 0 })
  })
  it('renders a bounded number of rows however long the list is', () => {
    const r = visibleRange(150_000, 900, 30, 10_000, 8)
    expect(r.end - r.start).toBeLessThan(60)
  })
})

describe('applyStatus', () => {
  it('replaces the status and refreshes every ancestor', () => {
    const t = buildTree(sampleTree())
    expect(applyStatus(t, 's1', status({ health: 'down' }))).toBe(true)
    expect(t.byKey.get(nodeKey('device', 'd1'))!.counts).toMatchObject({
      down: 1,
      warning: 1,
      up: 0,
    })
    expect(t.byKey.get(nodeKey('group', 'g1'))!.counts.down).toBe(2)
    expect(t.roots[0]!.counts.down).toBe(2)
    expect(t.roots[0]!.counts.total).toBe(4)
  })
  it('gives the sensor and its ancestors new objects so views notice, and shares the rest', () => {
    const t = buildTree(sampleTree())
    const before = new Map(t.byKey)
    const root = t.roots[0]
    applyStatus(t, 's1', status({ health: 'down' }))
    const s1 = nodeKey('sensor', 's1')
    const d1 = nodeKey('device', 'd1')
    expect(t.byKey.get(s1)).not.toBe(before.get(s1))
    expect(t.byKey.get(d1)).not.toBe(before.get(d1))
    expect(t.roots[0]).not.toBe(root)
    expect(t.byKey.get(d1)!.children).toContain(t.byKey.get(s1))
    for (const [k, n] of before) {
      if (k === s1 || n.parentKey === null || k === d1) continue
      const changed = t.byKey.get(k) !== n
      // Only the path up from s1 is copied.
      let cur = t.byKey.get(s1)
      let onPath = false
      while (cur?.parentKey) {
        if (cur.parentKey === k) onPath = true
        cur = t.byKey.get(cur.parentKey)
      }
      expect(changed).toBe(onPath)
    }
  })
  it('reports an unknown sensor so the caller can refetch', () => {
    const t = buildTree(sampleTree())
    expect(applyStatus(t, 'nope', status())).toBe(false)
  })
})

describe('ancestorKeys and suppressors', () => {
  it('walks up to the probe', () => {
    const t = buildTree(sampleTree())
    expect(ancestorKeys(t, nodeKey('sensor', 's1'))).toEqual([
      nodeKey('device', 'd1'),
      nodeKey('group', 'g1'),
      nodeKey('probe', 'p'),
    ])
  })
  it('names the automatic master check as what suppresses a device sensor', () => {
    const tree = sampleTree()
    tree.sensors[1]!.status = status({ health: 'down', suppressed: true })
    tree.sensors[0]!.status = status({ health: 'down' })
    const t = buildTree(tree)
    const disk = t.byKey.get(nodeKey('sensor', 's2')) as SensorNode
    expect(suppressors(t, disk).map((s) => s.name)).toEqual(['Ping'])
  })
  it('puts failing explicit dependencies first', () => {
    const tree = sampleTree()
    tree.dependencies.push({
      id: 'dep',
      dependent: { type: 'sensor', id: 's2' },
      health_check: 's3',
      created_at: '',
    })
    const t = buildTree(tree)
    const disk = t.byKey.get(nodeKey('sensor', 's2')) as SensorNode
    expect(suppressors(t, disk).map((s) => s.id)).toEqual(['s3', 's1'])
  })
})
