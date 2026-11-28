import { describe, expect, it, vi } from 'vitest'
import { sampleTree, status } from './testData'
import { buildTree, nodeKey } from './treeModel'
import {
  canZoomOut,
  displayRoot,
  expandedForZoom,
  initialView,
  matchingKeys,
  parseView,
  rememberView,
  ringOf,
  storedView,
  VIEW_KEY,
  zoomForSelection,
  zoomTarget,
} from './treeViewState'

const k = nodeKey

describe('which view is shown', () => {
  it('is the sunburst for someone who never chose', () => {
    expect(initialView(undefined)).toBe('sunburst')
  })

  it('is what this browser chose last, and a link overrides it', () => {
    rememberView('list')
    expect(storedView()).toBe('list')
    expect(initialView(undefined)).toBe('list')
    expect(initialView('sunburst')).toBe('sunburst')
    expect(initialView('nonsense')).toBe('list')
  })

  it('still reads the name earlier links used for the list', () => {
    expect(parseView('tree')).toBe('list')
    localStorage.setItem(VIEW_KEY, 'tree')
    expect(storedView()).toBe('list')
  })

  it('works without storage', () => {
    const blocked = () => {
      throw new Error('blocked')
    }
    vi.stubGlobal('localStorage', { getItem: blocked, setItem: blocked })
    expect(() => rememberView('list')).not.toThrow()
    expect(initialView(undefined)).toBe('sunburst')
    vi.unstubAllGlobals()
    localStorage.setItem(VIEW_KEY, 'garbage')
    expect(storedView()).toBeNull()
  })
})

describe('zoom and the list', () => {
  const t = buildTree(sampleTree())

  it('expands the zoomed branch and everything above it', () => {
    expect(expandedForZoom(t, k('device', 'd1'))).toEqual([
      k('probe', 'p'),
      k('group', 'g1'),
      k('device', 'd1'),
    ])
    expect(expandedForZoom(t, null)).toEqual([])
  })

  it('knows the ring a node is drawn on', () => {
    expect(ringOf(t, k('probe', 'p'), null)).toBe(1)
    expect(ringOf(t, k('sensor', 's1'), null)).toBe(4)
    expect(ringOf(t, k('sensor', 's1'), k('group', 'g1'))).toBe(2)
    expect(ringOf(t, k('sensor', 's4'), k('group', 'g1'))).toBeNull()
  })

  it('keeps the zoom when the selection is drawn, and moves it when it is not', () => {
    expect(zoomForSelection(t, k('sensor', 's1'), null, 5)).toBeNull()
    expect(zoomForSelection(t, k('sensor', 's1'), k('group', 'g1'), 5)).toBe(k('group', 'g1'))
    // Selected in another branch: zoom to its grandparent, so it shows with its neighbours.
    expect(zoomForSelection(t, k('sensor', 's4'), k('group', 'g1'), 5)).toBe(k('group', 'g2'))
    // Too deep for the rings on offer.
    expect(zoomForSelection(t, k('sensor', 's1'), null, 2)).toBe(k('group', 'g1'))
    expect(zoomForSelection(t, null, k('group', 'g1'), 5)).toBe(k('group', 'g1'))
  })

  it('draws round the only probe, and round the whole tree when there are more', () => {
    expect(displayRoot(t, null)).toBe(k('probe', 'p'))
    expect(displayRoot(t, k('group', 'g1'))).toBe(k('group', 'g1'))
    // A zoom to a node that has gone falls back to the top.
    expect(displayRoot(t, k('group', 'gone'))).toBe(k('probe', 'p'))
    expect(canZoomOut(t, null)).toBe(false)
    expect(canZoomOut(t, k('probe', 'p'))).toBe(false)
    expect(canZoomOut(t, k('group', 'g1'))).toBe(true)

    const two = sampleTree()
    two.probes.push({ ...two.probes[0]!, id: 'p2', name: 'Branch office', is_local: false })
    two.groups.push({ ...two.groups[0]!, id: 'g9', parent: { type: 'probe', id: 'p2' } })
    const t2 = buildTree(two)
    expect(displayRoot(t2, null)).toBeNull()
    expect(canZoomOut(t2, null)).toBe(false)
    expect(canZoomOut(t2, k('probe', 'p'))).toBe(true)

    // A probe with nothing below it is not a branch to draw round.
    const bare = sampleTree()
    bare.groups = []
    bare.devices = []
    bare.sensors = []
    expect(displayRoot(buildTree(bare), null)).toBeNull()
  })

  it('zooms to branches only', () => {
    expect(zoomTarget(t, k('sensor', 's1'))).toBe(k('device', 'd1'))
    expect(zoomTarget(t, k('group', 'g1'))).toBe(k('group', 'g1'))
    expect(zoomTarget(t, null)).toBeNull()
  })
})

describe('what matches a filter', () => {
  it('agrees with the list: matches and everything above them', () => {
    const tr = sampleTree()
    tr.sensors[0]!.status = status({ health: 'up' })
    const t = buildTree(tr)
    expect(matchingKeys(t, { text: '', levels: new Set() })).toBeNull()
    const down = matchingKeys(t, { text: '', levels: new Set(['down']) })!
    expect([...down].sort()).toEqual(
      [k('probe', 'p'), k('group', 'g1'), k('device', 'd2'), k('sensor', 's3')].sort(),
    )
    const text = matchingKeys(t, { text: 'sw-01', levels: new Set() })!
    expect(text.has(k('device', 'd3'))).toBe(true)
    expect(text.has(k('sensor', 's4'))).toBe(true)
    expect(text.has(k('device', 'd1'))).toBe(false)
  })
})
