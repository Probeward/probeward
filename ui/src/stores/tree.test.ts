import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { Incident } from '@/api/types'
import { sampleTree, status } from '@/lib/testData'
import { nodeKey } from '@/lib/treeModel'
import { reduceOpen } from './alarms'
import { useSessionStore } from './session'
import { useTreeStore } from './tree'

function mockTreeFetch(tree = sampleTree()) {
  const fn = vi.fn(async () => new Response(JSON.stringify(tree), { status: 200 }))
  vi.stubGlobal('fetch', fn)
  return fn
}

beforeEach(() => {
  vi.useFakeTimers()
  useSessionStore().state = 'authenticated'
})
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('tree store reacting to incident events', () => {
  it('marks the sensor with an incident that opens after its status, then clears it', async () => {
    const fetch = mockTreeFetch()
    const tree = useTreeStore()
    await tree.fetch()
    const incident = {
      id: 'i1',
      sensor_id: 's3',
      opened_at: '2026-11-27T12:01:00Z',
      probe_id: 'p',
      severity: 'down',
      simulated: false,
      summary: 'db-01 Ping down',
      facts: {},
    } as unknown as Incident
    const sensor = () =>
      tree.node(nodeKey('sensor', 's3'))!.data as { status: Record<string, unknown> }

    tree.handle({ type: 'incident_opened', incident })
    expect(sensor().status).toMatchObject({ open_incident_id: 'i1', acknowledged: false })
    tree.handle({
      type: 'incident_changed',
      incident: { ...incident, acknowledged_at: '2026-11-27T12:02:00Z' },
    })
    expect(sensor().status).toMatchObject({ open_incident_id: 'i1', acknowledged: true })
    // Another incident closing leaves this one alone.
    tree.handle({
      type: 'incident_closed',
      incident: { ...incident, id: 'i0', closed_at: '2026-11-27T12:03:00Z' },
    })
    expect(sensor().status).toMatchObject({ open_incident_id: 'i1' })
    tree.handle({
      type: 'incident_closed',
      incident: { ...incident, closed_at: '2026-11-27T12:04:00Z' },
    })
    expect(sensor().status).toMatchObject({ open_incident_id: null, acknowledged: false })
    await vi.advanceTimersByTimeAsync(1000)
    expect(fetch).toHaveBeenCalledTimes(1)
  })
})

describe('tree store reacting to pushed events', () => {
  it('applies a sensor status change without refetching', async () => {
    const fetch = mockTreeFetch()
    const tree = useTreeStore()
    await tree.fetch()
    expect(fetch).toHaveBeenCalledTimes(1)

    tree.handle({
      type: 'sensor_status_changed',
      sensor_id: 's1',
      status: status({ health: 'down' }),
    })
    expect(tree.node(nodeKey('sensor', 's1'))).toMatchObject({
      data: { status: { health: 'down' } },
    })
    expect(tree.node(nodeKey('device', 'd1'))!.counts.down).toBe(1)
    await vi.advanceTimersByTimeAsync(1000)
    expect(fetch).toHaveBeenCalledTimes(1)
  })

  it('keeps a status pushed while a fetch was in flight when the answer predates it', async () => {
    let answer!: (r: Response) => void
    vi.stubGlobal(
      'fetch',
      vi.fn(() => new Promise<Response>((r) => (answer = r))),
    )
    const tree = useTreeStore()
    const loading = tree.fetch()
    tree.handle({
      type: 'sensor_status_changed',
      sensor_id: 's1',
      status: status({ health: 'down', updated_at: '2026-01-01T00:00:10Z' }),
    })
    const stale = sampleTree()
    stale.sensors.find((s) => s.id === 's1')!.status = status({
      health: 'up',
      updated_at: '2026-01-01T00:00:05Z',
    })
    answer(new Response(JSON.stringify(stale), { status: 200 }))
    await loading
    expect(tree.node(nodeKey('sensor', 's1'))).toMatchObject({
      data: { status: { health: 'down' } },
    })
  })

  it('ignores a pushed status older than the one it holds', async () => {
    const fresh = sampleTree()
    fresh.sensors.find((s) => s.id === 's1')!.status = status({
      health: 'up',
      updated_at: '2026-01-01T00:00:10Z',
    })
    mockTreeFetch(fresh)
    const tree = useTreeStore()
    await tree.fetch()
    tree.handle({
      type: 'sensor_status_changed',
      sensor_id: 's1',
      status: status({ health: 'down', updated_at: '2026-01-01T00:00:05Z' }),
    })
    expect(tree.node(nodeKey('sensor', 's1'))).toMatchObject({
      data: { status: { health: 'up' } },
    })
  })

  it('refetches when a status arrives for a sensor it does not know', async () => {
    const fetch = mockTreeFetch()
    const tree = useTreeStore()
    await tree.fetch()
    tree.handle({ type: 'sensor_status_changed', sensor_id: 'new', status: status() })
    await vi.advanceTimersByTimeAsync(500)
    expect(fetch).toHaveBeenCalledTimes(2)
  })

  it('refetches once for a burst of newer tree revisions', async () => {
    const fetch = mockTreeFetch()
    const tree = useTreeStore()
    await tree.fetch()
    for (const revision of [6, 7, 8]) tree.handle({ type: 'tree_changed', revision })
    await vi.advanceTimersByTimeAsync(500)
    expect(fetch).toHaveBeenCalledTimes(2)
  })

  it('ignores a revision it already has', async () => {
    const fetch = mockTreeFetch()
    const tree = useTreeStore()
    await tree.fetch()
    tree.handle({ type: 'tree_changed', revision: 5 })
    await vi.advanceTimersByTimeAsync(500)
    expect(fetch).toHaveBeenCalledTimes(1)
  })

  it('reloads everything on resync and after a reconnect', async () => {
    const fetch = mockTreeFetch()
    const tree = useTreeStore()
    await tree.fetch()
    tree.handle({ type: 'resync', missed: 40 })
    await vi.advanceTimersByTimeAsync(500)
    expect(fetch).toHaveBeenCalledTimes(2)
    tree.handle({ type: 'reconnected' })
    await vi.advanceTimersByTimeAsync(500)
    expect(fetch).toHaveBeenCalledTimes(3)
  })

  it('drops the nodes the caller lost as soon as their access changes', async () => {
    const before = sampleTree()
    const after = sampleTree()
    after.devices = after.devices.filter((d) => d.id !== 'd1')
    after.sensors = after.sensors.filter((s) => s.device_id !== 'd1')
    let answerStale!: (r: Response) => void
    let call = 0
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (!url.endsWith('/api/v1/tree')) return new Response('{}', { status: 401 })
        call++
        if (call === 1) return new Response(JSON.stringify(before), { status: 200 })
        // The second fetch started before the change and answers after it.
        if (call === 2) return new Promise<Response>((r) => (answerStale = r))
        return new Response(JSON.stringify(after), { status: 200 })
      }),
    )
    const tree = useTreeStore()
    await tree.fetch()
    expect(tree.node(nodeKey('device', 'd1'))).toBeDefined()
    const stale = tree.fetch()

    tree.handle({ type: 'access_changed', user_id: 'u1' })
    // No timer: the fetch went out with the event.
    await vi.waitFor(() => expect(tree.node(nodeKey('device', 'd1'))).toBeUndefined())
    expect(tree.node(nodeKey('sensor', 's1'))).toBeUndefined()
    expect(tree.node(nodeKey('device', 'd2'))).toBeDefined()

    // The older answer, still holding the lost device, arrives last and is not shown.
    answerStale(new Response(JSON.stringify(before), { status: 200 }))
    await stale
    expect(tree.node(nodeKey('device', 'd1'))).toBeUndefined()
  })

  it('does not reload once the user has logged out', async () => {
    const fetch = mockTreeFetch()
    const tree = useTreeStore()
    await tree.fetch()
    tree.handle({ type: 'reconnected' })
    useSessionStore().state = 'anonymous'
    await vi.advanceTimersByTimeAsync(500)
    expect(fetch).toHaveBeenCalledTimes(1)
  })

  it('keeps the last good tree and reports the error when a reload fails', async () => {
    mockTreeFetch()
    const tree = useTreeStore()
    await tree.fetch()
    vi.stubGlobal(
      'fetch',
      vi.fn(
        async () =>
          new Response(JSON.stringify({ error: { code: 'internal', message: 'database error' } }), {
            status: 500,
          }),
      ),
    )
    await tree.fetch()
    expect(tree.built).not.toBeNull()
    expect(tree.error?.message).toBe('database error')
  })

  it('opens the probe and its groups the first time', async () => {
    mockTreeFetch()
    const tree = useTreeStore()
    await tree.fetch()
    expect(tree.expanded.has(nodeKey('probe', 'p'))).toBe(true)
    expect(tree.expanded.has(nodeKey('group', 'g1'))).toBe(true)
    expect(tree.expanded.has(nodeKey('device', 'd1'))).toBe(false)
  })
})

describe('open incident list', () => {
  const inc = (id: string, openedAt: string, over = {}) => ({
    id,
    probe_id: 'p',
    severity: 'down',
    summary: id,
    opened_at: openedAt,
    simulated: false,
    facts: {},
    ...over,
  })

  it('adds an opened incident newest first', () => {
    const list = reduceOpen([inc('a', '2026-11-27T10:00:00Z')], {
      type: 'incident_opened',
      incident: inc('b', '2026-11-27T11:00:00Z'),
    })
    expect(list.map((i) => i.id)).toEqual(['b', 'a'])
  })
  it('replaces a changed incident rather than duplicating it', () => {
    const list = reduceOpen([inc('a', '2026-11-27T10:00:00Z')], {
      type: 'incident_changed',
      incident: inc('a', '2026-11-27T10:00:00Z', { acknowledged_at: '2026-11-27T10:05:00Z' }),
    })
    expect(list).toHaveLength(1)
    expect(list[0]!.acknowledged_at).toBeTruthy()
  })
  it('removes a closed incident', () => {
    const list = reduceOpen([inc('a', '2026-11-27T10:00:00Z')], {
      type: 'incident_closed',
      incident: inc('a', '2026-11-27T10:00:00Z', { closed_at: '2026-11-27T10:30:00Z' }),
    })
    expect(list).toEqual([])
  })
  it('does not list a changed incident that is already closed', () => {
    const list = reduceOpen([], {
      type: 'incident_changed',
      incident: inc('a', '2026-11-27T10:00:00Z', { closed_at: '2026-11-27T10:30:00Z' }),
    })
    expect(list).toEqual([])
  })
})
