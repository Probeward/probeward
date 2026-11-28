import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { sampleTree } from '@/lib/testData'
import { useCatalogStore } from './catalog'
import { useTreeStore } from './tree'

const KIND = {
  kind: 'ping',
  display_name: 'Ping',
  description: '',
  failure_means: '',
  suggested_interval_secs: 60,
  reachability: true,
  params_schema: {},
  admin_only: false,
  credential: null,
  channels: [{ key: 'rtt_avg_ms', name: 'Round trip', unit: 'ms', value_map: [], optional: false }],
}

function stubApi() {
  const calls: string[] = []
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string) => {
      calls.push(url)
      const body: unknown = url.includes('/sensor-kinds')
        ? [KIND]
        : url.includes('/channel-names')
          ? [{ sensor_id: 's1', channels: [{ key: 'queue', name: 'Queue', unit: 'jobs' }] }]
          : url.includes('/api/v1/tree')
            ? sampleTree()
            : []
      return new Response(JSON.stringify(body), { status: 200 })
    }),
  )
  return calls
}

beforeEach(() => {
  vi.useFakeTimers()
  setActivePinia(createPinia())
})
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('channel names in the catalogue', () => {
  it('loads them with the kinds and indexes them by sensor', async () => {
    stubApi()
    const c = useCatalogStore()
    await c.load()
    expect(c.channelNames.get('s1')?.get('queue')).toEqual({
      key: 'queue',
      name: 'Queue',
      unit: 'jobs',
    })
  })

  it('asks again once when a sensor reports a channel nothing describes', async () => {
    const calls = stubApi()
    await useTreeStore().fetch()
    const c = useCatalogStore()
    await c.load()
    const count = () => calls.filter((u) => u.includes('/channel-names')).length
    expect(count()).toBe(1)

    // A key the kind and the sensor's names know: nothing to fetch.
    c.noteStatus('s1', ['rtt_avg_ms', 'queue'], 'ping')
    await vi.advanceTimersByTimeAsync(2000)
    expect(count()).toBe(1)

    // A new key: one refetch, and the same key again does not repeat it.
    c.noteStatus('s1', ['rows'], 'ping')
    c.noteStatus('s1', ['rows'], 'ping')
    await vi.advanceTimersByTimeAsync(2000)
    expect(count()).toBe(2)
    c.noteStatus('s1', ['rows'], 'ping')
    await vi.advanceTimersByTimeAsync(2000)
    expect(count()).toBe(2)
  })
})
