import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { LiveMessage } from '@/lib/live'
import { useLiveStore } from './live'
import { useSessionStore } from './session'

class FakeEventSource {
  static instances: FakeEventSource[] = []
  onopen: (() => void) | null = null
  onerror: (() => void) | null = null
  listeners = new Map<string, (ev: MessageEvent) => void>()
  closed = false
  constructor(
    public url: string,
    public init?: EventSourceInit,
  ) {
    FakeEventSource.instances.push(this)
  }
  addEventListener(type: string, fn: (ev: MessageEvent) => void) {
    this.listeners.set(type, fn)
  }
  close() {
    this.closed = true
  }
  emit(type: string, data: unknown) {
    this.listeners.get(type)?.({ data: JSON.stringify(data) } as MessageEvent)
  }
}

beforeEach(() => {
  vi.useFakeTimers()
  FakeEventSource.instances = []
  vi.stubGlobal('EventSource', FakeEventSource)
})
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('live store', () => {
  it('opens one connection with the session cookie and shows live once it is open', async () => {
    const live = useLiveStore()
    live.start()
    await vi.advanceTimersByTimeAsync(0)
    expect(FakeEventSource.instances).toHaveLength(1)
    expect(FakeEventSource.instances[0]!.url).toBe('/api/v1/events')
    expect(FakeEventSource.instances[0]!.init?.withCredentials).toBe(true)
    expect(live.state.conn).toBe('connecting')
    FakeEventSource.instances[0]!.onopen?.()
    expect(live.state.conn).toBe('live')
  })

  it('does not wait for the first keep-alive to call a quiet connection live', async () => {
    const live = useLiveStore()
    live.start()
    await vi.advanceTimersByTimeAsync(0)
    expect(live.state.conn).toBe('connecting')
    await vi.advanceTimersByTimeAsync(2500)
    expect(live.state.conn).toBe('live')
  })

  it('passes typed events to subscribers', async () => {
    const live = useLiveStore()
    const got: LiveMessage[] = []
    live.subscribe((m) => got.push(m))
    live.start()
    await vi.advanceTimersByTimeAsync(0)
    FakeEventSource.instances[0]!.emit('tree_changed', { type: 'tree_changed', revision: 9 })
    FakeEventSource.instances[0]!.emit('resync', { type: 'resync', missed: 3 })
    expect(got).toEqual([
      { type: 'tree_changed', revision: 9 },
      { type: 'resync', missed: 3 },
    ])
  })

  it('shows reconnecting after an error, backs off, and tells subscribers to reload when it is back', async () => {
    const session = useSessionStore()
    session.state = 'authenticated'
    vi.stubGlobal(
      'fetch',
      vi.fn(
        async (url: string) =>
          new Response(
            JSON.stringify(
              url.includes('setup')
                ? { needed: false }
                : {
                    authenticated: true,
                    second_factor_required: false,
                    user: { id: 'u', username: 'a', role: 'admin' },
                  },
            ),
            { status: 200 },
          ),
      ),
    )
    const live = useLiveStore()
    const got: LiveMessage[] = []
    live.subscribe((m) => got.push(m))
    live.start()
    await vi.advanceTimersByTimeAsync(0)
    FakeEventSource.instances[0]!.onopen?.()

    FakeEventSource.instances[0]!.onerror?.()
    await vi.advanceTimersByTimeAsync(0)
    expect(live.state.conn).toBe('reconnecting')
    expect(FakeEventSource.instances[0]!.closed).toBe(true)
    expect(FakeEventSource.instances).toHaveLength(1)

    await vi.advanceTimersByTimeAsync(1000)
    expect(FakeEventSource.instances).toHaveLength(2)
    FakeEventSource.instances[1]!.onopen?.()
    expect(live.state.conn).toBe('live')
    expect(got).toContainEqual({ type: 'reconnected' })
  })

  it('stops retrying once the session is gone', async () => {
    const session = useSessionStore()
    session.state = 'authenticated'
    vi.stubGlobal(
      'fetch',
      vi.fn(
        async (url: string) =>
          new Response(
            JSON.stringify(
              url.includes('setup')
                ? { needed: false }
                : { authenticated: false, second_factor_required: false },
            ),
            { status: 200 },
          ),
      ),
    )
    const live = useLiveStore()
    live.start()
    await vi.advanceTimersByTimeAsync(0)
    FakeEventSource.instances[0]!.onopen?.()
    FakeEventSource.instances[0]!.onerror?.()
    await vi.advanceTimersByTimeAsync(100)
    expect(live.state.conn).toBe('idle')
    await vi.advanceTimersByTimeAsync(60_000)
    expect(FakeEventSource.instances).toHaveLength(1)
  })
})
