import { defineStore } from 'pinia'
import { ref } from 'vue'
import {
  ASSUME_OPEN_MS,
  EVENT_TYPES,
  INITIAL,
  step,
  type LiveInput,
  type LiveMessage,
  type LiveState,
} from '@/lib/live'
import { useSessionStore } from './session'

type Handler = (m: LiveMessage) => void

/**
 * Owns the one Server-Sent Events connection. Other stores subscribe with {@link subscribe};
 * after a reconnect or a `resync` they receive a message that means "load everything again".
 */
export const useLiveStore = defineStore('live', () => {
  const state = ref<LiveState>({ ...INITIAL })
  const lastEventAt = ref<number | null>(null)
  const handlers = new Set<Handler>()
  let source: EventSource | null = null
  let timer: ReturnType<typeof setTimeout> | null = null
  let assumeTimer: ReturnType<typeof setTimeout> | null = null

  function subscribe(h: Handler): () => void {
    handlers.add(h)
    return () => handlers.delete(h)
  }

  function emit(m: LiveMessage) {
    for (const h of handlers) {
      try {
        h(m)
      } catch (e) {
        console.error('live handler failed', e)
      }
    }
  }

  function feed(input: LiveInput) {
    const s = step(state.value, input)
    state.value = s.state
    if (s.effects.includes('refetch')) emit({ type: 'reconnected' })
    if (s.effects.includes('connect')) {
      if (timer) clearTimeout(timer)
      timer = setTimeout(open, s.delayMs)
    }
  }

  function close() {
    if (assumeTimer) clearTimeout(assumeTimer)
    assumeTimer = null
    if (source) {
      source.close()
      source = null
    }
  }

  async function onError() {
    close()
    feed('error')
    // The stream also ends when the session expires; find out before retrying forever.
    const session = useSessionStore()
    try {
      await session.load()
    } catch {
      /* the server is down; keep retrying */
    }
    if (!session.isAuthenticated) stop()
  }

  function open() {
    timer = null
    close()
    const es = new EventSource('/api/v1/events', { withCredentials: true })
    source = es
    es.onopen = () => feed('open')
    assumeTimer = setTimeout(() => {
      if (source === es && state.value.conn !== 'live') feed('open')
    }, ASSUME_OPEN_MS)
    es.onerror = () => {
      if (source === es) void onError()
    }
    for (const type of EVENT_TYPES) {
      es.addEventListener(type, (ev) => {
        lastEventAt.value = Date.now()
        try {
          emit(JSON.parse((ev as MessageEvent<string>).data) as LiveMessage)
        } catch {
          emit({ type: 'resync', missed: 0 })
        }
      })
    }
  }

  function start() {
    if (state.value.conn !== 'idle') return
    feed('start')
  }

  function stop() {
    if (timer) clearTimeout(timer)
    timer = null
    close()
    state.value = step(state.value, 'stop').state
  }

  return { state, lastEventAt, subscribe, start, stop, emit }
})
