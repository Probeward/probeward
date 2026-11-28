import { defineStore } from 'pinia'
import { computed, ref } from 'vue'
import { api, ApiError } from '@/api/client'
import type { Delivery, Incident } from '@/api/types'
import { needsFullRefetch, type LiveMessage } from '@/lib/live'
import { useLiveStore } from './live'

/** Applies an incident event to a list of open incidents (newest first). Pure. */
export function reduceOpen(open: Incident[], m: LiveMessage): Incident[] {
  switch (m.type) {
    case 'incident_opened':
    case 'incident_changed': {
      const inc = m.incident
      const rest = open.filter((i) => i.id !== inc.id)
      if (inc.closed_at) return rest
      return [inc, ...rest].sort((a, b) => Date.parse(b.opened_at) - Date.parse(a.opened_at))
    }
    case 'incident_closed':
      return open.filter((i) => i.id !== m.incident.id)
    default:
      return open
  }
}

export const useAlarmsStore = defineStore('alarms', () => {
  const open = ref<Incident[]>([])
  const attention = ref<Delivery[]>([])
  const loaded = ref(false)
  const error = ref<ApiError | null>(null)
  /** Bumped whenever an incident event arrives, so open pages can reload their own lists. */
  const changeTick = ref(0)
  let unsubscribe: (() => void) | null = null
  let attentionTimer: ReturnType<typeof setTimeout> | null = null

  const openCount = computed(() => open.value.length)
  const unacknowledged = computed(() => open.value.filter((i) => !i.acknowledged_at).length)

  async function fetchOpen() {
    try {
      const page = await api.get('/api/v1/incidents', { query: { state: 'open', limit: 500 } })
      open.value = page.items
      error.value = null
      loaded.value = true
    } catch (e) {
      error.value = e instanceof ApiError ? e : null
    }
  }

  async function fetchAttention() {
    try {
      attention.value = await api.get('/api/v1/deliveries/attention', { query: { limit: 100 } })
    } catch {
      /* the banner is an aid; the alarms page shows the error if it matters */
    }
  }

  function handle(m: LiveMessage) {
    if (needsFullRefetch(m)) {
      void fetchOpen()
      void fetchAttention()
      changeTick.value++
      return
    }
    if (m.type.startsWith('incident_')) {
      open.value = reduceOpen(open.value, m)
      changeTick.value++
    }
    if (m.type === 'delivery_status_changed') {
      if (attentionTimer) clearTimeout(attentionTimer)
      attentionTimer = setTimeout(() => void fetchAttention(), 200)
      changeTick.value++
    }
  }

  function start() {
    if (unsubscribe) return
    unsubscribe = useLiveStore().subscribe(handle)
    void fetchOpen()
    void fetchAttention()
  }

  function reset() {
    unsubscribe?.()
    unsubscribe = null
    open.value = []
    attention.value = []
    loaded.value = false
  }

  return {
    open,
    attention,
    loaded,
    error,
    changeTick,
    openCount,
    unacknowledged,
    fetchOpen,
    fetchAttention,
    handle,
    start,
    reset,
  }
})
