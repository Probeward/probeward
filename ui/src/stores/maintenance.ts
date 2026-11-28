import { defineStore } from 'pinia'
import { computed, ref } from 'vue'
import { api } from '@/api/client'
import type { MaintenanceWindow } from '@/api/types'
import { activeByNode } from '@/lib/calendar'
import { needsFullRefetch, type LiveMessage } from '@/lib/live'
import { useLiveStore } from './live'

/** How often the list is reloaded so windows that start or end on their own show it. */
const REFRESH_MS = 30_000

/**
 * Maintenance windows, for the Maintenance view, the node pages and the tree marker. Reloaded
 * when the configuration changes, when a sensor enters or leaves a window, and every 30 s.
 */
export const useMaintenanceStore = defineStore('maintenance', () => {
  const windows = ref<MaintenanceWindow[]>([])
  const loaded = ref(false)
  let unsubscribe: (() => void) | null = null
  let timer: ReturnType<typeof setInterval> | null = null
  let inflight: Promise<void> | null = null
  const lastFlags = new Map<string, boolean>()

  const active = computed(() => activeByNode(windows.value))

  async function fetch(): Promise<void> {
    if (inflight) return inflight
    inflight = (async () => {
      windows.value = await api.get('/api/v1/maintenance-windows', { query: {} })
      loaded.value = true
    })().finally(() => {
      inflight = null
    })
    return inflight
  }

  function handle(m: LiveMessage) {
    if (needsFullRefetch(m) || m.type === 'tree_changed') {
      void fetch().catch(() => undefined)
      return
    }
    if (m.type === 'sensor_status_changed') {
      const inWindow = Boolean(m.status.maintenance)
      if (lastFlags.get(m.sensor_id) !== inWindow) {
        lastFlags.set(m.sensor_id, inWindow)
        void fetch().catch(() => undefined)
      }
    }
  }

  function start() {
    if (unsubscribe) return
    unsubscribe = useLiveStore().subscribe(handle)
    timer = setInterval(() => void fetch().catch(() => undefined), REFRESH_MS)
    void fetch().catch(() => undefined)
  }

  function reset() {
    unsubscribe?.()
    unsubscribe = null
    if (timer) clearInterval(timer)
    timer = null
    loaded.value = false
    windows.value = []
    lastFlags.clear()
  }

  /** The window in force on this very node, not inherited from above. */
  function activeOn(kind: string, id: string): MaintenanceWindow | null {
    return active.value.get(`${kind}:${id}`) ?? null
  }

  function on(kind: string, id: string): MaintenanceWindow[] {
    return windows.value.filter((w) => w.node.type === kind && w.node.id === id)
  }

  return { windows, loaded, active, fetch, start, reset, activeOn, on }
})
