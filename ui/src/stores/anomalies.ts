import { defineStore } from 'pinia'
import { computed, ref } from 'vue'
import { api, ApiError } from '@/api/client'
import type { AnomalyDevice } from '@/api/types'
import { totalAnomalies } from '@/lib/anomaly'
import { needsFullRefetch, type LiveMessage } from '@/lib/live'
import { useLiveStore } from './live'

/** Anomalies start and end on 5-minute boundaries of work; a quiet reload keeps the page honest. */
const REFRESH_MS = 60_000

/**
 * The active anomalies, for the Anomalies page and the navigation count. Reloaded when the set of
 * anomalies on a sensor changes in a pushed status, after a resync, and every minute.
 */
export const useAnomaliesStore = defineStore('anomalies', () => {
  const devices = ref<AnomalyDevice[]>([])
  const loaded = ref(false)
  const error = ref<ApiError | null>(null)
  let unsubscribe: (() => void) | null = null
  let timer: ReturnType<typeof setInterval> | null = null
  let inflight: Promise<void> | null = null
  const signatures = new Map<string, string>()

  const count = computed(() => totalAnomalies(devices.value))

  async function fetch(): Promise<void> {
    if (inflight) return inflight
    inflight = (async () => {
      try {
        const r = await api.get('/api/v1/anomalies')
        devices.value = r.devices
        error.value = null
        loaded.value = true
      } catch (e) {
        error.value = e instanceof ApiError ? e : null
      }
    })().finally(() => {
      inflight = null
    })
    return inflight
  }

  function handle(m: LiveMessage) {
    if (needsFullRefetch(m) || m.type === 'tree_changed') {
      void fetch()
      return
    }
    if (m.type === 'sensor_status_changed') {
      const sig = (m.status.anomalies ?? [])
        .map((a) => `${a.channel}:${a.breach}`)
        .sort()
        .join(',')
      if ((signatures.get(m.sensor_id) ?? '') !== sig) {
        signatures.set(m.sensor_id, sig)
        void fetch()
      }
    }
  }

  function start() {
    if (unsubscribe) return
    unsubscribe = useLiveStore().subscribe(handle)
    timer = setInterval(() => void fetch(), REFRESH_MS)
    void fetch()
  }

  function reset() {
    unsubscribe?.()
    unsubscribe = null
    if (timer) clearInterval(timer)
    timer = null
    loaded.value = false
    devices.value = []
    signatures.clear()
  }

  return { devices, loaded, error, count, fetch, handle, start, reset }
})
