import { defineStore } from 'pinia'
import { ref } from 'vue'
import { api, ApiError } from '@/api/client'
import type { GlobalSettings, SystemStatus } from '@/api/types'
import { needsFullRefetch, type LiveMessage } from '@/lib/live'
import { useLiveStore } from './live'

const POLL_MS = 30_000

/** System status (for the heartbeat warning and the runtime banner) and global settings. */
export const useSystemStore = defineStore('system', () => {
  const status = ref<SystemStatus | null>(null)
  const settings = ref<GlobalSettings | null>(null)
  const error = ref<ApiError | null>(null)
  let unsubscribe: (() => void) | null = null
  let timer: ReturnType<typeof setInterval> | null = null

  async function fetchStatus() {
    try {
      status.value = await api.get('/api/v1/system/status')
      error.value = null
    } catch (e) {
      error.value = e instanceof ApiError ? e : null
    }
  }

  async function fetchSettings() {
    try {
      settings.value = await api.get('/api/v1/settings')
    } catch (e) {
      error.value = e instanceof ApiError ? e : null
    }
  }

  function handle(m: LiveMessage) {
    if (needsFullRefetch(m) || m.type === 'settings_changed') {
      void fetchStatus()
      void fetchSettings()
    }
  }

  function start() {
    if (unsubscribe) return
    unsubscribe = useLiveStore().subscribe(handle)
    void fetchStatus()
    void fetchSettings()
    timer = setInterval(() => void fetchStatus(), POLL_MS)
  }

  function reset() {
    unsubscribe?.()
    unsubscribe = null
    if (timer) clearInterval(timer)
    timer = null
    status.value = null
    settings.value = null
  }

  return { status, settings, error, fetchStatus, fetchSettings, handle, start, reset }
})
