import { defineStore } from 'pinia'
import { computed, ref } from 'vue'
import { api, ApiError } from '@/api/client'
import type { TopologyAcceptOutcome, TopologyScanDetail } from '@/api/types'
import { isActiveScan, latestFor, type ScopeOption } from '@/lib/topology'

/** How often a running scan is asked for its progress. */
const POLL_MS = 1000

/**
 * The topology scan of the scope on the page: the newest one, its progress while it runs and its
 * proposals once it has finished. Scans are stored by the server, so the page shows the last
 * result again after a reload.
 */
export const useTopologyStore = defineStore('topology', () => {
  const detail = ref<TopologyScanDetail | null>(null)
  const loading = ref(false)
  const error = ref<ApiError | null>(null)
  let timer: ReturnType<typeof setTimeout> | null = null
  /** Bumped by every change of scope, so an answer for the scope left behind is dropped. */
  let epoch = 0

  const active = computed(() => isActiveScan(detail.value?.scan))

  function stopPolling() {
    if (timer) clearTimeout(timer)
    timer = null
  }

  async function refresh(id: string, mine: number): Promise<void> {
    try {
      const d = await api.get('/api/v1/topology/scans/{id}', { path: { id } })
      if (mine !== epoch) return
      detail.value = d
      error.value = null
      stopPolling()
      if (isActiveScan(d.scan)) timer = setTimeout(() => void refresh(id, mine), POLL_MS)
    } catch (e) {
      if (mine !== epoch) return
      error.value = e instanceof ApiError ? e : null
    }
  }

  /** Show the newest scan of this scope, if there is one. */
  async function load(scope: ScopeOption): Promise<void> {
    epoch += 1
    const mine = epoch
    stopPolling()
    detail.value = null
    error.value = null
    loading.value = true
    try {
      const scans = await api.get('/api/v1/topology/scans', {
        query: { probe_id: scope.probeId, limit: 50 },
      })
      if (mine !== epoch) return
      const latest = latestFor(scans, scope)
      if (latest) await refresh(latest.id, mine)
    } catch (e) {
      if (mine === epoch) error.value = e instanceof ApiError ? e : null
    } finally {
      if (mine === epoch) loading.value = false
    }
  }

  /** Start a scan and follow it. Throws the server's error so the caller can show it. */
  async function start(scope: ScopeOption, rootDeviceId: string | null): Promise<void> {
    const scan = await api.post('/api/v1/topology/scans', {
      probe_id: scope.probeId,
      group_id: scope.groupId,
      root_device_id: rootDeviceId,
    })
    epoch += 1
    const mine = epoch
    stopPolling()
    error.value = null
    await refresh(scan.id, mine)
  }

  /** Accept proposals; the answer says per device what happened. The scan is read again. */
  async function accept(
    scanId: string,
    body: { device_ids: string[] } | { all: true },
  ): Promise<TopologyAcceptOutcome[]> {
    const r = await api.post('/api/v1/topology/scans/{id}/accept', body, { path: { id: scanId } })
    await refresh(scanId, epoch)
    return r.results
  }

  function reset() {
    epoch += 1
    stopPolling()
    detail.value = null
    error.value = null
    loading.value = false
  }

  return { detail, loading, error, active, load, start, accept, reset }
})
