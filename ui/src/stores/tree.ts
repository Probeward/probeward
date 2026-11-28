import { defineStore } from 'pinia'
import { computed, ref, shallowRef, triggerRef } from 'vue'
import { api, ApiError } from '@/api/client'
import type { Action, ServerEvent } from '@/api/types'
import { needsFullRefetch, type LiveMessage } from '@/lib/live'
import { emptyCounts } from '@/lib/status'
import {
  applyIncident,
  applyStatus,
  buildTree,
  nodeKey,
  type BuiltTree,
  type NodeType,
  type TreeNode,
} from '@/lib/treeModel'
import { useLiveStore } from './live'
import { useSessionStore } from './session'

/** How long status pushes are batched before the tree view is told to redraw. */
const REDRAW_MS = 120
/** Tree changes arrive in bursts (a discovery apply); fetch once for the burst. */
const REFETCH_MS = 150

export const useTreeStore = defineStore('tree', () => {
  const built = shallowRef<BuiltTree | null>(null)
  const loading = ref(false)
  const error = ref<ApiError | null>(null)
  const expanded = ref<Set<string>>(new Set())
  let seeded = false
  let redrawTimer: ReturnType<typeof setTimeout> | null = null
  let refetchTimer: ReturnType<typeof setTimeout> | null = null
  let unsubscribe: (() => void) | null = null
  /** Status pushes received while a fetch is in flight; its answer may predate them. */
  let inFlight = 0
  /** Only the answer of the fetch started last is shown: an older one may predate a change of access. */
  let latestFetch = 0
  const heldBack = new Map<string, ServerEvent & { type: 'sensor_status_changed' }>()

  const roots = computed(() => built.value?.roots ?? [])
  const totals = computed(() => {
    const c = emptyCounts()
    for (const r of roots.value)
      for (const k of Object.keys(c) as (keyof typeof c)[]) c[k] += r.counts[k]
    return c
  })
  const isEmpty = computed(
    () => built.value !== null && built.value.byKey.size <= built.value.roots.length,
  )

  function node(key: string): TreeNode | undefined {
    return built.value?.byKey.get(key)
  }

  /** What the caller may do on a node; nothing for a node they cannot see. */
  function actionsOf(kind: NodeType, id: string | null | undefined): Action[] {
    if (!id) return []
    return built.value?.byKey.get(nodeKey(kind, id))?.data.actions ?? []
  }

  function may(kind: NodeType, id: string | null | undefined, a: Action): boolean {
    return actionsOf(kind, id).includes(a)
  }

  /** An incident is about a sensor, a device or a probe: the most specific one decides. */
  function mayOnSubject(
    s: { probe_id: string; device_id?: string | null; sensor_id?: string | null },
    a: Action,
  ): boolean {
    if (s.sensor_id) return may('sensor', s.sensor_id, a)
    if (s.device_id) return may('device', s.device_id, a)
    return may('probe', s.probe_id, a)
  }

  /** Whether the caller may do this on at least one node: whether to offer a page's form. */
  function mayAnywhere(a: Action): boolean {
    for (const n of built.value?.byKey.values() ?? []) if (n.data.actions.includes(a)) return true
    return false
  }

  async function fetch(): Promise<void> {
    loading.value = built.value === null
    inFlight++
    const mine = ++latestFetch
    try {
      const t = await api.get('/api/v1/tree')
      if (mine !== latestFetch) return
      const next = buildTree(t)
      for (const ev of heldBack.values()) applyStatus(next, ev.sensor_id, ev.status)
      built.value = next
      error.value = null
      if (!seeded) {
        seeded = true
        // Open the probe and the first level so a new user sees something.
        const next = new Set<string>()
        for (const r of built.value.roots) {
          next.add(r.key)
          for (const c of r.children) if (c.kind === 'group') next.add(c.key)
        }
        expanded.value = next
      }
    } catch (e) {
      error.value = e instanceof ApiError ? e : new ApiError(0, null)
    } finally {
      loading.value = false
      inFlight--
      if (inFlight === 0) heldBack.clear()
    }
  }

  function scheduleRedraw() {
    if (redrawTimer) return
    redrawTimer = setTimeout(() => {
      redrawTimer = null
      triggerRef(built)
    }, REDRAW_MS)
  }

  function scheduleRefetch() {
    if (refetchTimer) clearTimeout(refetchTimer)
    refetchTimer = setTimeout(() => {
      refetchTimer = null
      // Logging out ends the event stream, and its reconnect asks for a refetch: by then
      // there is no session to fetch with.
      if (useSessionStore().isAuthenticated) void fetch()
    }, REFETCH_MS)
  }

  /** The reducer for pushed events; exported through the store so it can be tested. */
  function handle(m: LiveMessage) {
    if (m.type === 'access_changed') {
      // What the caller sees and may do changed. Nodes they lost go at once, not after the
      // debounce for bursts of tree changes, and an answer already on its way is not shown.
      if (refetchTimer) clearTimeout(refetchTimer)
      refetchTimer = null
      if (useSessionStore().isAuthenticated) void fetch()
      void useSessionStore().refresh()
      return
    }
    if (needsFullRefetch(m)) {
      scheduleRefetch()
      return
    }
    const ev = m as ServerEvent
    switch (ev.type) {
      case 'sensor_status_changed':
        if (inFlight > 0) heldBack.set(ev.sensor_id, ev)
        if (built.value && applyStatus(built.value, ev.sensor_id, ev.status)) scheduleRedraw()
        else if (built.value) scheduleRefetch()
        break
      case 'incident_opened':
      case 'incident_changed':
      case 'incident_closed':
        if (built.value && applyIncident(built.value, ev.incident)) scheduleRedraw()
        break
      case 'tree_changed':
        if (!built.value || ev.revision > built.value.revision) scheduleRefetch()
        break
      case 'probe_changed':
        // A remote probe connected, dropped or was revoked: its row shows the connection.
        scheduleRefetch()
        break
    }
  }

  function start() {
    if (unsubscribe) return
    unsubscribe = useLiveStore().subscribe(handle)
    void fetch()
  }

  function toggle(key: string) {
    const next = new Set(expanded.value)
    if (next.has(key)) next.delete(key)
    else next.add(key)
    expanded.value = next
  }

  function expand(keys: string[]) {
    const next = new Set(expanded.value)
    for (const k of keys) next.add(k)
    expanded.value = next
  }

  function reset() {
    built.value = null
    unsubscribe?.()
    unsubscribe = null
    seeded = false
  }

  return {
    built,
    roots,
    totals,
    isEmpty,
    loading,
    error,
    expanded,
    node,
    actionsOf,
    may,
    mayOnSubject,
    mayAnywhere,
    fetch,
    handle,
    start,
    toggle,
    expand,
    reset,
  }
})
