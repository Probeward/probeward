import { defineStore } from 'pinia'
import { computed, ref, shallowRef } from 'vue'
import { api } from '@/api/client'
import type { Credential, Destination, Schedule, SensorKindInfo, ServerEvent } from '@/api/types'
import { buildIndex, hasUndescribedKey, type ChannelNameIndex } from '@/lib/channelNames'
import { needsFullRefetch, type LiveMessage } from '@/lib/live'
import type { Names } from '@/lib/inherit'
import { nodeKey } from '@/lib/treeModel'
import { useLiveStore } from './live'
import { useTreeStore } from './tree'

/**
 * Reference data the pages look names up in: sensor kinds, credentials (names and kinds only,
 * never values), notification destinations and schedules.
 */
export const useCatalogStore = defineStore('catalog', () => {
  const kinds = ref<SensorKindInfo[]>([])
  const credentials = ref<Credential[]>([])
  const destinations = ref<Destination[]>([])
  const schedules = ref<Schedule[]>([])
  /** Names and units of channels the sensor kinds' templates do not describe, by sensor. */
  const channelNames = shallowRef<ChannelNameIndex>(new Map())
  const loaded = ref(false)
  /** Keys already looked for after a status showed them, so a bare key refetches only once. */
  const asked = new Map<string, Set<string>>()
  let namesTimer: ReturnType<typeof setTimeout> | null = null
  let unsubscribe: (() => void) | null = null
  let inflight: Promise<void> | null = null

  const kindByName = computed(() => new Map(kinds.value.map((k) => [k.kind, k])))

  async function fetchCredentials() {
    credentials.value = await api.get('/api/v1/credentials')
  }
  async function fetchDestinations() {
    destinations.value = await api.get('/api/v1/destinations')
  }
  async function fetchSchedules() {
    schedules.value = await api.get('/api/v1/schedules')
  }

  async function fetchChannelNames() {
    channelNames.value = buildIndex(await api.get('/api/v1/channel-names'))
  }

  async function load(force = false): Promise<void> {
    if (loaded.value && !force) return
    if (inflight) return inflight
    inflight = (async () => {
      const [k, c, d, s, n] = await Promise.all([
        api.get('/api/v1/sensor-kinds'),
        api.get('/api/v1/credentials'),
        api.get('/api/v1/destinations'),
        api.get('/api/v1/schedules'),
        api.get('/api/v1/channel-names'),
      ])
      channelNames.value = buildIndex(n)
      kinds.value = k
      credentials.value = c
      destinations.value = d
      schedules.value = s
      loaded.value = true
    })().finally(() => {
      inflight = null
    })
    return inflight
  }

  /** A sensor reported a channel nothing describes yet: ask for the names again, once per key. */
  function noteStatus(sensorId: string, keys: string[], kindName: string | undefined) {
    const kind = kindName ? kindByName.value.get(kindName) : undefined
    if (!loaded.value || !kind) return
    const seen = asked.get(sensorId) ?? new Set<string>()
    const fresh = keys.filter((k) => !seen.has(k))
    if (!hasUndescribedKey(fresh, channelNames.value.get(sensorId), kind)) return
    for (const k of fresh) seen.add(k)
    asked.set(sensorId, seen)
    if (namesTimer) clearTimeout(namesTimer)
    namesTimer = setTimeout(() => {
      namesTimer = null
      void fetchChannelNames().catch(() => undefined)
    }, 800)
  }

  function handle(m: LiveMessage) {
    if (needsFullRefetch(m) || m.type === 'tree_changed') {
      if (loaded.value) void load(true).catch(() => undefined)
    } else if (m.type === 'sensor_status_changed') {
      const ev = m as ServerEvent & { type: 'sensor_status_changed' }
      const node = useTreeStore().node(nodeKey('sensor', ev.sensor_id))
      noteStatus(
        ev.sensor_id,
        ev.status.last_values.map((v) => v.key),
        node?.kind === 'sensor' ? node.data.kind : undefined,
      )
    }
  }

  function start() {
    if (unsubscribe) return
    unsubscribe = useLiveStore().subscribe(handle)
    void load().catch(() => undefined)
  }

  function reset() {
    unsubscribe?.()
    unsubscribe = null
    loaded.value = false
    kinds.value = []
    channelNames.value = new Map()
    asked.clear()
    credentials.value = []
    destinations.value = []
    schedules.value = []
  }

  const names: Names = {
    credential: (id) => credentials.value.find((c) => c.id === id)?.name ?? 'unknown credential',
    destination: (id) => destinations.value.find((d) => d.id === id)?.name ?? 'unknown destination',
    schedule: (id) => schedules.value.find((s) => s.id === id)?.name ?? 'unknown schedule',
  }

  return {
    kinds,
    credentials,
    destinations,
    schedules,
    loaded,
    kindByName,
    channelNames,
    noteStatus,
    names,
    load,
    fetchCredentials,
    fetchDestinations,
    fetchSchedules,
    start,
    reset,
  }
})
