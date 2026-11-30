<script setup lang="ts">
// The messages a receiver sensor matched (SNMP traps, syslog lines), or the traffic summaries a
// flow sensor keeps (who talked in the minutes since the last poll): the newest first, a page at
// a time, each with the parsed message, or for traffic the top tables, behind a disclosure. The list is read again when the
// sensor has been polled, which is when a new message can have been stored.
import { onMounted, ref, watch } from 'vue'
import { api, ApiError } from '@/api/client'
import type { SensorEvent } from '@/api/types'
import FlowEventDetail from '@/components/nodes/FlowEventDetail.vue'
import LevelBadge from '@/components/status/LevelBadge.vue'
import AppButton from '@/components/ui/AppButton.vue'
import { formatDateTime } from '@/lib/format'

const props = defineProps<{
  sensorId: string
  /** Changes when the sensor was polled. */
  pollStamp?: string | null
  /** `trap`, `message` or `traffic summary`, for the sentences. */
  noun: string
  /** What the list says it holds, when `Recent {noun}s` does not read right. */
  title?: string
  /** What an empty list says. */
  empty?: string
}>()

const PAGE = 50
const events = ref<SensorEvent[]>([])
const error = ref('')
const loaded = ref(false)
const more = ref(false)
const busy = ref(false)

async function load(older = false) {
  busy.value = true
  try {
    const before = older ? events.value[events.value.length - 1]?.id : undefined
    const page = await api.get('/api/v1/sensors/{id}/events', {
      path: { id: props.sensorId },
      query: { n: PAGE, ...(before === undefined ? {} : { before }) },
    })
    events.value = older ? [...events.value, ...page] : page
    more.value = page.length === PAGE
    error.value = ''
  } catch (e) {
    error.value = e instanceof ApiError ? e.message : `Could not load the ${props.noun}s.`
  } finally {
    busy.value = false
    loaded.value = true
  }
}

onMounted(() => void load())
watch(
  () => props.sensorId,
  () => void load(),
)
watch(
  () => props.pollStamp,
  () => void load(),
)

const pretty = (detail: unknown) => JSON.stringify(detail, null, 2)
// A flow summary carries top tables; anything else is a parsed message shown as it is.
const isFlow = (detail: unknown) =>
  typeof detail === 'object' &&
  detail !== null &&
  Array.isArray((detail as { sources?: unknown }).sources)
</script>

<template>
  <section class="bg-card border-border rounded-lg border" data-testid="sensor-events">
    <header class="border-border border-b px-4 py-2.5">
      <h2 class="font-label">{{ title ?? `Recent ${noun}s` }}</h2>
    </header>
    <p v-if="error" class="text-destructive px-4 py-3" role="alert">{{ error }}</p>
    <p
      v-else-if="loaded && events.length === 0"
      class="text-muted-foreground px-4 py-6 text-center"
      data-testid="sensor-events-empty"
    >
      {{
        empty ??
        `No matching ${noun}s yet. The ones the sensor matches are kept here, for as long as the timeline is.`
      }}
    </p>
    <ul v-else class="divide-border divide-y">
      <li v-for="e in events" :key="e.id" class="px-4 py-2" data-testid="sensor-event">
        <div class="flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <span class="font-mono text-[0.88rem]">{{ formatDateTime(e.at) }}</span>
          <LevelBadge v-if="e.level" :level="e.level" />
          <span class="min-w-0 flex-1 break-words">{{ e.summary }}</span>
        </div>
        <details class="mt-1">
          <summary class="text-muted-foreground cursor-pointer text-[0.88rem]">
            {{ isFlow(e.detail) ? 'Who talked' : 'Details' }}
          </summary>
          <FlowEventDetail v-if="isFlow(e.detail)" :detail="e.detail" />
          <pre v-else class="bg-muted mt-1 overflow-x-auto rounded p-2 font-mono text-[0.82rem]">{{
            pretty(e.detail)
          }}</pre>
        </details>
      </li>
    </ul>
    <footer v-if="more" class="border-border border-t px-4 py-2">
      <AppButton
        variant="secondary"
        :disabled="busy"
        data-testid="sensor-events-older"
        @click="load(true)"
      >
        Older {{ title ? 'summaries' : `${noun}s` }}
      </AppButton>
    </footer>
  </section>
</template>
