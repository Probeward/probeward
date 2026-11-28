<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { api } from '@/api/client'
import TimelineList from '@/components/timeline/TimelineList.vue'
import AppButton from '@/components/ui/AppButton.vue'
import AppSelect from '@/components/ui/AppSelect.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import { KIND_LABEL, RANGES, TIMELINE_KINDS } from '@/lib/timeline'
import { nodeKey } from '@/lib/treeModel'
import { usePaged } from '@/lib/usePaged'
import { useAlarmsStore } from '@/stores/alarms'
import { useCrumbs } from '@/stores/layout'
import { useTreeStore } from '@/stores/tree'

useCrumbs(() => [{ label: 'Timeline' }])

const tree = useTreeStore()
const alarms = useAlarmsStore()

const kinds = ref<Set<string>>(new Set())
const deviceId = ref('')
const sensorId = ref('')
const rangeHours = ref<string>('all')

const devices = computed(() => {
  const out: { value: string; label: string }[] = [{ value: '', label: 'Every device' }]
  for (const n of tree.built?.byKey.values() ?? [])
    if (n.kind === 'device') out.push({ value: n.id, label: n.name })
  return out.sort((a, b) =>
    a.value === '' ? -1 : b.value === '' ? 1 : a.label.localeCompare(b.label),
  )
})
const sensors = computed(() => {
  const dev = deviceId.value ? tree.node(nodeKey('device', deviceId.value)) : undefined
  return [
    { value: '', label: 'Every sensor' },
    ...(dev?.children ?? [])
      .filter((c) => c.kind === 'sensor')
      .map((c) => ({ value: c.id, label: c.name })),
  ]
})
const ranges = RANGES.map((r) => ({
  value: r.hours === null ? 'all' : String(r.hours),
  label: r.label,
}))

watch(deviceId, () => (sensorId.value = ''))

const paged = usePaged((cursor) => {
  const scope = sensorId.value
    ? { node_type: 'sensor' as const, node_id: sensorId.value }
    : deviceId.value
      ? { node_type: 'device' as const, node_id: deviceId.value }
      : {}
  const from =
    rangeHours.value === 'all'
      ? undefined
      : new Date(Date.now() - Number(rangeHours.value) * 3600_000).toISOString()
  return api.get('/api/v1/timeline', {
    query: { ...scope, kinds: [...kinds.value].join(',') || undefined, from, limit: 50, cursor },
  })
})

onMounted(paged.load)
watch([kinds, deviceId, sensorId, rangeHours], paged.load)
// New events appear without a reload when the view is not filtered by time.
watch(() => alarms.changeTick, paged.load)

function toggleKind(k: string) {
  const next = new Set(kinds.value)
  if (next.has(k)) next.delete(k)
  else next.add(k)
  kinds.value = next
}

const filtered = computed(
  () => kinds.value.size > 0 || deviceId.value !== '' || rangeHours.value !== 'all',
)
function clear() {
  kinds.value = new Set()
  deviceId.value = ''
  sensorId.value = ''
  rangeHours.value = 'all'
}
</script>

<template>
  <div class="mx-auto flex max-w-6xl flex-col gap-4 p-6">
    <h1 class="text-[1.35rem] font-semibold">Timeline</h1>
    <div class="flex flex-wrap items-end gap-3">
      <fieldset class="flex flex-wrap gap-1">
        <legend class="font-label mb-1">Kind</legend>
        <button
          v-for="k in TIMELINE_KINDS"
          :key="k"
          class="border-input hover:bg-accent h-7 rounded-md border px-2"
          :class="kinds.has(k) ? 'bg-accent border-primary' : ''"
          :aria-pressed="kinds.has(k)"
          :data-testid="`kind-${k}`"
          @click="toggleKind(k)"
        >
          {{ KIND_LABEL[k] }}
        </button>
      </fieldset>
      <label class="flex flex-col gap-1"
        ><span class="font-label">Device</span
        ><AppSelect v-model="deviceId" :options="devices" class="w-48"
      /></label>
      <label class="flex flex-col gap-1"
        ><span class="font-label">Sensor</span
        ><AppSelect v-model="sensorId" :options="sensors" :disabled="!deviceId" class="w-48"
      /></label>
      <label class="flex flex-col gap-1"
        ><span class="font-label">When</span
        ><AppSelect v-model="rangeHours" :options="ranges" class="w-40"
      /></label>
      <AppButton v-if="filtered" variant="ghost" size="sm" @click="clear">Clear filters</AppButton>
    </div>

    <section class="bg-card border-border rounded-lg border">
      <StateBlock v-if="paged.loading.value" state="loading" />
      <StateBlock
        v-else-if="paged.error.value && !paged.items.value.length"
        state="error"
        :message="paged.error.value.message"
        @retry="paged.load"
      />
      <p
        v-else-if="paged.items.value.length === 0"
        class="text-muted-foreground px-4 py-10 text-center"
        data-testid="timeline-empty"
      >
        {{
          filtered
            ? 'Nothing matches these filters.'
            : 'Nothing has happened yet. State changes, pauses, acknowledgements and deliveries appear here.'
        }}
      </p>
      <template v-else>
        <TimelineList :entries="paged.items.value" show-nodes />
        <div v-if="paged.cursor.value" class="border-border border-t p-2 text-center">
          <AppButton
            size="sm"
            variant="ghost"
            :loading="paged.loadingMore.value"
            data-testid="load-older"
            @click="paged.more"
            >Load older</AppButton
          >
        </div>
        <p
          v-else
          class="text-muted-foreground border-border border-t p-2 text-center text-[0.88rem]"
        >
          That is everything.
        </p>
      </template>
    </section>
  </div>
</template>
