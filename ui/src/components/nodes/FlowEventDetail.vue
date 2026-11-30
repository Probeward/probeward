<script setup lang="ts">
// The detail of a flow sensor's summary event: who talked in the minutes it covers, as four
// small tables (sources, destinations, conversations, services) and the protocol mix. The
// numbers are bytes of the covered time, scaled by the sampling rate where the device samples.
import { computed } from 'vue'
import { formatBytes } from '@/lib/format'

const props = defineProps<{ detail: unknown }>()

interface Entry {
  label: string
  bytes: number
  share: number | null
}

const d = computed(() => (props.detail ?? {}) as Record<string, unknown>)

function text(v: unknown): string {
  return typeof v === 'string' ? v : ''
}
function num(v: unknown): number {
  return typeof v === 'number' && Number.isFinite(v) ? v : 0
}
function list(key: string, label: (e: Record<string, unknown>) => string): Entry[] {
  const raw = d.value[key]
  if (!Array.isArray(raw)) return []
  return raw.map((r) => {
    const e = (r ?? {}) as Record<string, unknown>
    return {
      label: label(e),
      bytes: num(e.bytes),
      share: typeof e.share_pct === 'number' ? e.share_pct : null,
    }
  })
}

const tables = computed(() => [
  { title: 'Sources', id: 'sources', rows: list('sources', (e) => text(e.host)) },
  { title: 'Destinations', id: 'destinations', rows: list('destinations', (e) => text(e.host)) },
  {
    title: 'Conversations',
    id: 'conversations',
    rows: list(
      'conversations',
      (e) => `${text(e.source)} to ${text(e.destination)}, ${text(e.service)}`,
    ),
  },
  { title: 'Services', id: 'services', rows: list('services', (e) => text(e.service)) },
])

const mix = computed(() => {
  const raw = d.value.protocols
  if (!Array.isArray(raw)) return []
  return raw
    .map((r) => ({
      name: text((r as Record<string, unknown>).protocol),
      bytes: num((r as Record<string, unknown>).bytes),
    }))
    .filter((m) => m.bytes > 0)
})

// One sentence of totals. sFlow has no flows to count, so the figure is left out when the sensor
// did not send one.
const summary = computed(() => {
  const parts = [`${formatBytes(num(d.value.bytes))} in ${num(d.value.seconds)} s`]
  if (typeof d.value.flows === 'number') parts.push(`${d.value.flows} flows`)
  parts.push(`${num(d.value.active_sources)} active sources`)
  const s = d.value.sampling
  if (typeof s === 'number' && s > 1) parts.push(`sampled 1 in ${s}`)
  const text = parts.join(', ')
  return d.value.approximate ? `${text}; the tables filled up, so the lists are a minimum` : text
})
</script>

<template>
  <div class="mt-2 space-y-3" data-testid="flow-detail">
    <p class="text-muted-foreground text-[0.88rem]" data-testid="flow-summary">{{ summary }}</p>
    <div class="grid gap-3 md:grid-cols-2">
      <section v-for="t in tables" :key="t.id" :data-testid="`flow-${t.id}`">
        <h3 class="font-label mb-1">{{ t.title }}</h3>
        <table class="w-full text-[0.88rem]">
          <tbody>
            <tr v-for="(r, i) in t.rows" :key="i" class="border-border border-b last:border-0">
              <td class="py-0.5 pr-2 font-mono break-all">{{ r.label }}</td>
              <td class="py-0.5 pr-2 text-right whitespace-nowrap">{{ formatBytes(r.bytes) }}</td>
              <td class="text-muted-foreground py-0.5 text-right whitespace-nowrap">
                {{ r.share === null ? '' : `${r.share.toFixed(1)} %` }}
              </td>
            </tr>
            <tr v-if="t.rows.length === 0">
              <td class="text-muted-foreground py-0.5">None</td>
            </tr>
          </tbody>
        </table>
      </section>
    </div>
    <p v-if="mix.length" class="text-[0.88rem]" data-testid="flow-mix">
      <span class="font-label mr-2">Protocols</span>
      <span v-for="m in mix" :key="m.name" class="mr-3">
        {{ m.name }} {{ formatBytes(m.bytes) }}
      </span>
    </p>
  </div>
</template>
