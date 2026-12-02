<script setup lang="ts">
import { computed } from 'vue'
import type { Counts } from '@/lib/status'
import { STATE_ORDER, type ArcState } from '@/lib/sunburst/layout'
import { STATE_PRESENT } from '@/lib/sunburst/present'

// What each fill means, with the number of sensors in each state below the zoom root, in
// text: colour and pattern are never the only way to read the picture.
const props = defineProps<{
  counts: Counts
  maintenance: number
  outsideSchedule: number
}>()

const rows = computed(() => {
  const c = props.counts
  const n: Record<ArcState, number> = {
    down: c.down,
    failure: c.failure,
    warning: c.warning,
    anomaly: c.anomaly,
    unknown: c.unknown,
    up: c.up,
    paused: c.paused,
    empty: 0,
  }
  return STATE_ORDER.filter((s) => s !== 'empty').map((s) => ({
    state: s,
    label: STATE_PRESENT[s].label,
    n: n[s],
  }))
})

const handling = computed(() =>
  [
    { label: 'Acknowledged', n: props.counts.acknowledged, faint: false },
    { label: 'Suppressed by a dependency, drawn faint', n: props.counts.suppressed, faint: true },
    { label: 'In maintenance', n: props.maintenance, faint: false },
    { label: 'Outside schedule', n: props.outsideSchedule, faint: false },
  ].filter((h) => h.n > 0),
)
</script>

<template>
  <div class="flex flex-col gap-1" data-testid="sunburst-legend">
    <div class="font-label">Sensors by state</div>
    <ul class="grid grid-cols-[repeat(auto-fill,minmax(9.5rem,1fr))] gap-x-3 gap-y-0.5">
      <li
        v-for="r in rows"
        :key="r.state"
        class="flex items-center gap-1.5 text-[0.88rem]"
        :class="r.n === 0 ? 'text-muted-foreground' : ''"
        :data-testid="`legend-${r.state}`"
      >
        <svg class="size-3 shrink-0 rounded-[2px]" viewBox="0 0 12 12" aria-hidden="true">
          <rect width="12" height="12" :fill="`url(#sb-fill-${r.state})`" />
        </svg>
        <span class="min-w-0 flex-1 truncate">{{ r.label }}</span>
        <span class="font-mono">{{ r.n }}</span>
      </li>
    </ul>
    <ul v-if="handling.length" class="text-muted-foreground mt-1 flex flex-col text-[0.85rem]">
      <li v-for="h in handling" :key="h.label" class="flex items-center gap-1.5">
        <svg
          v-if="h.faint"
          class="size-3 shrink-0 rounded-[2px]"
          viewBox="0 0 12 12"
          aria-hidden="true"
        >
          <rect width="12" height="12" fill="url(#sb-fill-failure)" fill-opacity="0.4" />
        </svg>
        <span class="flex-1">{{ h.label }}</span><span class="font-mono">{{ h.n }}</span>
      </li>
    </ul>
    <p class="text-muted-foreground mt-1 text-[0.82rem]">
      Paused sensors are counted under their last state as well, here and in the shares of the inner
      rings. A branch is drawn paused only when every sensor in it is paused.
    </p>
  </div>
</template>
