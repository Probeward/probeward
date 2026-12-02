<script setup lang="ts">
import { computed } from 'vue'
import { ANOMALY_PRESENT, LEVEL_PRESENT, type AnomalyMark, type Level } from '@/lib/status'
import Glyph from './Glyph.vue'

// A glyph and a text label in the status colour: status is never carried by colour alone.
// `anomaly` is `orange` for a warning that is only an anomaly, and `marker` to add the
// "anomaly" marker to a level that keeps its own colour.
const props = withDefaults(
  defineProps<{ level: Level; label?: string; compact?: boolean; anomaly?: AnomalyMark | null }>(),
  { label: undefined, compact: false, anomaly: null },
)

const present = computed(() =>
  props.anomaly === 'orange' ? ANOMALY_PRESENT : LEVEL_PRESENT[props.level],
)
const text = computed(() => props.label ?? present.value.label)
const title = computed(() => (props.anomaly ? `${text.value} (anomaly)` : text.value))
</script>

<template>
  <span
    class="inline-flex items-center gap-1 font-mono text-[0.9rem] whitespace-nowrap"
    :style="{ color: present.colour }"
    :title="title"
    :data-anomaly="anomaly ?? undefined"
  >
    <Glyph :name="present.glyph" :colour="present.colour" />
    <span v-if="!compact">{{ text }}</span>
    <span v-else class="sr-only">{{ text }}</span>
    <span
      v-if="anomaly"
      class="rounded border px-1 text-[0.75rem] leading-tight"
      :style="{ color: 'var(--status-anomaly)', borderColor: 'var(--status-anomaly)' }"
      data-testid="anomaly-mark"
      >anomaly</span
    >
  </span>
</template>
