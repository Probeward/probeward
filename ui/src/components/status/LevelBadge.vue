<script setup lang="ts">
import { LEVEL_PRESENT, type Level } from '@/lib/status'
import Glyph from './Glyph.vue'

// A glyph and a text label in the status colour: status is never carried by colour alone.
withDefaults(defineProps<{ level: Level; label?: string; compact?: boolean }>(), {
  label: undefined,
  compact: false,
})
</script>

<template>
  <span
    class="inline-flex items-center gap-1 font-mono text-[0.9rem] whitespace-nowrap"
    :style="{ color: LEVEL_PRESENT[level].colour }"
    :title="label ?? LEVEL_PRESENT[level].label"
  >
    <Glyph :name="LEVEL_PRESENT[level].glyph" :colour="LEVEL_PRESENT[level].colour" />
    <span v-if="!compact">{{ label ?? LEVEL_PRESENT[level].label }}</span>
    <span v-else class="sr-only">{{ label ?? LEVEL_PRESENT[level].label }}</span>
  </span>
</template>
