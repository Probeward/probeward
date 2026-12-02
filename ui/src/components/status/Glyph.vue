<script setup lang="ts">
import { computed } from 'vue'
import {
  CalendarClock,
  CircleCheck,
  CircleHelp,
  CirclePause,
  CircleX,
  FlaskConical,
  Link2Off,
  TrendingUp,
  TriangleAlert,
  Unplug,
  UserCheck,
  Wrench,
} from '@lucide/vue'

// A fixed map keeps the icon set tree-shakeable; the names come from lib/status.ts.
const ICONS = {
  CalendarClock,
  CircleCheck,
  CircleHelp,
  CirclePause,
  CircleX,
  FlaskConical,
  Link2Off,
  TrendingUp,
  TriangleAlert,
  Unplug,
  UserCheck,
  Wrench,
}

const props = defineProps<{ name: string; colour?: string }>()
const icon = computed(() => ICONS[props.name as keyof typeof ICONS] ?? CircleHelp)
</script>

<template>
  <component :is="icon" class="size-3.5 shrink-0" :style="{ color: colour }" aria-hidden="true" />
</template>
