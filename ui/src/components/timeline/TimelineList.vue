<script setup lang="ts">
import { RouterLink } from 'vue-router'
import {
  ArrowLeftRight,
  BellOff,
  BellRing,
  Cable,
  CalendarOff,
  FlaskConical,
  Link2Off,
  Mail,
  Radar,
  SlidersHorizontal,
  TrendingUp,
  Wrench,
} from '@lucide/vue'
import type { TimelineEntry } from '@/api/types'
import { formatDateTime } from '@/lib/format'
import { entryGroup, entryLabel } from '@/lib/timeline'

defineProps<{ entries: TimelineEntry[]; showNodes?: boolean }>()

const ICONS = {
  state_change: ArrowLeftRight,
  suppression: Link2Off,
  control_action: SlidersHorizontal,
  delivery: Mail,
  discovery: Radar,
  simulation: FlaskConical,
  anomaly: TrendingUp,
  maintenance: Wrench,
  schedule: CalendarOff,
  held: BellOff,
  released: BellRing,
} as const

function icon(e: TimelineEntry) {
  return ICONS[entryGroup(e) as keyof typeof ICONS] ?? Cable
}

/** Anomaly entries are drawn in the anomaly colour, label and icon, so they read as warnings. */
function isAnomaly(e: TimelineEntry): boolean {
  return e.kind === 'anomaly'
}

function simulated(e: TimelineEntry): boolean {
  const d = e.detail as { simulated?: boolean } | null
  return e.kind === 'simulation' || d?.simulated === true
}
</script>

<template>
  <ol class="divide-border divide-y" data-testid="timeline-list">
    <li
      v-for="e in entries"
      :key="e.id"
      class="flex items-start gap-3 px-4 py-2"
      :class="simulated(e) ? 'bg-status-simulated/5' : ''"
      data-testid="timeline-entry"
    >
      <time
        class="text-muted-foreground w-36 shrink-0 pt-px font-mono text-[0.85rem]"
        :datetime="e.at"
      >
        {{ formatDateTime(e.at) }}
      </time>
      <span
        class="flex w-32 shrink-0 items-start gap-1.5 font-mono text-[0.85rem]"
        :class="isAnomaly(e) ? '' : 'text-muted-foreground'"
        :style="isAnomaly(e) ? { color: 'var(--status-anomaly)' } : undefined"
        data-testid="timeline-label"
      >
        <component :is="icon(e)" class="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
        {{ entryLabel(e) }}
      </span>
      <div class="min-w-0 flex-1">
        <p class="break-words">
          {{ e.summary }}
          <span
            v-if="simulated(e)"
            class="ml-1 inline-flex items-center gap-1 rounded border px-1 font-mono text-[0.78rem]"
            :style="{ color: 'var(--status-simulated)', borderColor: 'var(--status-simulated)' }"
            data-testid="simulated-mark"
          >
            <FlaskConical class="size-3" aria-hidden="true" /> SIMULATED
          </span>
        </p>
        <p class="text-muted-foreground text-[0.85rem]">
          <span v-if="e.actor.name">{{ e.actor.name }}</span>
          <span v-else class="capitalize">{{ e.actor.kind }}</span>
          <template v-if="showNodes && e.sensor_id">
            ·
            <RouterLink :to="{ name: 'sensor', params: { id: e.sensor_id } }" class="underline"
              >sensor</RouterLink
            >
          </template>
          <template v-if="showNodes && e.device_id">
            ·
            <RouterLink :to="{ name: 'device', params: { id: e.device_id } }" class="underline"
              >device</RouterLink
            >
          </template>
          <template v-if="e.incident_id">
            ·
            <RouterLink :to="{ name: 'alarm', params: { id: e.incident_id } }" class="underline"
              >incident</RouterLink
            >
          </template>
        </p>
      </div>
    </li>
  </ol>
</template>
