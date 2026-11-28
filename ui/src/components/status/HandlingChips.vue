<script setup lang="ts">
import type { MaintenanceHandling, OutsideSchedule } from '@/api/types'
import { formatDateTime } from '@/lib/format'
import { HANDLING_PRESENT, type HandlingKey } from '@/lib/status'
import Glyph from './Glyph.vue'

defineProps<{
  flags: HandlingKey[]
  /** What a suppression is waiting on, if known. */
  suppressedBy?: string | null
  /** The window behind the `maintenance` flag, to name it and its end. */
  maintenance?: Pick<MaintenanceHandling, 'name' | 'until'> | null
  /** The schedule behind the `outside_schedule` flag. */
  outsideSchedule?: Pick<OutsideSchedule, 'name' | 'until'> | null
  compact?: boolean
}>()
</script>

<template>
  <span
    v-for="f in flags"
    :key="f"
    class="inline-flex items-center gap-1 font-mono text-[0.85rem]"
    :data-testid="`handling-${f}`"
    :title="
      f === 'maintenance' && maintenance
        ? `Maintenance window ${maintenance.name} until ${formatDateTime(maintenance.until)}: no incidents open and nothing is notified`
        : f === 'outside_schedule' && outsideSchedule
          ? `Outside monitoring schedule ${outsideSchedule.name}: not polled`
          : undefined
    "
  >
    <Glyph :name="HANDLING_PRESENT[f].glyph" :colour="HANDLING_PRESENT[f].colour" />
    <span :style="{ color: HANDLING_PRESENT[f].colour }" :class="compact ? 'sr-only' : ''">
      {{ HANDLING_PRESENT[f].label
      }}<template v-if="f === 'suppressed' && suppressedBy"> by {{ suppressedBy }}</template
      ><template v-if="f === 'maintenance' && maintenance">
        {{ maintenance.name }} until {{ formatDateTime(maintenance.until) }}</template
      ><template v-if="f === 'outside_schedule' && outsideSchedule">
        {{ outsideSchedule.name }}</template
      >
    </span>
  </span>
</template>
