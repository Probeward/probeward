<script setup lang="ts">
import { computed } from 'vue'
import { CircleAlert, CircleCheck, Clock, RotateCw } from '@lucide/vue'
import type { Delivery } from '@/api/types'
import { ageOf, formatDateTime, formatUntil } from '@/lib/format'
import { useNow } from '@/lib/useNow'

// Delivery state is about telling people, not about the sensor: it has its own vocabulary.
const props = defineProps<{ deliveries: Delivery[] }>()
const now = useNow()

const EVENT_LABEL: Record<string, string> = {
  opened: 'Opened',
  repeated: 'Repeat',
  recovered: 'Recovered',
  test: 'Test',
  simulated: 'SIMULATED',
  warden_report: 'Warden report',
  warden_proposal: 'Warden proposal',
  warden_failed: 'Warden failed',
}

const rows = computed(() => props.deliveries)
</script>

<template>
  <div class="overflow-x-auto">
    <table class="w-full min-w-[40rem] text-left" data-testid="deliveries">
      <thead>
        <tr class="text-muted-foreground border-border border-b">
          <th class="font-label px-4 py-2 font-normal">Destination</th>
          <th class="font-label px-2 py-2 font-normal">Message</th>
          <th class="font-label px-2 py-2 font-normal">Delivery</th>
          <th class="font-label px-2 py-2 font-normal">Attempts</th>
          <th class="font-label px-2 py-2 font-normal">Detail</th>
        </tr>
      </thead>
      <tbody class="divide-border divide-y">
        <tr v-for="d in rows" :key="`${d.event_id}-${d.destination_id}`" data-testid="delivery-row">
          <td class="px-4 py-2 align-top">{{ d.destination_name }}</td>
          <td class="px-2 py-2 align-top">
            {{ EVENT_LABEL[d.event_type] ?? d.event_type }}
            <span
              class="text-muted-foreground block font-mono text-[0.78rem]"
              :title="d.event_id"
              >{{ d.event_id.slice(0, 8) }}</span
            >
            <span
              v-if="d.group_size"
              class="text-muted-foreground block text-[0.82rem]"
              :title="`Group ${d.group_id}`"
              data-testid="delivery-group"
              >Sent in a group of {{ d.group_size }}</span
            >
          </td>
          <td class="px-2 py-2 align-top">
            <span
              v-if="d.status === 'delivered'"
              class="inline-flex items-center gap-1"
              style="color: var(--status-up)"
            >
              <CircleCheck class="size-3.5" aria-hidden="true" /> Delivered
            </span>
            <span
              v-else-if="d.status === 'retrying'"
              class="inline-flex items-center gap-1"
              style="color: var(--status-warning)"
            >
              <RotateCw class="size-3.5" aria-hidden="true" /> Retrying
            </span>
            <span
              v-else-if="d.status === 'exhausted'"
              class="inline-flex items-center gap-1"
              style="color: var(--status-down)"
            >
              <CircleAlert class="size-3.5" aria-hidden="true" /> Gave up
            </span>
            <span v-else class="text-muted-foreground inline-flex items-center gap-1">
              <Clock class="size-3.5" aria-hidden="true" /> Queued
            </span>
          </td>
          <td class="px-2 py-2 align-top font-mono text-[0.9rem]">{{ d.attempts }}</td>
          <td class="px-2 py-2 align-top text-[0.9rem]">
            <template v-if="d.status === 'delivered'">
              <span :title="formatDateTime(d.delivered_at)"
                >{{ ageOf(d.delivered_at, now) }} ago</span
              >
            </template>
            <template v-else>
              <span v-if="d.status === 'retrying' && d.next_attempt_at" class="block"
                >Next attempt {{ formatUntil(d.next_attempt_at, now) }}</span
              >
              <span v-if="d.status === 'exhausted'" class="block"
                >All attempts failed; it will not be retried.</span
              >
              <span v-if="d.last_error" class="text-muted-foreground block break-words"
                >Last error: {{ d.last_error }}</span
              >
            </template>
          </td>
        </tr>
      </tbody>
    </table>
  </div>
</template>
