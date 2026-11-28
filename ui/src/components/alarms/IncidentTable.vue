<script setup lang="ts">
import { onMounted } from 'vue'
import { RouterLink } from 'vue-router'
import { FlaskConical } from '@lucide/vue'
import type { Incident } from '@/api/types'
import LevelBadge from '@/components/status/LevelBadge.vue'
import AppButton from '@/components/ui/AppButton.vue'
import { ageOf, formatDateTime } from '@/lib/format'
import type { Level } from '@/lib/status'
import { useNow } from '@/lib/useNow'
import { useDialogsStore } from '@/stores/dialogs'
import { useTreeStore } from '@/stores/tree'
import { useUsersStore } from '@/stores/users'
import { nodeKey } from '@/lib/treeModel'

defineProps<{ incidents: Incident[]; closed?: boolean }>()

const tree = useTreeStore()
const dialogs = useDialogsStore()
const users = useUsersStore()
const now = useNow()

onMounted(() => void users.ensure())

function severityLevel(sev: string): Level {
  if (sev === 'warning') return 'warning'
  if (sev === 'collection_failure') return 'failure'
  if (sev === 'probe_lost') return 'unknown'
  return 'down'
}

const SEVERITY_LABEL: Record<string, string> = {
  down: 'Down',
  warning: 'Warning',
  collection_failure: 'Collection failure',
  probe_lost: 'Probe lost',
}

function whereOf(i: Incident): {
  device: string | null
  deviceId: string | null
  sensor: string | null
} {
  const sensor = i.sensor_id ? tree.node(nodeKey('sensor', i.sensor_id)) : undefined
  const device = i.device_id ? tree.node(nodeKey('device', i.device_id)) : undefined
  return {
    device: device?.name ?? null,
    deviceId: i.device_id ?? null,
    sensor: sensor?.name ?? null,
  }
}

function ack(i: Incident) {
  dialogs.open({ type: 'acknowledge', incidentId: i.id, label: i.summary })
}
</script>

<template>
  <div class="overflow-x-auto">
    <table class="w-full min-w-[46rem] text-left" data-testid="incident-table">
      <thead>
        <tr class="text-muted-foreground border-border border-b">
          <th class="font-label px-4 py-2 font-normal">Severity</th>
          <th class="font-label px-2 py-2 font-normal">What</th>
          <th class="font-label px-2 py-2 font-normal">Where</th>
          <th class="font-label px-2 py-2 font-normal">
            {{ closed ? 'Opened / closed' : 'Since' }}
          </th>
          <th class="font-label px-2 py-2 font-normal">Acknowledged</th>
          <th class="w-24 px-2 py-2" />
        </tr>
      </thead>
      <tbody class="divide-border divide-y">
        <tr
          v-for="i in incidents"
          :key="i.id"
          class="hover:bg-accent/40"
          data-testid="incident-row"
        >
          <td class="px-4 py-2 align-top">
            <LevelBadge
              :level="severityLevel(i.severity)"
              :label="SEVERITY_LABEL[i.severity] ?? i.severity"
            />
          </td>
          <td class="px-2 py-2 align-top">
            <RouterLink :to="{ name: 'alarm', params: { id: i.id } }" class="hover:underline">{{
              i.summary
            }}</RouterLink>
            <span
              v-if="i.simulated"
              class="ml-1.5 inline-flex items-center gap-1 rounded border px-1 font-mono text-[0.78rem]"
              :style="{ color: 'var(--status-simulated)', borderColor: 'var(--status-simulated)' }"
            >
              <FlaskConical class="size-3" aria-hidden="true" /> SIMULATED
            </span>
          </td>
          <td class="px-2 py-2 align-top">
            <template v-if="whereOf(i).sensor || whereOf(i).device">
              <RouterLink
                v-if="whereOf(i).deviceId"
                :to="{ name: 'device', params: { id: whereOf(i).deviceId ?? '' } }"
                class="hover:underline"
              >
                {{ whereOf(i).device }}
              </RouterLink>
              <template v-if="whereOf(i).sensor">
                /
                <RouterLink
                  v-if="i.sensor_id"
                  :to="{ name: 'sensor', params: { id: i.sensor_id } }"
                  class="hover:underline"
                >
                  {{ whereOf(i).sensor }}
                </RouterLink>
              </template>
            </template>
            <span v-else class="text-muted-foreground">{{
              i.sensor_id ? 'removed sensor' : 'probe'
            }}</span>
          </td>
          <td class="px-2 py-2 align-top font-mono text-[0.88rem]">
            <span :title="formatDateTime(i.opened_at)">{{ ageOf(i.opened_at, now) }}</span>
            <span
              v-if="closed && i.closed_at"
              class="text-muted-foreground block"
              :title="formatDateTime(i.closed_at)"
            >
              closed {{ ageOf(i.closed_at, now) }} ago
            </span>
          </td>
          <td class="px-2 py-2 align-top">
            <template v-if="i.acknowledged_at">
              <span>by {{ users.name(i.acknowledged_by) }}</span>
              <span class="text-muted-foreground block text-[0.85rem]"
                >{{ ageOf(i.acknowledged_at, now) }} ago<template v-if="i.ack_note"
                  >: {{ i.ack_note }}</template
                ></span
              >
            </template>
            <span v-else-if="closed" class="text-muted-foreground">no</span>
            <span v-else class="text-muted-foreground">not yet</span>
          </td>
          <td class="px-2 py-2 text-right align-top">
            <AppButton
              v-if="!closed && !i.acknowledged_at && tree.mayOnSubject(i, 'control')"
              size="sm"
              data-testid="ack-incident"
              @click="ack(i)"
            >
              Acknowledge
            </AppButton>
          </td>
        </tr>
      </tbody>
    </table>
  </div>
</template>
