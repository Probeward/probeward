<script setup lang="ts">
import { computed } from 'vue'
import { RouterLink } from 'vue-router'
import LevelBadge from '@/components/status/LevelBadge.vue'
import HandlingChips from '@/components/status/HandlingChips.vue'
import { ageOf } from '@/lib/format'
import { freshnessView, healthLevel, valueParts } from '@/lib/sensorView'
import { anomalyMark, handlingOf } from '@/lib/status'
import type { SensorNode, TreeNode } from '@/lib/treeModel'
import { suppressors } from '@/lib/treeModel'
import { useNow } from '@/lib/useNow'
import { useCatalogStore } from '@/stores/catalog'
import { useTreeStore } from '@/stores/tree'

const props = defineProps<{ device: TreeNode | undefined }>()
const catalog = useCatalogStore()
const tree = useTreeStore()
const now = useNow()

const sensors = computed(() =>
  (props.device?.children ?? []).filter((c): c is SensorNode => c.kind === 'sensor'),
)

function valuesOf(s: SensorNode) {
  return valueParts(
    s.data.status,
    catalog.kindByName.get(s.data.kind),
    catalog.channelNames.get(s.data.id),
  )
}

function by(s: SensorNode): string | null {
  if (!s.data.status?.suppressed || !tree.built) return null
  return suppressors(tree.built, s)[0]?.name ?? null
}
</script>

<template>
  <section class="bg-card border-border rounded-lg border" data-testid="device-sensors">
    <header class="border-border border-b px-4 py-2.5"><h2 class="font-label">Sensors</h2></header>
    <p v-if="sensors.length === 0" class="text-muted-foreground px-4 py-6 text-center">
      This device has no sensors yet. Use the menu above to add one.
    </p>
    <div v-else class="overflow-x-auto">
      <table class="w-full min-w-[44rem] text-left">
        <thead>
          <tr class="text-muted-foreground border-border border-b">
            <th class="font-label px-4 py-2 font-normal">Sensor</th>
            <th class="font-label px-2 py-2 font-normal">Status</th>
            <th class="font-label px-2 py-2 font-normal">Current values</th>
            <th class="font-label px-2 py-2 text-right font-normal">Polled</th>
          </tr>
        </thead>
        <tbody class="divide-border divide-y">
          <tr v-for="s in sensors" :key="s.id" class="hover:bg-accent/40" data-testid="sensor-row">
            <td class="px-4 py-2 align-top">
              <RouterLink
                :to="{ name: 'sensor', params: { id: s.id } }"
                class="font-medium hover:underline"
                >{{ s.name }}</RouterLink
              >
              <span class="text-muted-foreground block font-mono text-[0.8rem]">{{
                s.data.kind
              }}</span>
            </td>
            <td class="px-2 py-2 align-top">
              <div class="flex flex-col gap-0.5">
                <LevelBadge
                  :level="healthLevel(s.data.status)"
                  :anomaly="anomalyMark(s.data.status)"
                  :label="s.data.status?.health ? undefined : 'No reading'"
                />
                <LevelBadge
                  v-if="freshnessView(s.data.status)"
                  :level="freshnessView(s.data.status)!.level"
                  :label="`${freshnessView(s.data.status)!.label}${freshnessView(s.data.status)!.detail ? `: ${freshnessView(s.data.status)!.detail}` : ''}`"
                />
                <HandlingChips
                  :flags="handlingOf(s.data.status, s.effectivelyPaused)"
                  :suppressed-by="by(s)"
                  :maintenance="s.data.status?.maintenance"
                  :outside-schedule="s.data.status?.outside_schedule"
                />
              </div>
            </td>
            <td class="px-2 py-2 align-top">
              <p v-if="valuesOf(s).length === 0" class="text-muted-foreground">No value yet</p>
              <ul
                v-else
                class="flex flex-col font-mono text-[0.9rem]"
                :class="freshnessView(s.data.status) ? 'text-muted-foreground' : ''"
              >
                <li v-for="p in valuesOf(s)" :key="p.key">
                  <span class="text-muted-foreground">{{ p.name }}</span> {{ p.text }}
                </li>
              </ul>
              <p
                v-if="freshnessView(s.data.status) && s.data.status?.last_good_at"
                class="text-muted-foreground text-[0.82rem]"
              >
                last good value {{ ageOf(s.data.status.last_good_at, now) }} ago
              </p>
            </td>
            <td
              class="text-muted-foreground px-2 py-2 text-right align-top font-mono text-[0.88rem]"
            >
              {{ ageOf(s.data.status?.last_poll_at, now) ?? 'never' }}
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>
