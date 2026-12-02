<script setup lang="ts">
import { computed } from 'vue'
import { RouterLink } from 'vue-router'
import type { SensorKindInfo } from '@/api/types'
import Glyph from '@/components/status/Glyph.vue'
import HandlingChips from '@/components/status/HandlingChips.vue'
import LevelBadge from '@/components/status/LevelBadge.vue'
import type { ChannelNameIndex } from '@/lib/channelNames'
import { ageOf } from '@/lib/format'
import { freshnessView, healthLevel, valueSummary } from '@/lib/sensorView'
import { anomalyMark, handlingOf, LEVEL_PRESENT, worstLevel, type HandlingKey } from '@/lib/status'
import type { TreeNode } from '@/lib/treeModel'
import type { ArcState } from '@/lib/sunburst/layout'
import { KIND_LABEL, STATE_PRESENT, subtreeFacts } from '@/lib/sunburst/present'

// The facts about one node the tree row shows, laid out as a card: for the hover card and the
// side panel of the sunburst.
const props = defineProps<{
  node: TreeNode
  state: ArcState
  path: string[]
  kinds: Map<string, SensorKindInfo>
  channelNames?: ChannelNameIndex
  now: number
  suppressedBy?: string | null
  /** Links are left out of the hover card, which cannot be clicked. */
  links?: boolean
}>()

const status = computed(() => (props.node.kind === 'sensor' ? props.node.data.status : null))
const fresh = computed(() => freshnessView(status.value))
const handling = computed<HandlingKey[]>(() => {
  if (props.node.kind === 'sensor') return handlingOf(status.value, props.node.effectivelyPaused)
  return props.node.paused ? ['paused'] : []
})
const values = computed(() =>
  props.node.kind === 'sensor'
    ? valueSummary(
        status.value,
        props.kinds.get(props.node.data.kind),
        3,
        props.channelNames?.get(props.node.data.id),
      )
    : '',
)
const facts = computed(() => subtreeFacts(props.node))
const changed = computed(() => ageOf(facts.value.lastUpdate, props.now))
const worst = computed(() => worstLevel(props.node.counts))
const counts = computed(() => {
  const c = props.node.counts
  return (['down', 'failure', 'warning', 'anomaly', 'unknown', 'up'] as const)
    .filter((l) => c[l] > 0)
    .map((l) => ({ level: l, n: c[l], label: LEVEL_PRESENT[l].label }))
})
const reason = computed(() => {
  const s = status.value
  if (!s) return null
  return s.message ?? s.freshness_reason ?? null
})
</script>

<template>
  <div class="flex min-w-0 flex-col gap-1.5" data-testid="node-facts">
    <div class="min-w-0">
      <div class="font-label">{{ KIND_LABEL[node.kind] }}</div>
      <div class="truncate font-semibold" :title="node.name">{{ node.name }}</div>
      <div
        v-if="path.length"
        class="text-muted-foreground truncate font-mono text-[0.82rem]"
        :title="path.join(' / ')"
      >
        {{ path.join(' / ') }}
      </div>
      <div v-if="node.kind === 'device'" class="text-muted-foreground font-mono text-[0.85rem]">
        {{ node.data.address }}
      </div>
    </div>

    <div class="flex flex-wrap items-center gap-x-2.5 gap-y-1">
      <template v-if="node.kind === 'sensor'">
        <LevelBadge
          :level="healthLevel(status)"
          :anomaly="anomalyMark(status)"
          :label="status?.health ? undefined : 'No reading'"
        />
        <LevelBadge
          v-if="fresh"
          :level="fresh.level"
          :label="fresh.label"
          class="min-w-0 [&>span:last-child]:truncate"
        />
        <HandlingChips
          :flags="handling"
          :suppressed-by="suppressedBy"
          :maintenance="status?.maintenance"
          :outside-schedule="status?.outside_schedule"
        />
      </template>
      <template v-else>
        <LevelBadge v-if="worst" :level="worst" />
        <span v-else class="text-muted-foreground">No sensors</span>
        <span
          v-for="c in counts"
          :key="c.level"
          class="inline-flex items-center gap-0.5 font-mono text-[0.85rem]"
          :style="{ color: LEVEL_PRESENT[c.level].colour }"
        >
          <Glyph
            :name="LEVEL_PRESENT[c.level].glyph"
            :colour="LEVEL_PRESENT[c.level].colour"
            class="!size-3"
          />{{ c.n }}<span class="sr-only"> {{ c.label }}</span>
        </span>
        <span
          v-if="state === 'paused'"
          class="font-mono text-[0.85rem]"
          :style="{ color: STATE_PRESENT.paused.colour }"
          >All paused</span
        >
        <HandlingChips v-else :flags="handling" />
      </template>
    </div>

    <p v-if="reason" class="text-muted-foreground line-clamp-2 text-[0.88rem]" :title="reason">
      {{ reason }}
    </p>
    <div v-if="values" class="truncate font-mono text-[0.9rem]" :title="values">{{ values }}</div>

    <div class="text-muted-foreground flex flex-wrap gap-x-3 font-mono text-[0.82rem]">
      <span v-if="node.kind !== 'sensor'">{{ node.counts.total }} sensors</span>
      <span v-if="facts.openIncidents > 0" data-testid="facts-incidents">
        <RouterLink
          v-if="links && status?.open_incident_id"
          :to="{ name: 'alarm', params: { id: status.open_incident_id } }"
          class="text-foreground underline underline-offset-2"
          >Open incident</RouterLink
        >
        <template v-else-if="node.kind === 'sensor'">Open incident</template>
        <template v-else
          >{{ facts.openIncidents }} open
          {{ facts.openIncidents === 1 ? 'incident' : 'incidents' }}</template
        >
      </span>
      <span v-if="changed">Updated {{ changed }} ago</span>
    </div>
  </div>
</template>
