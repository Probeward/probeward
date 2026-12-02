<script setup lang="ts">
import { computed } from 'vue'
import { RouterLink, useRouter } from 'vue-router'
import { ChevronDown, ChevronRight, Folder, Gauge, Radar, Server } from '@lucide/vue'
import type { SensorKindInfo } from '@/api/types'
import LevelBadge from '@/components/status/LevelBadge.vue'
import Glyph from '@/components/status/Glyph.vue'
import HandlingChips from '@/components/status/HandlingChips.vue'
import type { ChannelNameIndex } from '@/lib/channelNames'
import { ageOf } from '@/lib/format'
import type { ActionId } from '@/lib/nodeActions'
import { freshnessView, healthLevel, valueSummary } from '@/lib/sensorView'
import { connectionView } from '@/lib/probes'
import { anomalyMark, handlingOf, LEVEL_PRESENT, worstLevel, type HandlingKey } from '@/lib/status'
import type { Row } from '@/lib/treeModel'
import { subjectOf, targetOf, type ActionTarget } from '@/lib/useNodeActions'
import NodeMenu from './NodeMenu.vue'
import { useTreeStore } from '@/stores/tree'

const props = defineProps<{
  row: Row
  kinds: Map<string, SensorKindInfo>
  /** Names and units of channels the kinds' templates do not describe, by sensor id. */
  channelNames?: ChannelNameIndex
  now: number
  focused: boolean
  selected?: boolean
  /** What a suppressed sensor is waiting on, by name. */
  suppressedBy?: string | null
  /** A maintenance window attached to this container node and in force now. */
  maintenance?: { name: string; until: string } | null
}>()
const emit = defineEmits<{
  toggle: [key: string]
  action: [action: ActionId, target: ActionTarget]
  focus: [key: string]
}>()

const node = computed(() => props.row.node)
const router = useRouter()

/** Drills down: a branch opens or closes; anything with nothing below it opens its page. */
function drill() {
  if (props.row.hasChildren) emit('toggle', props.row.key)
  else void router.push({ name: node.value.kind, params: { id: node.value.id } })
}
const status = computed(() => (node.value.kind === 'sensor' ? node.value.data.status : null))

const tree = useTreeStore()
const subject = computed(() => subjectOf(node.value, tree.built))
const target = computed<ActionTarget>(() => targetOf(node.value))

const connection = computed(() =>
  node.value.kind === 'probe' ? connectionView(node.value.data.connection) : null,
)

const fresh = computed(() => freshnessView(status.value))
const handling = computed(() => {
  if (node.value.kind === 'sensor') return handlingOf(status.value, node.value.effectivelyPaused)
  const out: HandlingKey[] = []
  if (props.maintenance) out.push('maintenance')
  if (node.value.paused) out.push('paused')
  return out
})
const values = computed(() =>
  node.value.kind === 'sensor'
    ? valueSummary(
        status.value,
        props.kinds.get(node.value.data.kind),
        2,
        props.channelNames?.get(node.value.data.id),
      )
    : '',
)
const polled = computed(() => ageOf(status.value?.last_poll_at, props.now))
const goodAge = computed(() => ageOf(status.value?.last_good_at, props.now))
const worst = computed(() => worstLevel(node.value.counts))

const counts = computed(() => {
  const c = node.value.counts
  return (['down', 'failure', 'warning', 'anomaly', 'unknown', 'up'] as const)
    .filter((l) => c[l] > 0)
    .map((l) => ({ level: l, n: c[l], label: LEVEL_PRESENT[l].label }))
})

const containerIcon = computed(() => {
  switch (node.value.kind) {
    case 'probe':
      return Radar
    case 'group':
      return Folder
    case 'device':
      return Server
    default:
      return Gauge
  }
})
</script>

<template>
  <NodeMenu
    mode="context"
    :subject="subject"
    :label="node.name"
    @select="(a) => emit('action', a, target)"
  >
    <div
      role="treeitem"
      :aria-level="row.depth + 1"
      :aria-expanded="row.hasChildren ? row.expanded : undefined"
      :aria-label="node.name"
      :aria-selected="selected"
      :tabindex="focused ? 0 : -1"
      :data-key="row.key"
      :data-testid="`row-${node.kind}`"
      class="focus-visible:bg-accent group flex h-[var(--row-height)] cursor-pointer items-center gap-2 border-b border-transparent px-3 outline-offset-[-2px] select-none"
      :class="[
        selected ? 'bg-accent' : 'hover:bg-accent/60',
        { 'opacity-80': node.effectivelyPaused },
      ]"
      @focus="emit('focus', row.key)"
      @click="emit('focus', row.key)"
      @dblclick="drill"
    >
      <!-- Name -->
      <div
        class="flex min-w-0 flex-1 items-center gap-1.5"
        :style="{ paddingLeft: `${row.depth * 1.1}rem` }"
      >
        <button
          v-if="row.hasChildren"
          class="text-muted-foreground hover:text-foreground -ml-1 inline-flex size-5 shrink-0 items-center justify-center rounded"
          :aria-label="row.expanded ? `Collapse ${node.name}` : `Expand ${node.name}`"
          tabindex="-1"
          data-testid="expand"
          @click.stop="emit('toggle', row.key)"
          @dblclick.stop
        >
          <ChevronDown v-if="row.expanded" class="size-3.5" aria-hidden="true" />
          <ChevronRight v-else class="size-3.5" aria-hidden="true" />
        </button>
        <span v-else class="inline-block size-5 shrink-0" />
        <component
          :is="containerIcon"
          class="text-muted-foreground size-3.5 shrink-0"
          aria-hidden="true"
        />
        <!-- A link, so that a modified or middle click still opens the page in a new tab; a
             plain click selects the row like a click anywhere else on it. -->
        <RouterLink v-slot="{ href }" :to="{ name: node.kind, params: { id: node.id } }" custom>
          <a
            :href="href"
            class="truncate"
            :class="node.kind === 'sensor' ? '' : 'font-medium'"
            tabindex="-1"
            :title="node.name"
            @click.exact.prevent
          >
            {{ node.name }}
          </a>
        </RouterLink>
        <LevelBadge
          v-if="connection"
          :level="connection.level"
          :label="connection.label"
          class="shrink-0 text-[0.82rem]"
          data-testid="probe-connection"
        />
        <template v-if="node.kind === 'device'">
          <span class="text-muted-foreground shrink-0 font-mono text-[0.88rem]">{{
            node.data.address
          }}</span>
          <span
            v-if="node.data.protocol"
            class="border-border text-muted-foreground shrink-0 rounded border px-1 font-mono text-[0.78rem] uppercase"
            :title="`Polled over ${node.data.protocol}`"
            data-testid="protocol-badge"
          >
            {{ node.data.protocol }}
          </span>
          <span
            v-if="node.data.protocol === 'icmp'"
            class="text-muted-foreground shrink-0 text-[0.85rem]"
            title="Discovery matched on ICMP only: the device answers ping but no richer check was found"
            data-testid="reachability-only"
          >
            reachability only
          </span>
        </template>
        <span
          v-if="node.kind === 'sensor'"
          class="text-muted-foreground hidden shrink-0 font-mono text-[0.82rem] xl:inline"
        >
          {{ node.data.kind }}
        </span>
      </div>

      <!-- Status: three aspects, kept apart -->
      <div class="flex w-[22rem] shrink-0 items-center gap-2.5 overflow-hidden">
        <template v-if="node.kind === 'sensor'">
          <LevelBadge
            :level="healthLevel(status)"
            :anomaly="anomalyMark(status)"
            :label="status?.health ? undefined : 'No reading'"
          />
          <LevelBadge
            v-if="fresh"
            :level="fresh.level"
            :label="fresh.detail ? `${fresh.label}: ${fresh.detail}` : fresh.label"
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
            :title="`${c.n} ${c.label}`"
          >
            <Glyph
              :name="LEVEL_PRESENT[c.level].glyph"
              :colour="LEVEL_PRESENT[c.level].colour"
              class="!size-3"
            />{{ c.n }}<span class="sr-only"> {{ c.label }}</span>
          </span>
          <HandlingChips :flags="handling" :maintenance="maintenance" />
        </template>
      </div>

      <!-- Last value -->
      <div
        class="w-[12rem] shrink-0 truncate font-mono text-[0.9rem]"
        :class="fresh ? 'text-muted-foreground' : ''"
        :title="values"
      >
        <template v-if="node.kind === 'sensor'">
          {{ values }}
          <span v-if="fresh && goodAge" class="text-muted-foreground text-[0.8rem]">
            ({{ goodAge }} old)</span
          >
        </template>
      </div>

      <!-- Age of the last poll -->
      <div
        class="text-muted-foreground w-12 shrink-0 text-right font-mono text-[0.88rem]"
        :title="node.kind === 'sensor' ? 'Time since the last poll' : undefined"
      >
        {{ polled ?? '' }}
      </div>

      <div class="w-6 shrink-0" @dblclick.stop>
        <NodeMenu
          mode="button"
          :subject="subject"
          :label="node.name"
          @select="(a) => emit('action', a, target)"
        />
      </div>
    </div>
  </NodeMenu>
</template>
