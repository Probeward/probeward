<script setup lang="ts">
import { computed, shallowRef, watch } from 'vue'
import { RouterLink } from 'vue-router'
import { ChevronRight } from '@lucide/vue'
import NodeMenu from '@/components/tree/NodeMenu.vue'
import type { ActionId } from '@/lib/nodeActions'
import type { Arc } from '@/lib/sunburst/layout'
import { arcStateOf } from '@/lib/sunburst/layout'
import {
  KIND_LABEL,
  needsAttention,
  pathOf,
  STATE_PRESENT,
  subtreeFacts,
} from '@/lib/sunburst/present'
import { suppressors } from '@/lib/treeModel'
import { pathKeys } from '@/lib/treeViewState'
import { subjectOf, targetOf, useNodeActions } from '@/lib/useNodeActions'
import { useNow } from '@/lib/useNow'
import { useCatalogStore } from '@/stores/catalog'
import { useTreeStore } from '@/stores/tree'
import { useTreeViewStore } from '@/stores/treeView'
import NodeFacts from './NodeFacts.vue'
import StateLegend from './StateLegend.vue'
import SunburstChart from './SunburstChart.vue'

// The sunburst page body: breadcrumb, chart and a side panel with the selection's details and
// the legend. On a narrow screen the panel goes below the chart.
const tree = useTreeStore()
const shared = useTreeViewStore()
const catalog = useCatalogStore()
const actions = useNodeActions()
const now = useNow()

const fold = shallowRef<Arc | null>(null)
watch(
  () => shared.rootKey,
  () => (fold.value = null),
)

const crumbs = computed(() => {
  const built = tree.built
  const z = shared.rootKey
  if (!built || !z) return []
  return pathKeys(built, z).map((k) => built.byKey.get(k)!)
})

const selected = computed(() => {
  const built = tree.built
  const k = shared.selectedKey
  return built && k ? (built.byKey.get(k) ?? null) : null
})
const selectedPath = computed(() =>
  selected.value && tree.built ? pathOf(tree.built.byKey, selected.value) : [],
)
const suppressedBy = computed(() => {
  const n = selected.value
  if (!n || n.kind !== 'sensor' || !n.data.status?.suppressed || !tree.built) return null
  return suppressors(tree.built, n)[0]?.name ?? null
})

const zoomNode = computed(() => {
  const built = tree.built
  return built && shared.rootKey ? (built.byKey.get(shared.rootKey) ?? null) : null
})
const legendCounts = computed(() => {
  void tree.built
  return zoomNode.value ? zoomNode.value.counts : tree.totals
})
const legendFacts = computed(() => {
  const built = tree.built
  if (!built) return { maintenance: 0, outsideSchedule: 0 }
  const nodes = zoomNode.value ? [zoomNode.value] : built.roots
  let maintenance = 0
  let outsideSchedule = 0
  for (const n of nodes) {
    const f = subtreeFacts(n)
    maintenance += f.maintenance
    outsideSchedule += f.outsideSchedule
  }
  return { maintenance, outsideSchedule }
})

// The problems that need attention below the zoom root, as a list beside the picture.
const attention = computed(() => {
  const built = tree.built
  if (!built) return { sensors: [], total: 0 }
  return needsAttention(zoomNode.value ? [zoomNode.value] : built.roots)
})
const deviceName = (n: { parentKey: string | null }) =>
  (n.parentKey && tree.node(n.parentKey)?.name) || ''

/** Shows a sensor among its neighbours: zoomed to the group its device is in, and selected. */
function show(key: string) {
  const n = tree.node(key)
  const device = n?.parentKey ? tree.node(n.parentKey) : null
  if (!n || !device) return
  shared.zoomTo(device.parentKey)
  shared.select(key)
}

const FOLD_LIST = 200
const foldMembers = computed(() => fold.value?.folded?.members.slice(0, FOLD_LIST) ?? [])

function pick(key: string) {
  const n = tree.node(key)
  if (!n) return
  shared.select(key)
  if (n.kind !== 'sensor' && n.children.length > 0) shared.zoomTo(key)
  fold.value = null
}

function onAction(action: ActionId) {
  if (selected.value) void actions.run(action, targetOf(selected.value))
}
</script>

<template>
  <div
    class="flex min-h-0 flex-1 flex-col overflow-y-auto md:flex-row md:overflow-hidden"
    data-testid="sunburst-view"
  >
    <div class="flex min-w-0 shrink-0 flex-col md:min-h-0 md:flex-1 md:shrink">
      <nav
        class="text-muted-foreground flex min-h-8 flex-wrap items-center gap-0.5 px-4 pt-2 text-[0.9rem]"
        aria-label="Zoom path"
        data-testid="sunburst-crumbs"
      >
        <button
          class="hover:text-foreground rounded px-1"
          :class="crumbs.length === 0 ? 'text-foreground font-medium' : ''"
          :aria-current="crumbs.length === 0 ? 'location' : undefined"
          @click="shared.zoomTo(null)"
        >
          All probes
        </button>
        <template v-for="(c, i) in crumbs" :key="c.key">
          <ChevronRight class="size-3.5 shrink-0" aria-hidden="true" />
          <button
            class="hover:text-foreground max-w-[14rem] truncate rounded px-1"
            :class="i === crumbs.length - 1 ? 'text-foreground font-medium' : ''"
            :aria-current="i === crumbs.length - 1 ? 'location' : undefined"
            :title="`${KIND_LABEL[c.kind]} ${c.name}`"
            @click="shared.zoomTo(c.key)"
          >
            {{ c.name }}
          </button>
        </template>
      </nav>
      <div class="aspect-square w-full md:aspect-auto md:min-h-0 md:flex-1">
        <SunburstChart @fold="fold = $event" />
      </div>
    </div>

    <aside
      class="border-border flex w-full shrink-0 flex-col gap-4 overflow-y-auto border-t p-4 md:w-80 md:border-t-0 md:border-l"
      aria-label="Details"
      data-testid="sunburst-panel"
    >
      <section v-if="fold && fold.folded" class="flex flex-col gap-2" data-testid="fold-list">
        <div class="font-label">Folded together</div>
        <p class="text-[0.9rem]">
          {{ fold.folded.members.length }} items, all
          {{ STATE_PRESENT[fold.state].label.toLowerCase() }}.
        </p>
        <ul class="flex flex-col">
          <li v-for="m in foldMembers" :key="m.key">
            <button
              class="hover:bg-accent flex w-full items-center gap-2 rounded px-1.5 py-0.5 text-left"
              @click="pick(m.key)"
            >
              <svg class="size-3 shrink-0" viewBox="0 0 12 12" aria-hidden="true">
                <rect width="12" height="12" :fill="`url(#sb-fill-${arcStateOf(m)})`" />
              </svg>
              <span class="truncate">{{ m.name }}</span>
            </button>
          </li>
        </ul>
        <p
          v-if="fold.folded.members.length > FOLD_LIST"
          class="text-muted-foreground text-[0.85rem]"
        >
          and {{ fold.folded.members.length - FOLD_LIST }} more: search for them by name, or use the
          list view.
        </p>
      </section>

      <section v-else-if="selected" class="flex flex-col gap-2" data-testid="selection">
        <NodeFacts
          :node="selected"
          :state="arcStateOf(selected)"
          :path="selectedPath"
          :kinds="catalog.kindByName"
          :channel-names="catalog.channelNames"
          :now="now"
          :suppressed-by="suppressedBy"
          links
        />
        <div class="flex items-center gap-2">
          <RouterLink
            :to="{ name: selected.kind, params: { id: selected.id } }"
            class="bg-secondary border-input hover:bg-accent inline-flex h-6 items-center rounded-md border px-2 text-[0.92rem] font-medium"
            data-testid="open-selected"
          >
            Open {{ KIND_LABEL[selected.kind].toLowerCase() }} page
          </RouterLink>
          <NodeMenu
            mode="button"
            :subject="subjectOf(selected, tree.built)"
            :label="selected.name"
            @select="onAction"
          />
        </div>
      </section>
      <template v-else>
        <p class="text-muted-foreground text-[0.9rem]">
          Point at an arc for its details, click it to select it, or double-click it to drill down.
        </p>
        <section
          v-if="attention.total > 0"
          class="flex flex-col gap-1"
          aria-labelledby="sb-attention"
          data-testid="needs-attention"
        >
          <div id="sb-attention" class="font-label">
            Needs attention <span class="font-mono">{{ attention.total }}</span>
          </div>
          <ul class="flex flex-col">
            <li v-for="s in attention.sensors" :key="s.key">
              <button
                class="hover:bg-accent flex w-full items-center gap-2 rounded px-1.5 py-0.5 text-left text-[0.9rem]"
                :title="`${deviceName(s)} / ${s.name}: ${STATE_PRESENT[arcStateOf(s)].label}`"
                data-testid="attention-item"
                @click="show(s.key)"
              >
                <svg class="size-3 shrink-0 rounded-[2px]" viewBox="0 0 12 12" aria-hidden="true">
                  <rect width="12" height="12" :fill="`url(#sb-fill-${arcStateOf(s)})`" />
                </svg>
                <span class="min-w-0 flex-1 truncate">
                  <span class="text-muted-foreground">{{ deviceName(s) }} /</span> {{ s.name }}
                </span>
                <span class="sr-only">{{ STATE_PRESENT[arcStateOf(s)].label }}</span>
                <span
                  v-if="s.data.status?.acknowledged"
                  class="text-muted-foreground shrink-0 text-[0.82rem]"
                  >acknowledged</span
                >
              </button>
            </li>
          </ul>
          <p
            v-if="attention.total > attention.sensors.length"
            class="text-muted-foreground text-[0.85rem]"
          >
            and {{ attention.total - attention.sensors.length }} more: "Problems only" makes room
            for them.
          </p>
        </section>
      </template>

      <StateLegend
        :counts="legendCounts"
        :maintenance="legendFacts.maintenance"
        :outside-schedule="legendFacts.outsideSchedule"
      />

      <details class="text-muted-foreground text-[0.85rem]">
        <summary class="text-foreground cursor-pointer">Reading the picture</summary>
        <ul class="mt-1 flex list-disc flex-col gap-1 pl-4">
          <li>Rings from the centre: probes, groups, devices, sensors.</li>
          <li>
            An arc's size is the number of sensors below it. Arcs that are not healthy are drawn at
            least a few pixels wide, so sizes are not exactly proportional.
          </li>
          <li>
            A probe, group or device is split along its length by the share of its sensors in each
            state, worst first, so problems are always at the same end. A device's sensors are in
            the same order, so the two line up.
          </li>
          <li>Too many thin arcs are folded into one per state; zoom in to see them.</li>
          <li>A short band outside an arc means more levels lie below it.</li>
          <li>
            Keys: arrows left and right move around a ring, up moves outwards and down inwards,
            Space selects, Enter zooms in or opens, Escape zooms out, the menu key opens the
            actions.
          </li>
        </ul>
      </details>
    </aside>
  </div>
</template>
