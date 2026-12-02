<script setup lang="ts">
import { computed, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import {
  FolderPlus,
  ListChecks,
  ListTree,
  ListX,
  Search,
  Server,
  SunMedium,
  TriangleAlert,
} from '@lucide/vue'
import AppButton from '@/components/ui/AppButton.vue'
import StateBlock from '@/components/ui/StateBlock.vue'
import LevelBadge from '@/components/status/LevelBadge.vue'
import SunburstView from '@/components/sunburst/SunburstView.vue'
import TreeList from '@/components/tree/TreeList.vue'
import type { Level } from '@/lib/status'
import { filterActive } from '@/lib/treeModel'
import { parseView, type TreeViewMode } from '@/lib/treeViewState'
import { useCrumbs } from '@/stores/layout'
import { useDialogsStore } from '@/stores/dialogs'
import { useTreeStore } from '@/stores/tree'
import { useTreeViewStore } from '@/stores/treeView'

useCrumbs(() => [{ label: 'Tree' }])

const tree = useTreeStore()
const shared = useTreeViewStore()
const dialogs = useDialogsStore()
const route = useRoute()
const router = useRouter()

// The view and the zoom are in the address, so a copied link opens what was on screen. A view
// from a link is shown but not remembered as this browser's choice.
function fromRoute() {
  const v = parseView(route.query.view)
  if (v) shared.setView(v, false)
  const z = route.query.zoom
  if (typeof z === 'string' && z !== shared.zoomKey) shared.zoomKey = z
}
fromRoute()
watch(() => route.query, fromRoute)

watch(
  () => [shared.view, shared.zoomKey] as const,
  ([view, zoom]) => {
    const query: Record<string, string> = { ...(route.query as Record<string, string>), view }
    if (view === 'sunburst' && zoom) query.zoom = zoom
    else delete query.zoom
    if (query.view !== route.query.view || query.zoom !== route.query.zoom)
      void router.replace({ query })
  },
  { immediate: true },
)

function choose(v: TreeViewMode) {
  shared.setView(v)
}

const LEVEL_ORDER: Level[] = ['down', 'failure', 'warning', 'anomaly', 'unknown', 'up']

const filtering = computed(() => filterActive(shared.filter))

function expandAll() {
  const keys: string[] = []
  for (const n of tree.built?.byKey.values() ?? []) if (n.children.length) keys.push(n.key)
  tree.expand(keys)
}
function collapseAll() {
  const next = new Set<string>()
  for (const r of tree.built?.roots ?? []) next.add(r.key)
  tree.expanded = next
}

const localProbe = computed(() => tree.roots[0])
const canEdit = computed(() => localProbe.value?.data.actions.includes('configure') ?? false)
const switchClass = (on: boolean) =>
  [
    'inline-flex h-7 items-center gap-1.5 px-2.5',
    on ? 'bg-accent text-foreground font-medium' : 'text-muted-foreground hover:text-foreground',
  ].join(' ')
</script>

<template>
  <div class="flex h-full flex-col">
    <div class="border-border flex flex-wrap items-center gap-2 border-b px-4 py-2">
      <div
        class="border-input inline-flex overflow-hidden rounded-md border"
        role="group"
        aria-label="View"
        data-testid="view-switch"
      >
        <button
          :class="switchClass(shared.view === 'sunburst')"
          :aria-pressed="shared.view === 'sunburst'"
          data-testid="view-sunburst"
          @click="choose('sunburst')"
        >
          <SunMedium class="size-3.5" aria-hidden="true" /> Sunburst
        </button>
        <button
          class="border-input border-l"
          :class="switchClass(shared.view === 'list')"
          :aria-pressed="shared.view === 'list'"
          data-testid="view-list"
          @click="choose('list')"
        >
          <ListTree class="size-3.5" aria-hidden="true" /> List
        </button>
      </div>
      <div class="relative w-64 max-w-full">
        <Search
          class="text-muted-foreground pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2"
          aria-hidden="true"
        />
        <input
          v-model="shared.text"
          type="search"
          class="border-input bg-background h-7.5 w-full rounded-md border pr-2 pl-7"
          placeholder="Filter by name or address"
          aria-label="Filter the tree by name or address"
          data-testid="tree-filter"
        />
      </div>
      <!-- The sunburst counts each state in its legend, so the chips would say it twice. -->
      <div
        v-if="shared.view === 'list'"
        class="flex flex-wrap items-center gap-1"
        role="group"
        aria-label="Filter by status"
      >
        <button
          v-for="l in LEVEL_ORDER"
          :key="l"
          class="border-input hover:bg-accent inline-flex h-7 items-center gap-1.5 rounded-md border px-2"
          :class="shared.levels.has(l) ? 'bg-accent border-primary' : ''"
          :aria-pressed="shared.levels.has(l)"
          :data-testid="`filter-${l}`"
          @click="shared.toggleLevel(l)"
        >
          <LevelBadge :level="l" />
          <span class="text-muted-foreground font-mono text-[0.85rem]">{{ tree.totals[l] }}</span>
        </button>
        <button
          class="border-input hover:bg-accent inline-flex h-7 items-center gap-1.5 rounded-md border px-2"
          :class="shared.onlyPaused ? 'bg-accent border-primary' : ''"
          :aria-pressed="shared.onlyPaused"
          data-testid="filter-paused"
          @click="shared.onlyPaused = !shared.onlyPaused"
        >
          Paused
          <span class="text-muted-foreground font-mono text-[0.85rem]">{{
            tree.totals.paused
          }}</span>
        </button>
      </div>
      <button
        v-if="shared.view === 'sunburst'"
        class="border-input hover:bg-accent inline-flex h-7 items-center gap-1.5 rounded-md border px-2"
        :class="shared.problemsOnly ? 'bg-accent border-primary' : ''"
        :aria-pressed="shared.problemsOnly"
        title="Shrink healthy branches so the problems get the room"
        data-testid="problems-only"
        @click="shared.problemsOnly = !shared.problemsOnly"
      >
        <TriangleAlert class="size-3.5" aria-hidden="true" /> Problems only
      </button>
      <AppButton v-if="filtering" size="sm" variant="ghost" @click="shared.clearFilters()"
        >Clear filters</AppButton
      >
      <div class="ml-auto flex items-center gap-1">
        <template v-if="shared.view === 'list'">
          <AppButton
            size="sm"
            variant="ghost"
            aria-label="Expand all"
            title="Expand all"
            @click="expandAll"
          >
            <ListChecks class="size-4" aria-hidden="true" />
          </AppButton>
          <AppButton
            size="sm"
            variant="ghost"
            aria-label="Collapse all"
            title="Collapse all"
            @click="collapseAll"
          >
            <ListX class="size-4" aria-hidden="true" />
          </AppButton>
        </template>
        <AppButton
          v-if="canEdit && localProbe"
          size="sm"
          variant="secondary"
          @click="
            dialogs.open({ type: 'create_group', parent: { type: 'probe', id: localProbe.id } })
          "
        >
          <FolderPlus class="size-3.5" aria-hidden="true" /> Add group
        </AppButton>
        <AppButton
          v-if="canEdit && localProbe"
          size="sm"
          variant="primary"
          data-testid="add-device"
          @click="
            dialogs.open({ type: 'create_device', parent: { type: 'probe', id: localProbe.id } })
          "
        >
          <Server class="size-3.5" aria-hidden="true" /> Add device
        </AppButton>
      </div>
    </div>

    <StateBlock v-if="tree.loading && !tree.built" state="loading" title="Loading the tree" />
    <StateBlock
      v-else-if="tree.error && !tree.built"
      state="error"
      title="The tree could not be loaded"
      :message="tree.error.message"
      @retry="tree.fetch()"
    />

    <template v-else-if="tree.built">
      <div
        v-if="tree.isEmpty"
        class="mx-auto mt-16 flex max-w-lg flex-col items-center gap-3 px-6 text-center"
        data-testid="tree-empty"
      >
        <h2 class="text-[1.15rem] font-semibold">Nothing is being monitored yet</h2>
        <p class="text-muted-foreground">
          The fastest way to a first alert is Discovery: give it an address range and a read-only
          credential, and it finds devices and attaches sensors with sensible limits. Then send a
          test notification to make sure the page reaches you.
        </p>
        <div class="flex gap-2">
          <RouterLink
            to="/discovery"
            class="bg-primary text-primary-foreground rounded-md px-3 py-1.5 font-medium"
          >
            Start a discovery
          </RouterLink>
          <AppButton
            v-if="canEdit && localProbe"
            @click="
              dialogs.open({ type: 'create_device', parent: { type: 'probe', id: localProbe.id } })
            "
          >
            Add a device by hand
          </AppButton>
        </div>
      </div>

      <SunburstView v-else-if="shared.view === 'sunburst'" />
      <TreeList v-else />
    </template>
  </div>
</template>
