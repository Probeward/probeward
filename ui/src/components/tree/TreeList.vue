<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import TreeRow from '@/components/tree/TreeRow.vue'
import type { ActionId } from '@/lib/nodeActions'
import { filterActive, flatten, suppressors, visibleRange, type Row } from '@/lib/treeModel'
import { useNodeActions, type ActionTarget } from '@/lib/useNodeActions'
import { useNow } from '@/lib/useNow'
import { useCatalogStore } from '@/stores/catalog'
import { useMaintenanceStore } from '@/stores/maintenance'
import { useThemeStore } from '@/stores/theme'
import { useTreeStore } from '@/stores/tree'
import { useTreeViewStore } from '@/stores/treeView'

// The list view of the tree: virtualised rows, walked with the keyboard like a file tree.
const tree = useTreeStore()
const shared = useTreeViewStore()
const catalog = useCatalogStore()
const theme = useThemeStore()
const router = useRouter()
const now = useNow()
const actions = useNodeActions()

const filter = computed(() => shared.filter)

const rows = computed<Row[]>(() => {
  // Reading `built` here makes pushed status changes (a triggerRef) redraw the list.
  const built = tree.built
  if (!built) return []
  return flatten(built.roots, tree.expanded, filter.value)
})

// Virtualisation ------------------------------------------------------------------------------
const scroller = ref<HTMLElement | null>(null)
const scrollTop = ref(0)
const viewport = ref(600)
const rowHeight = ref(30)

function measure() {
  const el = scroller.value
  if (el) viewport.value = el.clientHeight
  const rem = parseFloat(getComputedStyle(document.documentElement).fontSize) || 13.5
  rowHeight.value = rem * (theme.density === 'compact' ? 1.75 : 2.25)
}

let resizeObserver: ResizeObserver | null = null
watch(scroller, (el) => {
  resizeObserver?.disconnect()
  if (!el) return
  measure()
  if (typeof ResizeObserver !== 'undefined') {
    resizeObserver = new ResizeObserver(measure)
    resizeObserver.observe(el)
  }
  revealSelection()
})
onMounted(measure)
onBeforeUnmount(() => resizeObserver?.disconnect())
watch(
  () => theme.density,
  () => void nextTick(measure),
)

const range = computed(() =>
  visibleRange(scrollTop.value, viewport.value, rowHeight.value, rows.value.length),
)
const visible = computed(() => rows.value.slice(range.value.start, range.value.end))

function onScroll() {
  scrollTop.value = scroller.value?.scrollTop ?? 0
}

// Focus and keyboard ----------------------------------------------------------------------------
// The focused row is the shared selection, so the sunburst opens on it after a switch.
const focusIndex = computed(() => {
  const i = rows.value.findIndex((r) => r.key === shared.selectedKey)
  return i >= 0 ? i : 0
})
const tabbableKey = computed(() => rows.value[focusIndex.value]?.key ?? null)

function scrollToIndex(i: number) {
  const el = scroller.value
  if (!el) return
  const top = i * rowHeight.value
  if (top < el.scrollTop) el.scrollTop = top
  else if (top + rowHeight.value > el.scrollTop + el.clientHeight)
    el.scrollTop = top + rowHeight.value - el.clientHeight
  scrollTop.value = el.scrollTop
}

/** Brings the selection carried over from the sunburst into view, without taking focus. */
function revealSelection() {
  const i = rows.value.findIndex((r) => r.key === shared.selectedKey)
  if (i >= 0) scrollToIndex(i)
}

async function focusIndexAt(i: number) {
  const row = rows.value[i]
  const el = scroller.value
  if (!row || !el) return
  shared.select(row.key)
  scrollToIndex(i)
  await nextTick()
  el.querySelector<HTMLElement>(`[data-key="${CSS.escape(row.key)}"]`)?.focus({
    preventScroll: true,
  })
}

function onKeydown(e: KeyboardEvent) {
  if ((e.target as HTMLElement).closest('input, select, textarea')) return
  const i = focusIndex.value
  const row = rows.value[i]
  if (!row) return
  switch (e.key) {
    case 'ArrowDown':
      e.preventDefault()
      void focusIndexAt(Math.min(rows.value.length - 1, i + 1))
      break
    case 'ArrowUp':
      e.preventDefault()
      void focusIndexAt(Math.max(0, i - 1))
      break
    case 'Home':
      e.preventDefault()
      void focusIndexAt(0)
      break
    case 'End':
      e.preventDefault()
      void focusIndexAt(rows.value.length - 1)
      break
    case 'ArrowRight':
      e.preventDefault()
      if (row.hasChildren && !row.expanded) tree.toggle(row.key)
      else if (row.expanded) void focusIndexAt(Math.min(rows.value.length - 1, i + 1))
      break
    case 'ArrowLeft':
      e.preventDefault()
      if (row.expanded && !filterActive(filter.value)) tree.toggle(row.key)
      else if (row.node.parentKey) {
        const p = rows.value.findIndex((r) => r.key === row.node.parentKey)
        if (p >= 0) void focusIndexAt(p)
      }
      break
    case 'Enter':
      e.preventDefault()
      void router.push({ name: row.node.kind, params: { id: row.node.id } })
      break
  }
}

function onAction(action: ActionId, target: ActionTarget) {
  void actions.run(action, target)
}

function suppressedByName(row: Row): string | null {
  const n = row.node
  if (n.kind !== 'sensor' || !n.data.status?.suppressed || !tree.built) return null
  return suppressors(tree.built, n)[0]?.name ?? null
}

const kinds = computed(() => catalog.kindByName)

const maintenance = useMaintenanceStore()
function windowOn(row: Row): { name: string; until: string } | null {
  if (row.node.kind === 'sensor') return null
  const w = maintenance.activeOn(row.node.kind, row.node.id)
  return w?.current ? { name: w.name, until: w.current.end } : null
}
</script>

<template>
  <div
    class="text-muted-foreground border-border flex items-center gap-2 border-b px-3 py-1 text-[0.82rem]"
    aria-hidden="true"
  >
    <div class="font-label flex-1 pl-7">Name</div>
    <div class="font-label w-[22rem] shrink-0">Health · freshness · handling</div>
    <div class="font-label w-[12rem] shrink-0">Last value</div>
    <div class="font-label w-12 shrink-0 text-right">Polled</div>
    <div class="w-6 shrink-0" />
  </div>
  <div
    ref="scroller"
    class="min-h-0 flex-1 overflow-auto"
    role="tree"
    aria-label="Monitoring tree"
    :aria-rowcount="rows.length"
    data-testid="tree"
    @scroll.passive="onScroll"
    @keydown="onKeydown"
  >
    <div v-if="rows.length === 0" class="text-muted-foreground p-8 text-center" role="status">
      Nothing matches the filter.
      <button class="text-foreground underline underline-offset-2" @click="shared.clearFilters()">
        Clear it
      </button>
    </div>
    <div
      v-else
      class="relative"
      :style="{ height: `${rows.length * rowHeight}px`, minWidth: '56rem' }"
    >
      <div class="absolute inset-x-0" :style="{ top: `${range.start * rowHeight}px` }">
        <TreeRow
          v-for="r in visible"
          :key="r.key"
          :row="r"
          :kinds="kinds"
          :channel-names="catalog.channelNames"
          :now="now"
          :focused="r.key === tabbableKey"
          :selected="r.key === shared.selectedKey"
          :suppressed-by="suppressedByName(r)"
          :maintenance="windowOn(r)"
          @toggle="tree.toggle"
          @action="onAction"
          @focus="shared.select($event)"
        />
      </div>
    </div>
  </div>
</template>
