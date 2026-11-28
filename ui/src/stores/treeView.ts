import { defineStore } from 'pinia'
import { computed, ref } from 'vue'
import type { Level } from '@/lib/status'
import type { TreeFilter } from '@/lib/treeModel'
import { MAX_RINGS } from '@/lib/sunburst/layout'
import {
  canZoomOut as canZoomOutOf,
  displayRoot,
  expandedForZoom,
  initialView,
  rememberView,
  zoomForSelection,
  zoomTarget,
  type TreeViewMode,
} from '@/lib/treeViewState'
import { useTreeStore } from './tree'

/**
 * The state both views of the tree share, so switching between them keeps the selection,
 * the filters and the branch you were looking at.
 */
export const useTreeViewStore = defineStore('treeView', () => {
  const tree = useTreeStore()
  const view = ref<TreeViewMode>(initialView(undefined))
  const text = ref('')
  const levels = ref<Set<Level>>(new Set())
  const onlyPaused = ref(false)
  const problemsOnly = ref(false)
  /** The node last focused or clicked in either view. */
  const selectedKey = ref<string | null>(null)
  /** The sunburst's zoom root; null is the whole tree. */
  const zoomKey = ref<string | null>(null)

  /** What the sunburst is drawn round: the zoom, or the only probe when there is one. */
  const rootKey = computed(() => (tree.built ? displayRoot(tree.built, zoomKey.value) : null))
  const canZoomOut = computed(() =>
    tree.built ? canZoomOutOf(tree.built, zoomKey.value) : zoomKey.value !== null,
  )

  const filter = computed<TreeFilter>(() => ({
    text: text.value,
    levels: levels.value,
    onlyPaused: onlyPaused.value,
  }))

  /** Shows a view. `remember` is false when the view comes from a link rather than a choice. */
  function setView(next: TreeViewMode, remember = true) {
    if (remember) rememberView(next)
    if (next === view.value) return
    const built = tree.built
    if (built) {
      if (next === 'sunburst') {
        const z = zoomForSelection(built, selectedKey.value, rootKey.value, MAX_RINGS)
        zoomKey.value = z === displayRoot(built, null) ? null : z
      } else {
        // The list opens on the branch the sunburst was showing, and on the selection.
        const keys = expandedForZoom(built, zoomKey.value)
        const parent = selectedKey.value ? built.byKey.get(selectedKey.value)?.parentKey : null
        if (parent) keys.push(...expandedForZoom(built, parent))
        tree.expand(keys)
      }
    }
    view.value = next
  }

  function zoomTo(key: string | null) {
    const built = tree.built
    let target = built ? zoomTarget(built, key) : key
    if (built && target === displayRoot(built, null)) target = null
    zoomKey.value = target
    if (built && target) tree.expand(expandedForZoom(built, target))
  }

  /** One level up; returns the key that was the zoom root. */
  function zoomOut(): string | null {
    if (!canZoomOut.value) return null
    const was = rootKey.value ?? zoomKey.value
    if (!was) return null
    const parent = tree.node(was)?.parentKey ?? null
    // Zooming out onto the only probe is the same picture as the whole tree; say so in the address.
    zoomKey.value = tree.built && parent === displayRoot(tree.built, null) ? null : parent
    return was
  }

  function select(key: string | null) {
    selectedKey.value = key
  }

  function toggleLevel(l: Level) {
    const next = new Set(levels.value)
    if (next.has(l)) next.delete(l)
    else next.add(l)
    levels.value = next
  }

  function clearFilters() {
    text.value = ''
    levels.value = new Set()
    onlyPaused.value = false
  }

  return {
    view,
    text,
    levels,
    onlyPaused,
    problemsOnly,
    selectedKey,
    zoomKey,
    rootKey,
    canZoomOut,
    filter,
    setView,
    zoomTo,
    zoomOut,
    select,
    toggleLevel,
    clearFilters,
  }
})
