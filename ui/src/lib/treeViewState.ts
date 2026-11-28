/**
 * What the two views of the tree (the sunburst and the list) share: which one is shown, where
 * the sunburst is zoomed, and how that maps onto the list's expanded branches. Pure, apart from
 * the guarded storage helpers.
 */
import { flatten, filterActive, type BuiltTree, type TreeFilter, type TreeNode } from './treeModel'

export type TreeViewMode = 'sunburst' | 'list'

export const VIEW_KEY = 'probeward.treeView'
export const DEFAULT_VIEW: TreeViewMode = 'sunburst'

/** Reads a view from a link or storage. `tree` is what the list was called in earlier links. */
export function parseView(v: unknown): TreeViewMode | null {
  if (v === 'sunburst' || v === 'list') return v
  return v === 'tree' ? 'list' : null
}

export function storedView(): TreeViewMode | null {
  try {
    return parseView(localStorage.getItem(VIEW_KEY))
  } catch {
    return null
  }
}

export function rememberView(v: TreeViewMode): void {
  try {
    localStorage.setItem(VIEW_KEY, v)
  } catch {
    /* storage can be blocked; the choice then lasts for this page load only */
  }
}

/** The link wins, then what this browser last chose, then the sunburst. */
export function initialView(query: unknown): TreeViewMode {
  return parseView(query) ?? storedView() ?? DEFAULT_VIEW
}

/** The keys from the top of the tree down to `key`, inclusive. */
export function pathKeys(tree: BuiltTree, key: string): string[] {
  const out: string[] = []
  let cur: TreeNode | undefined = tree.byKey.get(key)
  while (cur) {
    out.unshift(cur.key)
    cur = cur.parentKey ? tree.byKey.get(cur.parentKey) : undefined
  }
  return out
}

/**
 * What the list must have expanded to show the sunburst's zoom root and its children: the
 * root and everything above it.
 */
export function expandedForZoom(tree: BuiltTree, zoomKey: string | null): string[] {
  return zoomKey ? pathKeys(tree, zoomKey) : []
}

/** Ring of `key` when the sunburst is zoomed to `zoomKey` (ring 1 sits on the hub), or null. */
export function ringOf(tree: BuiltTree, key: string, zoomKey: string | null): number | null {
  const path = pathKeys(tree, key)
  if (path.length === 0) return null
  if (zoomKey === null) return path.length
  const i = path.indexOf(zoomKey)
  return i >= 0 && i < path.length - 1 ? path.length - 1 - i : null
}

/**
 * Where the sunburst should be zoomed so the selected node is drawn. The current zoom is kept
 * when the node already shows within `maxRings`; otherwise the zoom moves to the node's
 * grandparent, so it appears on the second ring with its siblings around it.
 */
export function zoomForSelection(
  tree: BuiltTree,
  selectedKey: string | null,
  zoomKey: string | null,
  maxRings: number,
): string | null {
  if (!selectedKey || !tree.byKey.has(selectedKey)) return zoomKey
  if (zoomKey && !tree.byKey.has(zoomKey)) zoomKey = null
  if (selectedKey === zoomKey) return zoomKey
  const ring = ringOf(tree, selectedKey, zoomKey)
  if (ring !== null && ring <= maxRings) return zoomKey
  const path = pathKeys(tree, selectedKey)
  return path.length >= 3 ? path[path.length - 3]! : null
}

/** A zoom root must be a node with children; anything else falls back to its parent. */
export function zoomTarget(tree: BuiltTree, key: string | null): string | null {
  let cur = key ? tree.byKey.get(key) : undefined
  while (cur && (cur.kind === 'sensor' || cur.children.length === 0))
    cur = cur.parentKey ? tree.byKey.get(cur.parentKey) : undefined
  return cur?.key ?? null
}

/**
 * The node the sunburst is drawn round. With one probe, a ring holding only that probe as a
 * full circle would say nothing the centre cannot, so the probe is the root until something
 * below it is chosen. The zoom stays null in the address, so the link does not change when a
 * second probe is added.
 */
export function displayRoot(tree: BuiltTree, zoomKey: string | null): string | null {
  if (zoomKey && tree.byKey.has(zoomKey)) return zoomKey
  const only = tree.roots.length === 1 ? tree.roots[0]! : null
  return only && only.children.length > 0 ? only.key : null
}

/** Whether there is anything above the drawn root to zoom out to. */
export function canZoomOut(tree: BuiltTree, zoomKey: string | null): boolean {
  const root = displayRoot(tree, zoomKey)
  if (!root) return false
  return root !== displayRoot(tree, null)
}

/**
 * The keys the list would show for a filter: matches and every node above one. The sunburst
 * dims everything else. Null when no filter is active. Built from the list's own `flatten`, so
 * both views agree on what matches.
 */
export function matchingKeys(tree: BuiltTree, filter: TreeFilter): Set<string> | null {
  if (!filterActive(filter)) return null
  return new Set(flatten(tree.roots, new Set(), filter).map((r) => r.key))
}
