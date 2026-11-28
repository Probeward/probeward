/**
 * The tree as the UI uses it: nested nodes with rolled-up status counts, and the flat row list
 * the virtualised view renders. Everything here is pure.
 */
import type {
  Incident,
  TreeDevice,
  TreeGroup,
  TreeProbe,
  TreeResponse,
  TreeSensor,
  ParentRef,
  Dependency,
} from '@/api/types'
import {
  countSensor,
  emptyCounts,
  mergeCounts,
  sensorLevel,
  type Counts,
  type Level,
} from './status'

export type NodeType = 'probe' | 'group' | 'device' | 'sensor'

interface Base<K extends NodeType, T> {
  key: string
  kind: K
  id: string
  name: string
  /** True when this node itself is paused (not merely below a paused one). */
  paused: boolean
  /** True when this node or an ancestor is paused. */
  effectivelyPaused: boolean
  depth: number
  parentKey: string | null
  children: TreeNode[]
  /** Status of every sensor below this node (a sensor counts itself). */
  counts: Counts
  data: T
}

export type ProbeNode = Base<'probe', TreeProbe>
export type GroupNode = Base<'group', TreeGroup>
export type DeviceNode = Base<'device', TreeDevice>
export type SensorNode = Base<'sensor', TreeSensor>
export type TreeNode = ProbeNode | GroupNode | DeviceNode | SensorNode

export const nodeKey = (kind: NodeType, id: string) => `${kind}:${id}`

export interface BuiltTree {
  roots: ProbeNode[]
  byKey: Map<string, TreeNode>
  revision: number
  dependencies: Dependency[]
}

const collator = new Intl.Collator('en', { numeric: true, sensitivity: 'base' })

function byPosition(a: TreeNode, b: TreeNode): number {
  return a.data.position - b.data.position || collator.compare(a.name, b.name)
}

function parentKeyOf(p: ParentRef): string {
  return nodeKey(p.type, p.id)
}

export function buildTree(t: TreeResponse): BuiltTree {
  const byKey = new Map<string, TreeNode>()
  const make = <K extends NodeType, T extends { id: string; name: string; position: number }>(
    kind: K,
    d: T & { paused?: boolean },
    parentKey: string | null,
  ) =>
    ({
      key: nodeKey(kind, d.id),
      kind,
      id: d.id,
      name: d.name,
      paused: Boolean(d.paused),
      effectivelyPaused: false,
      depth: 0,
      parentKey,
      children: [] as TreeNode[],
      counts: emptyCounts(),
      data: d,
    }) as unknown as Extract<TreeNode, { kind: K }>

  for (const p of t.probes) byKey.set(nodeKey('probe', p.id), make('probe', p, null))
  for (const g of t.groups)
    byKey.set(nodeKey('group', g.id), make('group', g, parentKeyOf(g.parent)))
  for (const d of t.devices)
    byKey.set(nodeKey('device', d.id), make('device', d, parentKeyOf(d.parent)))
  for (const s of t.sensors) {
    const n = make('sensor', { ...s, name: s.name }, nodeKey('device', s.device_id))
    byKey.set(n.key, n)
  }
  const roots: ProbeNode[] = []
  for (const n of byKey.values()) {
    if (n.kind === 'probe') {
      roots.push(n)
      continue
    }
    const parent = n.parentKey ? byKey.get(n.parentKey) : undefined
    // An orphan (a stale tree mid-update) is dropped rather than shown out of place.
    if (parent) parent.children.push(n)
  }
  roots.sort(byPosition as (a: ProbeNode, b: ProbeNode) => number)

  const walk = (n: TreeNode, depth: number, pausedAbove: boolean) => {
    n.depth = depth
    n.effectivelyPaused = pausedAbove || n.paused
    n.children.sort(byPosition)
    if (n.kind === 'sensor') {
      countSensor(n.counts, n.data.status, n.effectivelyPaused)
      return
    }
    for (const c of n.children) {
      walk(c, depth + 1, n.effectivelyPaused)
      mergeCounts(n.counts, c.counts)
    }
  }
  for (const r of roots) walk(r, 0, false)
  return { roots, byKey, revision: t.revision, dependencies: t.dependencies }
}

export interface TreeFilter {
  text: string
  levels: ReadonlySet<Level>
  /** Only nodes with this handling flag below them (sensors: the flag itself). */
  onlyPaused?: boolean
}

export const NO_FILTER: TreeFilter = { text: '', levels: new Set() }

export function filterActive(f: TreeFilter): boolean {
  return f.text.trim() !== '' || f.levels.size > 0 || Boolean(f.onlyPaused)
}

export interface Row {
  key: string
  node: TreeNode
  depth: number
  expanded: boolean
  hasChildren: boolean
}

function haystack(n: TreeNode): string {
  switch (n.kind) {
    case 'device':
      return `${n.name} ${n.data.address} ${n.data.protocol ?? ''}`.toLowerCase()
    case 'sensor':
      return `${n.name} ${n.data.kind}`.toLowerCase()
    default:
      return n.name.toLowerCase()
  }
}

/**
 * The rows to draw. With no filter, a node's children appear when it is in `expanded`. With a
 * filter, every ancestor of a match is shown open so the match is visible, and a node whose own
 * name matches the text brings its whole subtree (still subject to the status filter).
 */
export function flatten(
  roots: readonly TreeNode[],
  expanded: ReadonlySet<string>,
  filter: TreeFilter = NO_FILTER,
): Row[] {
  const rows: Row[] = []
  const text = filter.text.trim().toLowerCase()
  const active = filterActive(filter)
  const statusOnly = filter.levels.size > 0 || Boolean(filter.onlyPaused)

  const sensorPasses = (n: SensorNode): boolean => {
    if (filter.levels.size > 0 && !filter.levels.has(sensorLevel(n.data.status))) return false
    if (filter.onlyPaused && !n.effectivelyPaused && !n.data.status?.paused) return false
    return true
  }

  // Returns the rows of this subtree, or an empty array when nothing in it passes.
  const visit = (n: TreeNode, textHit: boolean): Row[] => {
    const selfHit = text === '' || textHit || haystack(n).includes(text)
    if (n.kind === 'sensor') {
      if (!selfHit || !sensorPasses(n)) return []
      return [{ key: n.key, node: n, depth: n.depth, expanded: false, hasChildren: false }]
    }
    const inner: Row[] = []
    for (const c of n.children) inner.push(...visit(c, selfHit && text !== ''))
    const show = active
      ? inner.length > 0 || (!statusOnly && selfHit && text !== '' && n.children.length === 0)
      : true
    if (!show) return []
    const open = active ? inner.length > 0 : expanded.has(n.key)
    const self: Row = {
      key: n.key,
      node: n,
      depth: n.depth,
      expanded: open,
      hasChildren: n.children.length > 0,
    }
    return open ? [self, ...inner] : [self]
  }
  for (const r of roots) {
    // A probe row is always shown when nothing filters; otherwise only if it has a match.
    rows.push(...visit(r, false))
  }
  return rows
}

/** The keys of every ancestor of a node, nearest first. */
export function ancestorKeys(tree: BuiltTree, key: string): string[] {
  const out: string[] = []
  let cur = tree.byKey.get(key)
  while (cur?.parentKey) {
    out.push(cur.parentKey)
    cur = tree.byKey.get(cur.parentKey)
  }
  return out
}

/** The window of rows to render for a scroll position. */
export function visibleRange(
  scrollTop: number,
  viewportHeight: number,
  rowHeight: number,
  total: number,
  overscan = 8,
): { start: number; end: number } {
  if (total === 0 || rowHeight <= 0) return { start: 0, end: 0 }
  const first = Math.floor(scrollTop / rowHeight)
  const last = Math.ceil((scrollTop + viewportHeight) / rowHeight)
  return {
    start: Math.max(0, first - overscan),
    end: Math.min(total, last + overscan),
  }
}

/** Counts of a node recomputed from its children (or itself, for a sensor). */
function recount(n: TreeNode): void {
  n.counts = emptyCounts()
  if (n.kind === 'sensor') {
    countSensor(n.counts, n.data.status, n.effectivelyPaused)
    return
  }
  for (const c of n.children) mergeCounts(n.counts, c.counts)
}

/**
 * Applies a pushed status to one sensor and refreshes the counts of every ancestor. The sensor
 * and its ancestors are replaced by new objects (the rest of the tree is shared), so anything
 * holding one of them, a computed or a component prop, sees that it changed.
 * Returns false when the sensor is not in the tree (the caller should refetch the tree).
 */
/**
 * Puts what an incident event says into the sensor's status: which incident is open and whether
 * it is acknowledged. The status push for a failed poll can arrive before the incident it opens,
 * and the menus offer Acknowledge from this field. Returns whether the tree changed.
 */
export function applyIncident(tree: BuiltTree, incident: Incident): boolean {
  if (!incident.sensor_id) return false
  const node = tree.byKey.get(nodeKey('sensor', incident.sensor_id))
  if (!node || node.kind !== 'sensor' || !node.data.status) return false
  const status = node.data.status
  const closed = Boolean(incident.closed_at)
  if (closed && status.open_incident_id !== incident.id) return false
  const openId = closed ? null : incident.id
  const acknowledged = closed ? false : Boolean(incident.acknowledged_at)
  if (openId === (status.open_incident_id ?? null) && acknowledged === status.acknowledged)
    return false
  return applyStatus(tree, incident.sensor_id, {
    ...status,
    open_incident_id: openId,
    acknowledged,
  })
}

export function applyStatus(
  tree: BuiltTree,
  sensorId: string,
  status: TreeSensor['status'],
): boolean {
  const node = tree.byKey.get(nodeKey('sensor', sensorId))
  if (!node || node.kind !== 'sensor') return false
  // A push can arrive after a fetch that already holds a later status; keep the later one.
  const held = node.data.status?.updated_at
  if (held && status?.updated_at && Date.parse(status.updated_at) < Date.parse(held)) return true
  let next: TreeNode = { ...node, data: { ...node.data, status } }
  recount(next)
  let old: TreeNode = node
  for (;;) {
    tree.byKey.set(next.key, next)
    const parent: TreeNode | undefined = old.parentKey ? tree.byKey.get(old.parentKey) : undefined
    if (!parent) {
      const i = tree.roots.indexOf(old as ProbeNode)
      if (i >= 0) tree.roots = tree.roots.map((r, j) => (j === i ? (next as ProbeNode) : r))
      return true
    }
    const replaced = next
    const copy = {
      ...parent,
      children: parent.children.map((c: TreeNode) => (c === old ? replaced : c)),
    } as TreeNode
    recount(copy)
    old = parent
    next = copy
  }
}

/**
 * The sensors a suppressed sensor is waiting on: its device's master check and any explicit
 * dependency of the sensor or its device. Those that are failing come first.
 */
export function suppressors(tree: BuiltTree, sensor: SensorNode): SensorNode[] {
  const out: SensorNode[] = []
  const add = (id: string | null | undefined) => {
    if (!id || id === sensor.id) return
    const n = tree.byKey.get(nodeKey('sensor', id))
    if (n && n.kind === 'sensor' && !out.includes(n)) out.push(n)
  }
  const device = sensor.parentKey ? tree.byKey.get(sensor.parentKey) : undefined
  if (device?.kind === 'device') {
    if (device.data.master_sensor_id) add(device.data.master_sensor_id)
    else {
      // The automatic master check: the device's ping sensor, or else its first reachability one.
      const own = device.children.filter((c): c is SensorNode => c.kind === 'sensor')
      add(
        (own.find((s) => s.data.kind === 'ping') ?? own.find((s) => s.data.kind === 'tcp_port'))
          ?.id,
      )
    }
  }
  for (const d of tree.dependencies) {
    const own = d.dependent.type === 'sensor' && d.dependent.id === sensor.id
    const viaDevice =
      device !== undefined && d.dependent.type === 'device' && d.dependent.id === device.id
    if (own || viaDevice) add(d.health_check)
  }
  const failing = (n: SensorNode) => ['down', 'failure'].includes(sensorLevel(n.data.status))
  return out.sort((a, b) => Number(failing(b)) - Number(failing(a)))
}
