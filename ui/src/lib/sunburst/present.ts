/**
 * How an arc is put into words and colour. The colours are the status tokens the tree uses;
 * every state also has a pattern and a text label, so colour is never the only signal. Pure.
 */
import type { Counts } from '@/lib/status'
import { LEVEL_PRESENT } from '@/lib/status'
import type { NodeType, SensorNode, TreeNode } from '@/lib/treeModel'
import { arcStateOf, isProblem, isQuiet, STATE_ORDER, type Arc, type ArcState } from './layout'

export interface StatePresent {
  label: string
  /** The CSS colour of the arc's fill. */
  colour: string
  /** The glyph the rest of the UI uses for the state. */
  glyph: string
}

export const STATE_PRESENT: Record<ArcState, StatePresent> = {
  down: LEVEL_PRESENT.down,
  failure: LEVEL_PRESENT.failure,
  warning: LEVEL_PRESENT.warning,
  anomaly: LEVEL_PRESENT.anomaly,
  unknown: LEVEL_PRESENT.unknown,
  up: LEVEL_PRESENT.up,
  paused: { label: 'Paused', colour: 'var(--status-paused)', glyph: 'CirclePause' },
  empty: { label: 'No sensors', colour: 'var(--muted)', glyph: 'CircleHelp' },
}

export const KIND_LABEL: Record<NodeType, string> = {
  probe: 'Probe',
  group: 'Group',
  device: 'Device',
  sensor: 'Sensor',
}

const PLURAL: Record<NodeType, string> = {
  probe: 'probes',
  group: 'groups',
  device: 'devices',
  sensor: 'sensors',
}

const COUNTED = ['down', 'failure', 'warning', 'anomaly', 'unknown', 'up'] as const

/** "2 down, 1 warning, 40 up, 3 paused": the levels worst first, then the handling flags. */
export function countsPhrase(c: Counts): string {
  if (c.total === 0) return 'no sensors'
  const parts: string[] = []
  for (const l of COUNTED)
    if (c[l] > 0) parts.push(`${c[l]} ${LEVEL_PRESENT[l].label.toLowerCase()}`)
  if (c.paused > 0) parts.push(`${c.paused} paused`)
  if (c.acknowledged > 0) parts.push(`${c.acknowledged} acknowledged`)
  if (c.suppressed > 0) parts.push(`${c.suppressed} suppressed`)
  return parts.join(', ')
}

/** The handling flags of one sensor, as words. */
export function sensorHandling(n: TreeNode): string[] {
  if (n.kind !== 'sensor') return []
  const s = n.data.status
  const out: string[] = []
  if (n.effectivelyPaused || s?.paused) out.push('paused')
  if (s?.maintenance) out.push('in maintenance')
  if (s?.outside_schedule) out.push('outside its schedule')
  if (s?.suppressed) out.push('suppressed by a dependency')
  if (s?.acknowledged) out.push('acknowledged')
  if (s?.simulated) out.push('simulated error')
  return out
}

/**
 * The accessible name of an arc: kind, name and state in words, for example
 * "Group Servers: 2 down, 1 warning, 40 up".
 */
export function accessibleName(arc: Arc, parentName?: string): string {
  const n = arc.node
  if (!n) {
    const f = arc.folded!
    const what = f.kind ? PLURAL[f.kind] : 'items'
    const where = parentName ? ` in ${parentName}` : ''
    const state =
      STATE_PRESENT[arc.state].label.toLowerCase() + (arc.quiet ? ' and suppressed' : '')
    const sensors = f.kind === 'sensor' ? '' : `, ${f.sensors} sensors`
    return `${f.members.length} more ${what}${where}, all ${state}${sensors}; zoom in to see them one by one`
  }
  let text: string
  if (n.kind === 'sensor') {
    const level = STATE_PRESENT[arc.state === 'paused' ? 'paused' : arc.state].label.toLowerCase()
    const extra = sensorHandling(n).filter((h) => h !== 'paused' || arc.state !== 'paused')
    text = `${KIND_LABEL.sensor} ${n.name}: ${[level, ...extra].join(', ')}`
  } else {
    text = `${KIND_LABEL[n.kind]} ${n.name}: ${countsPhrase(n.counts)}`
  }
  if (arc.more) text += '; more levels below'
  if (arc.collapsed) text += '; healthy, collapsed'
  return text
}

/** The names from the top of the tree down to a node, excluding the node itself. */
export function pathOf(byKey: ReadonlyMap<string, TreeNode>, n: TreeNode): string[] {
  const out: string[] = []
  let cur = n.parentKey ? byKey.get(n.parentKey) : undefined
  while (cur) {
    out.unshift(cur.name)
    cur = cur.parentKey ? byKey.get(cur.parentKey) : undefined
  }
  return out
}

export interface SubtreeFacts {
  openIncidents: number
  /** Sensors in a maintenance window, and outside their monitoring schedule. */
  maintenance: number
  outsideSchedule: number
  /** The newest status update below, as an ISO time. */
  lastUpdate: string | null
}

const factsCache = new WeakMap<TreeNode, SubtreeFacts>()

/**
 * Open incidents, handling not carried in the counts, and the newest status update below a node. A pushed status replaces the
 * node objects on its path, so caching by object stays correct.
 */
export function subtreeFacts(n: TreeNode): SubtreeFacts {
  const hit = factsCache.get(n)
  if (hit) return hit
  let facts: SubtreeFacts
  if (n.kind === 'sensor') {
    const s = n.data.status
    facts = {
      openIncidents: s?.open_incident_id ? 1 : 0,
      maintenance: s?.maintenance ? 1 : 0,
      outsideSchedule: s?.outside_schedule ? 1 : 0,
      lastUpdate: s?.updated_at ?? null,
    }
  } else {
    facts = { openIncidents: 0, maintenance: 0, outsideSchedule: 0, lastUpdate: null }
    for (const c of n.children) {
      const f = subtreeFacts(c)
      facts.openIncidents += f.openIncidents
      facts.maintenance += f.maintenance
      facts.outsideSchedule += f.outsideSchedule
      if (f.lastUpdate && (!facts.lastUpdate || f.lastUpdate > facts.lastUpdate))
        facts.lastUpdate = f.lastUpdate
    }
  }
  factsCache.set(n, facts)
  return facts
}

export interface Attention {
  /** The first `limit` sensors, worst first. */
  sensors: SensorNode[]
  /** How many there are in all. */
  total: number
}

/**
 * The sensors at or below these nodes that need attention: not healthy, not paused, not
 * suppressed by a dependency. Worst first; within a state the unacknowledged first, then in
 * tree order. For a first look, so that the few real problems can be read as a list.
 */
export function needsAttention(nodes: readonly TreeNode[], limit = 8): Attention {
  const found: { n: SensorNode; i: number }[] = []
  const walk = (n: TreeNode) => {
    if (n.kind === 'sensor') {
      if (isProblem(arcStateOf(n)) && !isQuiet(n)) found.push({ n, i: found.length })
      return
    }
    // Nothing below is a problem that needs attention: no need to look.
    if (n.counts.total === n.counts.up + n.counts.suppressed) return
    for (const c of n.children) walk(c)
  }
  for (const n of nodes) walk(n)
  const rank = (n: SensorNode) => STATE_ORDER.indexOf(arcStateOf(n))
  found.sort(
    (a, b) =>
      rank(a.n) - rank(b.n) ||
      Number(Boolean(a.n.data.status?.acknowledged)) -
        Number(Boolean(b.n.data.status?.acknowledged)) ||
      a.i - b.i,
  )
  return { sensors: found.slice(0, limit).map((f) => f.n), total: found.length }
}
