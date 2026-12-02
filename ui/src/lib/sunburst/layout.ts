/**
 * The sunburst layout: the tree turned into arcs (angles, radii, aggregation). Pure, and
 * independent of how the arcs are drawn.
 *
 * Angles are radians, 0 at twelve o'clock, growing clockwise. Ring 1 is the innermost ring
 * around the hub; the hub stands for the zoom root (or for everything, at the top).
 *
 * Sizing rules (docs/overview.md):
 * - an arc's share of its parent is the number of sensors below it; a node with no sensors
 *   counts as one, so empty groups and devices stay visible;
 * - an arc that is not healthy gets at least `problemPx` of arc length, so a small broken
 *   branch is never a hairline; sizes are then not exactly proportional;
 * - siblings whose arc would be shorter than `foldPx` are folded into one arc per state,
 *   sized by what they hold, until a zoom gives them room;
 * - at most `maxRings` rings are drawn from the zoom root; an arc with more below says so.
 *
 * A container's arc is stacked: along its span, one segment per state, sized by the sensors
 * below in that state. When its children are drawn, the segments are taken from them, so each
 * one sits under the child it comes from; otherwise they come from the counts, worst first, and
 * the worst state keeps a minimum length, like a problem arc. A device's sensors are drawn worst
 * first, so a device's problems are at its anticlockwise end; groups keep their configured order.
 *
 * Sensors suppressed by a dependency are *quiet*: they are failing, but another failure
 * explains them. They keep their state and pattern, are drawn faint, come after the problems
 * that need attention, get no minimum size, and count as healthy for "problems only", so the
 * one real failure is not lost among the many it causes.
 */
import { sensorLevel, worstLevel, type Level } from '@/lib/status'
import type { NodeType, TreeNode } from '@/lib/treeModel'

/** What an arc shows: a level from the tree's roll-up, or paused, or nothing to monitor. */
export type ArcState = Level | 'paused' | 'empty'

/** Worst first. Folded arcs and the legend follow this order. */
export const STATE_ORDER: readonly ArcState[] = [
  'down',
  'failure',
  'warning',
  'anomaly',
  'unknown',
  'paused',
  'up',
  'empty',
]

const PROBLEMS: ReadonlySet<ArcState> = new Set([
  'down',
  'failure',
  'warning',
  'anomaly',
  'unknown',
])

/** Shortest arc, in pixels along its ring's middle, drawn on its own. */
export const FOLD_PX = 6
/** Shortest arc, in pixels, that a node which is not healthy is given. */
export const PROBLEM_MIN_PX = 9
/** Rings drawn from the zoom root. */
export const MAX_RINGS = 5
/** With "problems only", a healthy branch keeps this share of its weight. */
export const HEALTHY_FACTOR = 0.02
/** A ring is never thicker than this share of the radius; the hub grows instead. */
const MAX_THICKNESS = 0.3

const TAU = Math.PI * 2

export function isProblem(s: ArcState): boolean {
  return PROBLEMS.has(s)
}

/** Problems below this node that need attention: those a dependency does not explain. */
export function loudProblems(n: TreeNode): number {
  const c = n.counts
  return (
    c.down + c.failure + c.warning + c.anomaly + c.unknown - c.suppressedDown - c.suppressedFailure
  )
}

/**
 * Whether every problem at or below the node is suppressed by a dependency. A paused sensor is
 * not quiet: it is drawn paused.
 */
export function isQuiet(n: TreeNode): boolean {
  if (n.kind === 'sensor') return Boolean(n.data.status?.suppressed) && isProblem(arcStateOf(n))
  return isProblem(arcStateOf(n)) && loudProblems(n) === 0
}

/**
 * The state of one node. A sensor shows its own level, or paused when a pause is in force on
 * it. A container shows the tree's roll-up (`worstLevel`), paused when every sensor below is
 * paused, and `empty` when it holds no sensors.
 */
export function arcStateOf(n: TreeNode): ArcState {
  if (n.kind === 'sensor') {
    if (n.effectivelyPaused || n.data.status?.paused) return 'paused'
    return sensorLevel(n.data.status)
  }
  const c = n.counts
  if (c.total === 0) return 'empty'
  if (c.paused === c.total) return 'paused'
  return worstLevel(c) ?? 'empty'
}

export interface Folded {
  /** Nodes folded into this arc, in tree order. */
  members: TreeNode[]
  /** Sensors below them. */
  sensors: number
  /** Their kind when they share one. */
  kind: NodeType | null
}

/** A stretch of a container's arc in one state. Decoration: the arc is still one item. */
export interface Segment {
  state: ArcState
  /** The sensors here are suppressed by a dependency. */
  quiet?: boolean
  /** Start and end as fractions of the arc's span, so they follow the arc as it moves. */
  f0: number
  f1: number
}

export interface Arc {
  /** The node's key, or `<parent>|more|<state>` for a folded arc. */
  id: string
  node: TreeNode | null
  folded: Folded | null
  /** The arc this one sits on, or null on ring 1. */
  parentId: string | null
  ring: number
  a0: number
  a1: number
  r0: number
  r1: number
  state: ArcState
  /** Every problem in it is suppressed by a dependency (see `isQuiet`). */
  quiet: boolean
  /** Children exist below the outermost ring drawn. */
  more: boolean
  /** "Problems only" collapsed this healthy branch. */
  collapsed: boolean
  /** Its children are drawn. */
  open: boolean
  /** 1-based position among the arcs drawn on the same parent, and their number. */
  pos: number
  setSize: number
  /** The states' shares along the arc, worst first; a single segment for a sensor. */
  segments: Segment[]
}

export interface Layout {
  arcs: Arc[]
  byId: Map<string, Arc>
  /** The zoom root's key, or null for everything. */
  rootKey: string | null
  rings: number
  /** Ring boundaries: `radii[0]` is the hub's edge, `radii[rings]` the outer edge. */
  radii: number[]
}

export interface LayoutOptions {
  /** Outer radius in pixels. */
  radius: number
  /** Smallest hub radius in pixels. */
  hubRadius: number
  maxRings?: number
  foldPx?: number
  problemPx?: number
  problemsOnly?: boolean
}

/**
 * Splits `span` between items by weight, giving each at least its minimum. When the minimums
 * do not fit, they are ignored and the split is by weight alone.
 */
export function allocate(span: number, weights: number[], minima: number[]): number[] {
  const n = weights.length
  const out: number[] = new Array<number>(n).fill(0)
  if (n === 0 || span <= 0) return out
  let total = 0
  let minSum = 0
  for (let i = 0; i < n; i++) {
    total += weights[i]!
    minSum += minima[i] ?? 0
  }
  if (total <= 0) return out.fill(span / n)
  if (minSum >= span) {
    for (let i = 0; i < n; i++) out[i] = (weights[i]! / total) * span
    return out
  }
  const fixed: boolean[] = new Array<boolean>(n).fill(false)
  for (;;) {
    let free = span
    let w = 0
    for (let i = 0; i < n; i++) {
      if (fixed[i]) free -= minima[i] ?? 0
      else w += weights[i]!
    }
    let changed = false
    if (w > 0) {
      for (let i = 0; i < n; i++) {
        if (!fixed[i] && (weights[i]! / w) * free < (minima[i] ?? 0)) {
          fixed[i] = true
          changed = true
        }
      }
    }
    if (!changed || w === 0) {
      for (let i = 0; i < n; i++) {
        out[i] = fixed[i] ? (minima[i] ?? 0) : w > 0 ? (weights[i]! / w) * free : 0
      }
      // Everything sat at its minimum with room to spare: share the rest by weight.
      if (w === 0 && free > 0)
        for (let i = 0; i < n; i++) out[i] = out[i]! + (weights[i]! / total) * free
      return out
    }
  }
}

/** Rings needed below a node: a sensor needs none, a device one, a group one more than its deepest child. */
export function heightOf(n: TreeNode): number {
  if (n.kind === 'sensor') return 0
  if (n.kind === 'device') return n.children.length > 0 ? 1 : 0
  let h = 0
  for (const c of n.children) h = Math.max(h, heightOf(c))
  return n.children.length > 0 ? h + 1 : 0
}

/** A problem that needs attention, as opposed to healthy, paused, empty or quiet. */
function loud(state: ArcState, quiet: boolean): boolean {
  return isProblem(state) && !quiet
}

function weightOf(n: TreeNode, problemsOnly: boolean, state: ArcState, quiet: boolean): number {
  const w = Math.max(1, n.counts.total)
  return problemsOnly && !loud(state, quiet) ? w * HEALTHY_FACTOR : w
}

interface Item {
  node: TreeNode | null
  folded: Folded | null
  state: ArcState
  quiet: boolean
  weight: number
}

const RANK = new Map<ArcState, number>(STATE_ORDER.map((st, i) => [st, i]))
/** Quiet sensors sort after the problems that need attention and before the rest. */
const QUIET_RANK = RANK.get('unknown')! + 0.5

/**
 * Where a sensor sorts among its device's sensors: by the state it counts under in the roll-up
 * above it, so a paused sensor sorts by its last state, as the device's segments count it.
 */
function sortLevel(n: TreeNode): Level {
  return n.kind === 'sensor' ? sensorLevel(n.data.status) : (worstLevel(n.counts) ?? 'up')
}

/**
 * A container's segments from its counts. They follow the roll-up: a paused sensor counts under
 * its last state, and the arc is one paused segment only when every sensor below is paused.
 * Maintenance, outside schedule and suppression do not change a level and have no segment.
 * Each problem state gets at least `minAngle`; when there is no room for all of them, only the
 * worst does, up to half the arc.
 */
export function segmentsOf(
  n: TreeNode,
  span: number,
  minAngle: number,
  problemsOnly = false,
): Segment[] {
  return stateSegments(n, arcStateOf(n), span, minAngle, problemsOnly)
}

/** `segmentsOf` with the container drawn as `state`; a paused container passes its level. */
function stateSegments(
  n: TreeNode,
  state: ArcState,
  span: number,
  minAngle: number,
  problemsOnly: boolean,
): Segment[] {
  const whole = (): Segment[] => [
    isQuiet(n) ? { state, quiet: true, f0: 0, f1: 1 } : { state, f0: 0, f1: 1 },
  ]
  if (n.kind === 'sensor' || state === 'paused' || state === 'empty' || span <= 0) return whole()
  const c = n.counts
  const all: { state: Level; quiet: boolean; n: number }[] = [
    { state: 'down', quiet: false, n: c.down - c.suppressedDown },
    { state: 'failure', quiet: false, n: c.failure - c.suppressedFailure },
    { state: 'warning', quiet: false, n: c.warning },
    { state: 'anomaly', quiet: false, n: c.anomaly },
    { state: 'unknown', quiet: false, n: c.unknown },
    { state: 'down', quiet: true, n: c.suppressedDown },
    { state: 'failure', quiet: true, n: c.suppressedFailure },
    { state: 'up', quiet: false, n: c.up },
  ]
  const parts = all.filter((p) => p.n > 0)
  if (parts.length <= 1) return whole()
  const weights = parts.map((p) =>
    problemsOnly && !loud(p.state, p.quiet) ? p.n * HEALTHY_FACTOR : p.n,
  )
  let minima = parts.map((p) => (loud(p.state, p.quiet) ? minAngle : 0))
  if (minima.reduce((a, b) => a + b, 0) >= span)
    minima = parts.map((_, i) => (i === 0 ? Math.min(minAngle, span / 2) : 0))
  const spans = allocate(span, weights, minima)
  const out: Segment[] = []
  let f = 0
  parts.forEach((p, i) => {
    const f1 = i === parts.length - 1 ? 1 : f + spans[i]! / span
    out.push(p.quiet ? { state: p.state, quiet: true, f0: f, f1 } : { state: p.state, f0: f, f1 })
    f = f1
  })
  return out
}

/**
 * A container's segments taken from its children as drawn, so each segment sits under the child
 * it comes from. A sensor counts under the level its parent counts it under (a paused sensor by
 * its last state); a container or folded arc lends its own segments.
 */
function segmentsFromChildren(
  parent: Arc,
  children: Arc[],
  minAngle: number,
  problemsOnly: boolean,
): Segment[] | null {
  const span = parent.a1 - parent.a0
  if (span <= 0 || children.length === 0) return null
  const out: Segment[] = []
  const push = (state: ArcState, quiet: boolean, f0: number, f1: number) => {
    if (f1 <= f0) return
    const last = out.at(-1)
    if (last && last.state === state && Boolean(last.quiet) === quiet) last.f1 = f1
    else out.push(quiet ? { state, quiet, f0, f1 } : { state, f0, f1 })
  }
  for (const c of children) {
    const f0 = (c.a0 - parent.a0) / span
    const f1 = (c.a1 - parent.a0) / span
    const n = c.node
    // A paused container counts above it under its sensors' last states, as in the roll-up.
    const own =
      n && n.kind !== 'sensor' && c.state === 'paused'
        ? stateSegments(n, sortLevel(n), c.a1 - c.a0, minAngle, problemsOnly)
        : c.segments
    if (n?.kind === 'sensor') push(sortLevel(n), isQuiet(n), f0, f1)
    else
      for (const s of own)
        push(s.state, Boolean(s.quiet), f0 + s.f0 * (f1 - f0), f0 + s.f1 * (f1 - f0))
  }
  if (out.length === 0) return null
  out[0]!.f0 = 0
  out.at(-1)!.f1 = 1
  return out
}

export function layoutSunburst(
  roots: readonly TreeNode[],
  zoom: TreeNode | null,
  opts: LayoutOptions,
): Layout {
  const maxRings = opts.maxRings ?? MAX_RINGS
  const foldPx = opts.foldPx ?? FOLD_PX
  const problemPx = opts.problemPx ?? PROBLEM_MIN_PX
  const problemsOnly = opts.problemsOnly ?? false
  const top = zoom ? zoom.children : roots

  let height = 0
  for (const c of top) height = Math.max(height, heightOf(c) + 1)
  const rings = Math.max(0, Math.min(maxRings, height))
  const radii: number[] = []
  if (rings > 0) {
    const thickness = Math.min((opts.radius - opts.hubRadius) / rings, opts.radius * MAX_THICKNESS)
    const hub = opts.radius - thickness * rings
    for (let i = 0; i <= rings; i++) radii.push(hub + thickness * i)
  } else radii.push(opts.radius)

  const arcs: Arc[] = []
  const byId = new Map<string, Arc>()

  const place = (
    nodes: readonly TreeNode[],
    parentId: string | null,
    a0: number,
    a1: number,
    ring: number,
  ): Arc[] => {
    const span = a1 - a0
    // Sensors worst first, in tree order within a state; everything else in tree order.
    const children =
      nodes.length > 1 && nodes[0]!.kind === 'sensor'
        ? nodes
            .map((n, i) => ({ n, i, r: isQuiet(n) ? QUIET_RANK : RANK.get(sortLevel(n))! }))
            .sort((x, y) => x.r - y.r || x.i - y.i)
            .map((x) => x.n)
        : nodes
    const r0 = radii[ring - 1]!
    const r1 = radii[ring]!
    const mid = (r0 + r1) / 2
    const minAngle = problemPx / mid

    const states = children.map(arcStateOf)
    const quiets = children.map(isQuiet)
    const weights = children.map((c, i) => weightOf(c, problemsOnly, states[i]!, quiets[i]!))
    const minima = states.map((s, i) => (loud(s, quiets[i]!) ? minAngle : 0))
    let spans = allocate(span, weights, minima)

    // Fold what is too thin to see or click into one arc per state, quiet ones apart.
    const items: Item[] = []
    const folds = new Map<string, Item>()
    children.forEach((c, i) => {
      const state = states[i]!
      const quiet = quiets[i]!
      if (spans[i]! * mid >= foldPx) {
        items.push({ node: c, folded: null, state, quiet, weight: weights[i]! })
        return
      }
      const key = quiet ? `${state}-quiet` : state
      let f = folds.get(key)
      if (!f) {
        f = {
          node: null,
          folded: { members: [], sensors: 0, kind: c.kind },
          state,
          quiet,
          weight: 0,
        }
        folds.set(key, f)
      }
      f.folded!.members.push(c)
      f.folded!.sensors += c.counts.total
      if (f.folded!.kind !== c.kind) f.folded!.kind = null
      f.weight += weights[i]!
    })
    if (folds.size > 0) {
      for (const s of STATE_ORDER) {
        const f = folds.get(s)
        if (f) items.push(f)
      }
      for (const s of STATE_ORDER) {
        const f = folds.get(`${s}-quiet`)
        if (f) items.push(f)
      }
      spans = allocate(
        span,
        items.map((it) => it.weight),
        items.map((it) => (loud(it.state, it.quiet) ? minAngle : 0)),
      )
    }

    let a = a0
    const placed: Arc[] = []
    items.forEach((it, i) => {
      const end = i === items.length - 1 ? a1 : a + spans[i]!
      const n = it.node
      const id = n ? n.key : `${parentId ?? 'root'}|more|${it.state}${it.quiet ? '-quiet' : ''}`
      const hasChildren = n !== null && n.kind !== 'sensor' && n.children.length > 0
      const collapsed = hasChildren && problemsOnly && !loud(it.state, it.quiet)
      const open = hasChildren && !collapsed && ring < rings
      const arc: Arc = {
        id,
        node: n,
        folded: it.folded,
        parentId,
        ring,
        a0: a,
        a1: end,
        r0,
        r1,
        state: it.state,
        quiet: it.quiet,
        more: hasChildren && !collapsed && ring >= rings,
        collapsed,
        open,
        pos: i + 1,
        setSize: items.length,
        segments: n
          ? segmentsOf(n, end - a, minAngle, problemsOnly)
          : [
              it.quiet
                ? { state: it.state, quiet: true, f0: 0, f1: 1 }
                : { state: it.state, f0: 0, f1: 1 },
            ],
      }
      arcs.push(arc)
      byId.set(id, arc)
      placed.push(arc)
      if (open && n) {
        const inside = place(n.children, id, a, end, ring + 1)
        if (arc.segments.length > 1) {
          const lined = segmentsFromChildren(arc, inside, minAngle, problemsOnly)
          if (lined) arc.segments = lined
        }
      }
      a = end
    })
    return placed
  }

  if (rings > 0) place(top, null, 0, TAU, 1)
  return { arcs, byId, rootKey: zoom?.key ?? null, rings, radii }
}

/** The SVG path of an annular sector centred on the origin. */
export function arcPath(a0: number, a1: number, r0: number, r1: number): string {
  const span = a1 - a0
  if (span <= 0 || r1 <= r0) return ''
  const f = (n: number) => (Math.round(n * 100) / 100).toString()
  const pt = (a: number, r: number) => `${f(r * Math.sin(a))} ${f(-r * Math.cos(a))}`
  if (span >= TAU - 1e-6) {
    // A full ring: two half circles each way, the inner one reversed to cut the hole.
    const m = a0 + Math.PI
    return (
      `M${pt(a0, r1)}A${f(r1)} ${f(r1)} 0 1 1 ${pt(m, r1)}A${f(r1)} ${f(r1)} 0 1 1 ${pt(a0, r1)}` +
      `M${pt(a0, r0)}A${f(r0)} ${f(r0)} 0 1 0 ${pt(m, r0)}A${f(r0)} ${f(r0)} 0 1 0 ${pt(a0, r0)}Z`
    )
  }
  const large = span > Math.PI ? 1 : 0
  return (
    `M${pt(a0, r1)}A${f(r1)} ${f(r1)} 0 ${large} 1 ${pt(a1, r1)}` +
    `L${pt(a1, r0)}A${f(r0)} ${f(r0)} 0 ${large} 0 ${pt(a0, r0)}Z`
  )
}

/** The middle of an arc, for anchoring a card or a menu. */
export function centroid(a0: number, a1: number, r0: number, r1: number): { x: number; y: number } {
  const a = (a0 + a1) / 2
  const r = (r0 + r1) / 2
  return { x: r * Math.sin(a), y: -r * Math.cos(a) }
}
