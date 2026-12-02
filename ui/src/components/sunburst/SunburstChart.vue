<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, shallowRef, watch } from 'vue'
import { useRouter } from 'vue-router'
import { ZoomOut } from '@lucide/vue'
import Glyph from '@/components/status/Glyph.vue'
import NodeMenu from '@/components/tree/NodeMenu.vue'
import type { ActionId, ActionSubject } from '@/lib/nodeActions'
import { HANDLING_PRESENT, LEVEL_PRESENT } from '@/lib/status'
import {
  curvedBaseline,
  fitLabel,
  labelExtent,
  labelGround,
  radialPlacement,
  type LabelFit,
  type LabelGround,
} from '@/lib/sunburst/labels'
import {
  arcPath,
  centroid,
  isProblem,
  layoutSunburst,
  type Arc,
  type Layout,
  type Segment,
} from '@/lib/sunburst/layout'
import { accessibleName, KIND_LABEL, pathOf, STATE_PRESENT } from '@/lib/sunburst/present'
import { suppressors, type TreeNode } from '@/lib/treeModel'
import { matchingKeys } from '@/lib/treeViewState'
import { subjectOf, targetOf, useNodeActions } from '@/lib/useNodeActions'
import { useNow } from '@/lib/useNow'
import { useCatalogStore } from '@/stores/catalog'
import { useTreeStore } from '@/stores/tree'
import { useTreeViewStore } from '@/stores/treeView'
import NodeFacts from './NodeFacts.vue'
import StatePatterns from './StatePatterns.vue'

// The whole tree as concentric rings, drawn as SVG so every arc can take focus, carry an
// accessible name and a pattern, and be updated in place when a status is pushed.
const emit = defineEmits<{ fold: [arc: Arc | null] }>()

const tree = useTreeStore()
const shared = useTreeViewStore()
const catalog = useCatalogStore()
const router = useRouter()
const actions = useNodeActions()
const now = useNow()

const TAU = Math.PI * 2
const FONT_PX = 11
const ZOOM_MS = 520
const SETTLE_MS = 260
const PULSE_MS = 1300

// Size -----------------------------------------------------------------------------------------
const wrap = ref<HTMLElement | null>(null)
const size = ref({ w: 0, h: 0 })
let resizeObserver: ResizeObserver | null = null
function measureSize() {
  const el = wrap.value
  if (el) size.value = { w: el.clientWidth, h: el.clientHeight }
}
onMounted(() => {
  measureSize()
  if (typeof ResizeObserver !== 'undefined' && wrap.value) {
    resizeObserver = new ResizeObserver(measureSize)
    resizeObserver.observe(wrap.value)
  }
  void document.fonts?.ready.then(() => fontEpoch.value++)
})
onBeforeUnmount(() => {
  resizeObserver?.disconnect()
  cancelAnimationFrame(raf)
  if (pulseTimer) clearTimeout(pulseTimer)
})
const radius = computed(() => Math.max(80, Math.min(size.value.w, size.value.h) / 2 - 10))
const hubMin = computed(() => Math.max(56, radius.value * 0.2))

// Layout ---------------------------------------------------------------------------------------
const zoomNode = computed<TreeNode | null>(() => {
  const built = tree.built
  const key = shared.rootKey
  return built && key ? (built.byKey.get(key) ?? null) : null
})

const layout = computed<Layout | null>(() => {
  const built = tree.built
  if (!built || size.value.w === 0) return null
  return layoutSunburst(built.roots, zoomNode.value, {
    radius: radius.value,
    hubRadius: hubMin.value,
    problemsOnly: shared.problemsOnly,
  })
})

const hubRadius = computed(() => layout.value?.radii[0] ?? hubMin.value)

const matches = computed(() => {
  const built = tree.built
  return built ? matchingKeys(built, shared.filter) : null
})

function arcMatches(a: Arc): boolean {
  const m = matches.value
  if (!m) return true
  if (a.node) return m.has(a.node.key)
  return a.folded!.members.some((n) => m.has(n.key))
}

const names = computed(() => {
  const L = layout.value
  const out = new Map<string, string>()
  if (!L) return out
  for (const a of L.arcs) {
    const parent = a.parentId ? L.byId.get(a.parentId)?.node : zoomNode.value
    out.set(a.id, accessibleName(a, parent?.name))
  }
  return out
})

const byRing = computed(() => {
  const out = new Map<number, Arc[]>()
  for (const a of layout.value?.arcs ?? []) {
    let list = out.get(a.ring)
    if (!list) out.set(a.ring, (list = []))
    list.push(a)
  }
  return out
})

// Animation: geometry is tweened between layouts; nothing is re-created that did not change.
interface Geo {
  a0: number
  a1: number
  r0: number
  r1: number
  o: number
}
const frame = shallowRef<Map<string, Geo>>(new Map())
const drawn = shallowRef<Arc[]>([])
const animating = ref(false)
let raf = 0

function reducedMotion(): boolean {
  return typeof window !== 'undefined' && window.matchMedia
    ? window.matchMedia('(prefers-reduced-motion: reduce)').matches
    : false
}

const geoOf = (a: Arc, o = 1): Geo => ({ a0: a.a0, a1: a.a1, r0: a.r0, r1: a.r1, o })
const clampA = (a: number) => Math.min(TAU, Math.max(0, a))

/** Radius of a ring boundary, continued past the outer edge for arcs leaving the picture. */
function boundary(L: Layout, i: number): number {
  if (i <= 0) return L.radii[0]!
  const last = L.radii.length - 1
  if (i <= last) return L.radii[i]!
  const t = last > 0 ? L.radii[last]! - L.radii[last - 1]! : 20
  return L.radii[last]! + t * (i - last)
}

interface Mapper {
  enter(a: Arc): Geo
  exit(a: Arc, c: Geo): Geo
}

/**
 * How arcs move when the zoom changes between a node and one of its descendants: the chosen
 * branch opens to the full circle and the rest of its ring gives way at the edges.
 */
function zoomMapper(prev: Layout, next: Layout): Mapper | null {
  const inner = next.rootKey ? prev.byId.get(next.rootKey) : undefined
  if (inner) {
    const k = inner.ring
    const span = inner.a1 - inner.a0
    return {
      enter: (a) => ({
        a0: inner.a0 + (a.a0 / TAU) * span,
        a1: inner.a0 + (a.a1 / TAU) * span,
        r0: boundary(prev, k + a.ring - 1),
        r1: boundary(prev, k + a.ring),
        o: k + a.ring > prev.rings ? 0 : 1,
      }),
      exit: (a) => {
        const ring = a.ring - k
        return {
          a0: clampA(((a.a0 - inner.a0) / span) * TAU),
          a1: clampA(((a.a1 - inner.a0) / span) * TAU),
          r0: ring <= 0 ? next.radii[0]! : boundary(next, ring - 1),
          r1: ring <= 0 ? next.radii[0]! : boundary(next, ring),
          o: 0,
        }
      },
    }
  }
  const outer = prev.rootKey ? next.byId.get(prev.rootKey) : undefined
  if (outer) {
    const k = outer.ring
    const span = outer.a1 - outer.a0
    return {
      enter: (a) => {
        const ring = a.ring - k
        return {
          a0: clampA(((a.a0 - outer.a0) / span) * TAU),
          a1: clampA(((a.a1 - outer.a0) / span) * TAU),
          r0: ring <= 0 ? prev.radii[0]! : boundary(prev, ring - 1),
          r1: ring <= 0 ? prev.radii[0]! : boundary(prev, ring),
          o: 0,
        }
      },
      exit: (a) => ({
        a0: outer.a0 + (a.a0 / TAU) * span,
        a1: outer.a0 + (a.a1 / TAU) * span,
        r0: boundary(next, k + a.ring - 1),
        r1: boundary(next, k + a.ring),
        o: 0,
      }),
    }
  }
  return null
}

const ease = (t: number) => (t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2)
const lerp = (a: number, b: number, t: number) => a + (b - a) * t

function animate(from: Map<string, Geo>, to: Map<string, Geo>, ms: number, done: () => void) {
  cancelAnimationFrame(raf)
  animating.value = true
  const ids = [...to.keys()]
  const t0 = performance.now()
  const step = (t: number) => {
    const k = Math.min(1, (t - t0) / ms)
    const e = ease(k)
    const m = new Map<string, Geo>()
    for (const id of ids) {
      const f = from.get(id)!
      const g = to.get(id)!
      m.set(id, {
        a0: lerp(f.a0, g.a0, e),
        a1: lerp(f.a1, g.a1, e),
        r0: lerp(f.r0, g.r0, e),
        r1: lerp(f.r1, g.r1, e),
        o: lerp(f.o, g.o, e),
      })
    }
    frame.value = m
    if (k < 1) raf = requestAnimationFrame(step)
    else {
      animating.value = false
      done()
    }
  }
  raf = requestAnimationFrame(step)
}

const same = (a: Geo, b: Geo) =>
  Math.abs(a.a0 - b.a0) < 1e-4 &&
  Math.abs(a.a1 - b.a1) < 1e-4 &&
  Math.abs(a.r0 - b.r0) < 0.05 &&
  Math.abs(a.r1 - b.r1) < 0.05 &&
  Math.abs(a.o - b.o) < 0.01

function transition(next: Layout | null, prev: Layout | null | undefined) {
  if (!next) {
    cancelAnimationFrame(raf)
    animating.value = false
    drawn.value = []
    frame.value = new Map()
    return
  }
  const target = new Map(next.arcs.map((a) => [a.id, geoOf(a)]))
  const snap = () => {
    drawn.value = next.arcs
    frame.value = target
  }
  if (!prev || reducedMotion()) {
    cancelAnimationFrame(raf)
    animating.value = false
    return snap()
  }
  pulseChanges(prev, next)
  const zoomed = prev.rootKey !== next.rootKey
  const mapper = zoomed ? zoomMapper(prev, next) : null
  const cur = frame.value
  const from = new Map<string, Geo>()
  const to = new Map(target)
  for (const a of next.arcs) {
    const c = cur.get(a.id)
    from.set(a.id, c ?? (mapper ? mapper.enter(a) : geoOf(a, 0)))
  }
  const leaving: Arc[] = []
  for (const a of drawn.value) {
    if (target.has(a.id)) continue
    const c = cur.get(a.id)
    if (!c) continue
    leaving.push(a)
    from.set(a.id, c)
    to.set(a.id, mapper ? mapper.exit(a, c) : { ...c, o: 0 })
  }
  let moving = false
  for (const [id, g] of to) {
    if (!same(from.get(id)!, g)) {
      moving = true
      break
    }
  }
  if (!moving) {
    cancelAnimationFrame(raf)
    animating.value = false
    return snap()
  }
  drawn.value = leaving.length ? [...next.arcs, ...leaving] : next.arcs
  animate(from, to, zoomed ? ZOOM_MS : SETTLE_MS, snap)
}

watch(layout, (next, prev) => {
  transition(next, prev)
  void nextTick(applyPendingFocus)
})
onMounted(() => transition(layout.value, null))

const leavingIds = computed(() => {
  const L = layout.value
  return new Set(drawn.value.filter((a) => !L?.byId.has(a.id)).map((a) => a.id))
})

/** The arc's middle from the chart's top left, in pixels: where a pointer can reach it. */
function pointOf(a: Arc): string {
  const c = centroid(a.a0, a.a1, a.r0, a.r1)
  return `${Math.round(size.value.w / 2 + c.x)},${Math.round(size.value.h / 2 + c.y)}`
}

function dOf(id: string): string {
  const g = frame.value.get(id)
  return g ? arcPath(g.a0, g.a1, g.r0, g.r1) : ''
}
/** A stretch of a stacked arc, following the arc's geometry as it moves. */
function segD(id: string, s: Segment): string {
  const g = frame.value.get(id)
  if (!g) return ''
  const span = g.a1 - g.a0
  return arcPath(g.a0 + s.f0 * span, g.a0 + s.f1 * span, g.r0, g.r1)
}
const stacked = (a: Arc) => a.segments.length > 1
function opacityOf(id: string): number {
  return frame.value.get(id)?.o ?? 1
}

// Live changes ---------------------------------------------------------------------------------
const pulsing = ref<Set<string>>(new Set())
let pulseTimer: ReturnType<typeof setTimeout> | null = null
function pulseChanges(prev: Layout, next: Layout) {
  if (prev.rootKey !== next.rootKey || reducedMotion()) return
  const changed: string[] = []
  for (const a of next.arcs) {
    const p = prev.byId.get(a.id)
    if (p && p.state !== a.state) changed.push(a.id)
  }
  if (changed.length === 0) return
  pulsing.value = new Set(changed)
  if (pulseTimer) clearTimeout(pulseTimer)
  pulseTimer = setTimeout(() => (pulsing.value = new Set()), PULSE_MS)
}

// Labels ---------------------------------------------------------------------------------------
const fontEpoch = ref(0)
let ctx: CanvasRenderingContext2D | null | undefined
const widths = new Map<string, number>()
function measureText(s: string): number {
  let w = widths.get(s)
  if (w !== undefined) return w
  if (ctx === undefined) {
    try {
      ctx = document.createElement('canvas').getContext('2d')
    } catch {
      ctx = null
    }
  }
  if (ctx) {
    ctx.font = `500 ${FONT_PX}px "Instrument Sans Variable", ui-sans-serif, sans-serif`
    w = ctx.measureText(s).width
  } else w = s.length * FONT_PX * 0.58
  widths.set(s, w)
  return w
}

interface Label {
  id: string
  fit: LabelFit
  path?: string
  /** The id of the curved label's baseline, stable for its arc. */
  pathId?: string
  x?: number
  y?: number
  rotate?: number
  dim: boolean
  /** The fill under the label, which decides its ink. */
  on: LabelGround
}

const labels = computed<Label[]>(() => {
  void fontEpoch.value
  const L = layout.value
  if (!L) return []
  const out: Label[] = []
  for (const a of L.arcs) {
    // "+12" on a fold says little unless what is folded needs attention; its card says the rest.
    if (a.folded && (!isProblem(a.state) || a.quiet)) continue
    const text = a.node ? a.node.name : `+${a.folded!.members.length}`
    const fit = fitLabel(text, a, measureText, FONT_PX)
    if (fit.mode === 'none') continue
    const on = labelGround(a, labelExtent(fit, a, measureText, FONT_PX))
    const label: Label = { id: a.id, fit, dim: !arcMatches(a), on }
    if (fit.mode === 'curved') {
      label.path = curvedBaseline(a)
      label.pathId = `sb-lp-${idSafe(a.id)}`
    } else Object.assign(label, radialPlacement(a))
    out.push(label)
  }
  return out
})
watch(fontEpoch, () => widths.clear(), { flush: 'sync' })

/** An arc id as an element id: anything but letters, digits and dashes is spelled out. */
function idSafe(id: string): string {
  return id.replace(/[^A-Za-z0-9-]/g, (c) => `_${c.codePointAt(0)!.toString(16)}_`)
}
const labelStyle = (l: Label) =>
  l.on === 'mixed' ? undefined : { '--sb-colour': STATE_PRESENT[l.on].colour }

// Focus, selection and the keyboard ------------------------------------------------------------
const focusId = ref<string | null>(null)
const focusInside = ref(false)
const keyboard = ref(false)
let pendingFocus: string | 'first' | null = null

const tabbableId = computed(() => {
  const L = layout.value
  if (!L || L.arcs.length === 0) return null
  if (focusId.value && L.byId.has(focusId.value)) return focusId.value
  if (shared.selectedKey && L.byId.has(shared.selectedKey)) return shared.selectedKey
  return L.arcs[0]!.id
})

function elementOf(id: string): SVGElement | null {
  return wrap.value?.querySelector<SVGElement>(`[data-arc="${CSS.escape(id)}"]`) ?? null
}

function focusArc(id: string) {
  focusId.value = id
  void nextTick(() => elementOf(id)?.focus())
}

function applyPendingFocus() {
  const L = layout.value
  if (!pendingFocus || !L) return
  const id = pendingFocus === 'first' ? L.arcs[0]?.id : pendingFocus
  pendingFocus = null
  if (id && L.byId.has(id)) focusArc(id)
}

function current(): Arc | undefined {
  const L = layout.value
  const id = focusId.value ?? tabbableId.value
  return id ? L?.byId.get(id) : undefined
}

function zoomInto(a: Arc, viaKeyboard: boolean) {
  if (!a.node) return
  shared.select(a.node.key)
  if (viaKeyboard) pendingFocus = 'first'
  shared.zoomTo(a.node.key)
}

function zoomOut(viaKeyboard: boolean) {
  const was = shared.zoomOut()
  if (was && viaKeyboard) pendingFocus = was
}

/** Click and Space: selects. A fold stands for several nodes, so it lists them. */
function pick(a: Arc) {
  if (a.folded) return emit('fold', a)
  emit('fold', null)
  shared.select(a.node!.key)
}

/**
 * Double click and Enter: drills down. A branch zooms; a sensor or an empty node, with nothing
 * below it to draw, opens its page.
 */
function drill(a: Arc, viaKeyboard: boolean) {
  if (a.folded) {
    const parent = a.parentId ? layout.value?.byId.get(a.parentId) : undefined
    if (parent?.node) {
      emit('fold', null)
      zoomInto(parent, viaKeyboard)
    } else emit('fold', a)
    return
  }
  const n = a.node!
  emit('fold', null)
  if (n.kind !== 'sensor' && n.children.length > 0) return zoomInto(a, viaKeyboard)
  shared.select(n.key)
  void router.push({ name: n.kind, params: { id: n.id } })
}

function moveTo(a: Arc | undefined) {
  if (!a) return
  if (a.node) shared.select(a.node.key)
  focusArc(a.id)
}

function onKeydown(e: KeyboardEvent) {
  const L = layout.value
  keyboard.value = true
  if (!L) return
  const a = current()
  if (e.key === 'Escape') {
    if (shared.canZoomOut) {
      e.preventDefault()
      zoomOut(true)
    }
    return
  }
  if (!a) return
  const ring = byRing.value.get(a.ring) ?? []
  const i = ring.indexOf(a)
  switch (e.key) {
    case 'ArrowRight':
      e.preventDefault()
      moveTo(ring[(i + 1) % ring.length])
      break
    case 'ArrowLeft':
      e.preventDefault()
      moveTo(ring[(i - 1 + ring.length) % ring.length])
      break
    case 'ArrowUp': {
      e.preventDefault()
      moveTo(L.arcs.find((c) => c.parentId === a.id))
      break
    }
    case 'ArrowDown':
      e.preventDefault()
      if (a.parentId) moveTo(L.byId.get(a.parentId))
      break
    case 'Home':
      e.preventDefault()
      moveTo(ring[0])
      break
    case 'End':
      e.preventDefault()
      moveTo(ring[ring.length - 1])
      break
    case 'Enter':
      e.preventDefault()
      drill(a, true)
      break
    case ' ':
      e.preventDefault()
      pick(a)
      break
    case 'ContextMenu':
      e.preventDefault()
      openMenuFor(a)
      break
    case 'F10':
      if (e.shiftKey) {
        e.preventDefault()
        openMenuFor(a)
      }
      break
  }
}

function onArcFocus(a: Arc) {
  focusId.value = a.id
  focusInside.value = true
}

function onArcClick(a: Arc) {
  keyboard.value = false
  focusId.value = a.id
  pick(a)
}

// The context menu: one menu for the whole chart, pointed at the arc it was opened on.
// Held by key and looked up live: a change pushed while the menu is open (an incident opening,
// a pause ending) changes what it offers, as it does in the list.
const menuKey = ref<string | null>(null)
const menuNode = computed<TreeNode | null>(() => {
  void tree.built
  return menuKey.value ? (tree.node(menuKey.value) ?? null) : null
})
let menuArc: string | null = null
let menuActed = false
// Before any arc has been right-clicked the menu has no node; it offers nothing then, because
// it is never opened without one.
const menuSubject = computed<ActionSubject>(() =>
  menuNode.value
    ? subjectOf(menuNode.value, tree.built)
    : { kind: 'group', paused: false, actions: [] },
)

/** A right click selects what it was made on, so the panel and the menu speak of the same node. */
function onArcContext(e: MouseEvent, a: Arc) {
  focusId.value = a.id
  pick(a)
  // A fold has no actions of its own: it is only listed.
  if (!a.node) {
    e.preventDefault()
    return
  }
  menuKey.value = a.node.key
  menuArc = a.id
  menuActed = false
  hover.value = null
}

function onHubContext(e: MouseEvent) {
  if (!zoomNode.value) {
    e.preventDefault()
    return
  }
  shared.select(zoomNode.value.key)
  emit('fold', null)
  menuKey.value = zoomNode.value.key
  menuArc = null
  menuActed = false
}

function openMenuFor(a: Arc) {
  const el = elementOf(a.id)
  const box = wrap.value?.getBoundingClientRect()
  if (!el || !box) return
  const c = centroid(a.a0, a.a1, a.r0, a.r1)
  el.dispatchEvent(
    new MouseEvent('contextmenu', {
      bubbles: true,
      cancelable: true,
      clientX: box.left + size.value.w / 2 + c.x,
      clientY: box.top + size.value.h / 2 + c.y,
    }),
  )
}

function onMenuSelect(action: ActionId) {
  menuActed = true
  if (menuNode.value) void actions.run(action, targetOf(menuNode.value))
}

function onMenuOpen(open: boolean) {
  // Back to the arc, unless an action moved the focus on (a dialog, another page).
  if (!open && !menuActed && menuArc) {
    const id = menuArc
    setTimeout(() => elementOf(id)?.focus(), 0)
  }
}

// The hover and focus card ---------------------------------------------------------------------
const hover = ref<{ id: string; x: number; y: number } | null>(null)

function onArcPointer(e: PointerEvent, a: Arc) {
  const box = wrap.value?.getBoundingClientRect()
  if (!box) return
  hover.value = { id: a.id, x: e.clientX - box.left, y: e.clientY - box.top }
}

const card = computed(() => {
  const L = layout.value
  if (!L) return null
  let id: string | null = null
  let x = 0
  let y = 0
  if (hover.value && L.byId.has(hover.value.id)) {
    ;({ id, x, y } = hover.value)
  } else if (keyboard.value && focusInside.value && focusId.value && L.byId.has(focusId.value)) {
    id = focusId.value
    const a = L.byId.get(id)!
    const c = centroid(a.a0, a.a1, a.r0, a.r1)
    x = size.value.w / 2 + c.x
    y = size.value.h / 2 + c.y
  }
  if (!id || animating.value) return null
  const arc = L.byId.get(id)!
  const width = 272
  const left = x + 16 + width > size.value.w ? Math.max(4, x - 16 - width) : x + 16
  const top = Math.min(Math.max(4, y - 24), Math.max(4, size.value.h - 200))
  return { arc, left, top, width }
})

const cardPath = computed(() => {
  const n = card.value?.arc.node
  const built = tree.built
  return n && built ? pathOf(built.byKey, n) : []
})

const cardSuppressedBy = computed(() => {
  const n = card.value?.arc.node
  if (!n || n.kind !== 'sensor' || !n.data.status?.suppressed || !tree.built) return null
  return suppressors(tree.built, n)[0]?.name ?? null
})

// The hub --------------------------------------------------------------------------------------
const hubCounts = computed(() => {
  void tree.built
  return zoomNode.value ? zoomNode.value.counts : tree.totals
})
// The problems that need attention, then those a dependency explains, then the healthy: the
// suppressed are counted apart so that one dead switch does not read as forty problems.
const hubParts = computed(() => {
  const c = hubCounts.value
  const n = {
    down: c.down - c.suppressedDown,
    failure: c.failure - c.suppressedFailure,
    warning: c.warning,
    anomaly: c.anomaly,
    unknown: c.unknown,
    suppressed: c.suppressedDown + c.suppressedFailure,
    up: c.up,
  }
  return (['down', 'failure', 'warning', 'anomaly', 'unknown', 'suppressed', 'up'] as const)
    .filter((l) => n[l] > 0)
    .map((l) => ({
      level: l,
      n: n[l],
      present: l === 'suppressed' ? HANDLING_PRESENT.suppressed : LEVEL_PRESENT[l],
    }))
})
const zoomParentName = computed(() => {
  const z = zoomNode.value
  const p = z?.parentKey ? tree.node(z.parentKey) : null
  return p?.name ?? 'the whole tree'
})

/**
 * The centre zooms out when there is something above it. With a single probe there is not, and
 * the probe has no arc of its own, so the centre selects it instead: otherwise nothing would.
 */
const hubAction = computed<'zoom-out' | 'select' | null>(() => {
  if (shared.canZoomOut) return 'zoom-out'
  return zoomNode.value ? 'select' : null
})
const hubLabel = computed(() => {
  const z = zoomNode.value
  if (hubAction.value === 'zoom-out') return `Zoom out to ${zoomParentName.value}`
  if (hubAction.value === 'select' && z)
    return `Select ${KIND_LABEL[z.kind].toLowerCase()} ${z.name}`
  return undefined
})

function onHubClick() {
  if (hubAction.value === 'zoom-out') zoomOut(keyboard.value)
  else if (hubAction.value === 'select' && zoomNode.value) shared.select(zoomNode.value.key)
}

function arcClass(a: Arc) {
  return {
    'sb-dim': !arcMatches(a),
    'sb-pulse': pulsing.value.has(a.id),
    'sb-selected': a.node?.key === shared.selectedKey,
  }
}

const selectedId = computed(() => {
  const k = shared.selectedKey
  return k && frame.value.has(k) ? k : null
})
const moreArcs = computed(() =>
  animating.value ? [] : (layout.value?.arcs ?? []).filter((a) => a.more),
)
const viewBox = computed(
  () => `${-size.value.w / 2} ${-size.value.h / 2} ${size.value.w} ${size.value.h}`,
)
const treeLabel = computed(() =>
  zoomNode.value
    ? `Overview of ${KIND_LABEL[zoomNode.value.kind].toLowerCase()} ${zoomNode.value.name}`
    : 'Overview of the whole tree',
)
</script>

<template>
  <div ref="wrap" class="relative h-full min-h-0 w-full" @pointerdown="keyboard = false">
    <NodeMenu
      mode="context"
      :subject="menuSubject"
      :label="menuNode?.name ?? ''"
      @select="onMenuSelect"
      @open="onMenuOpen"
    >
      <div class="absolute inset-0">
        <svg
          v-if="size.w > 0"
          :viewBox="viewBox"
          :width="size.w"
          :height="size.h"
          class="block select-none"
          :class="{ 'sb-moving': animating }"
          role="tree"
          :aria-label="treeLabel"
          data-testid="sunburst"
          @keydown="onKeydown"
          @focusout="focusInside = false"
          @pointerleave="hover = null"
        >
          <StatePatterns />
          <g>
            <template v-for="a in drawn" :key="a.id">
              <!-- A container's share of each state: drawn under the arc, which stays the one
                   item to point at, focus and name. -->
              <template v-if="stacked(a)">
                <path
                  v-for="(s, i) in a.segments"
                  :key="i"
                  :d="segD(a.id, s)"
                  :fill="`url(#sb-fill-${s.state})`"
                  class="sb-seg pointer-events-none"
                  :class="[arcClass(a), s.quiet ? 'sb-quiet' : '']"
                  :style="{
                    '--sb-colour': STATE_PRESENT[s.state].colour,
                    opacity: opacityOf(a.id),
                  }"
                  :data-state="s.state"
                  data-testid="arc-segment"
                  aria-hidden="true"
                />
              </template>
              <path
                :d="dOf(a.id)"
                :fill="stacked(a) ? 'transparent' : `url(#sb-fill-${a.state})`"
                class="sb-arc"
                :class="[arcClass(a), stacked(a) ? 'sb-stacked' : a.quiet ? 'sb-quiet' : '']"
                :style="{
                  '--sb-colour': STATE_PRESENT[a.state].colour,
                  opacity: opacityOf(a.id),
                }"
                :data-arc="a.id"
                :data-state="a.state"
                :data-quiet="a.quiet ? '' : undefined"
                :data-point="pointOf(a)"
                data-testid="arc"
                :role="leavingIds.has(a.id) ? undefined : 'treeitem'"
                :aria-hidden="leavingIds.has(a.id) ? 'true' : undefined"
                :aria-label="names.get(a.id)"
                :aria-level="a.ring"
                :aria-setsize="a.setSize"
                :aria-posinset="a.pos"
                :aria-expanded="
                  a.node && a.node.kind !== 'sensor' && a.node.children.length ? a.open : undefined
                "
                :aria-selected="a.node?.key === shared.selectedKey"
                :tabindex="a.id === tabbableId ? 0 : -1"
                @click="onArcClick(a)"
                @dblclick="drill(a, false)"
                @focus="onArcFocus(a)"
                @pointermove="onArcPointer($event, a)"
                @contextmenu="onArcContext($event, a)"
              />
            </template>
          </g>
          <g aria-hidden="true" class="pointer-events-none">
            <path
              v-for="a in moreArcs"
              :key="`more-${a.id}`"
              :d="arcPath(a.a0 + 0.004, a.a1 - 0.004, a.r1 + 2, a.r1 + 5)"
              class="sb-more"
            />
          </g>
          <g v-if="!animating" aria-hidden="true" class="sb-labels pointer-events-none">
            <template v-for="l in labels" :key="l.id">
              <!-- Browsers do not reliably lay a textPath out again when the path it follows
                   changes, so a label whose baseline moves is drawn afresh, and its baseline's id
                   belongs to its arc rather than to its place in the list. -->
              <template v-if="l.fit.mode === 'curved'">
                <path :id="l.pathId" :key="`p${l.path}`" :d="l.path" fill="none" />
                <text
                  :key="`t${l.path}`"
                  class="sb-label"
                  :class="l.dim ? 'sb-dim' : ''"
                  :data-on="l.on"
                  :style="labelStyle(l)"
                  dominant-baseline="central"
                >
                  <textPath :href="`#${l.pathId}`" startOffset="50%" text-anchor="middle">
                    {{ l.fit.text }}
                  </textPath>
                </text>
              </template>
              <text
                v-else
                class="sb-label"
                :class="l.dim ? 'sb-dim' : ''"
                :data-on="l.on"
                :style="labelStyle(l)"
                :transform="`translate(${l.x} ${l.y}) rotate(${l.rotate})`"
                text-anchor="middle"
                dominant-baseline="central"
              >
                {{ l.fit.text }}
              </text>
            </template>
          </g>
          <path
            v-if="selectedId"
            :d="dOf(selectedId)"
            class="sb-selection pointer-events-none"
            aria-hidden="true"
          />
          <g
            v-if="keyboard && focusInside && focusId && frame.has(focusId)"
            aria-hidden="true"
            class="pointer-events-none"
          >
            <path :d="dOf(focusId)" class="sb-focus-halo" />
            <path :d="dOf(focusId)" class="sb-focus" data-testid="sunburst-focus" />
          </g>
        </svg>

        <!-- The hub: what the centre stands for, in words, and the way back out. -->
        <div
          v-if="layout"
          class="absolute flex flex-col items-center justify-center rounded-full text-center"
          :style="{
            width: `${hubRadius * 2 - 8}px`,
            height: `${hubRadius * 2 - 8}px`,
            left: `${size.w / 2 - hubRadius + 4}px`,
            top: `${size.h / 2 - hubRadius + 4}px`,
          }"
          data-testid="sunburst-hub"
          @contextmenu="onHubContext"
        >
          <component
            :is="hubAction ? 'button' : 'div'"
            class="flex h-full w-full flex-col items-center justify-center gap-0.5 rounded-full px-2"
            :class="{
              'hover:bg-accent/60': hubAction,
              'bg-accent/60': hubAction === 'select' && zoomNode?.key === shared.selectedKey,
            }"
            :aria-label="hubLabel"
            :aria-pressed="
              hubAction === 'select' ? zoomNode?.key === shared.selectedKey : undefined
            "
            :title="hubAction === 'zoom-out' ? `${hubLabel} (Escape)` : hubLabel"
            data-testid="hub-button"
            @click="onHubClick()"
          >
            <span class="font-label">{{
              zoomNode ? KIND_LABEL[zoomNode.kind] : 'Everything'
            }}</span>
            <span
              class="max-w-full truncate font-semibold"
              :title="zoomNode?.name"
              data-testid="hub-name"
              >{{ zoomNode ? zoomNode.name : 'All probes' }}</span
            >
            <span class="text-muted-foreground font-mono text-[0.82rem]"
              >{{ hubCounts.total }} sensors</span
            >
            <span
              class="flex max-w-full flex-wrap justify-center gap-x-1.5 font-mono text-[0.82rem]"
              data-testid="hub-counts"
            >
              <span
                v-for="p in hubParts"
                :key="p.level"
                class="inline-flex items-center gap-0.5"
                :style="{ color: p.present.colour }"
                :data-testid="`hub-${p.level}`"
              >
                <Glyph :name="p.present.glyph" :colour="p.present.colour" class="!size-3" />{{ p.n
                }}<span class="sr-only"> {{ p.present.label }}</span>
              </span>
            </span>
            <ZoomOut
              v-if="shared.canZoomOut"
              class="text-muted-foreground mt-0.5 size-3.5"
              aria-hidden="true"
            />
          </component>
        </div>
      </div>
    </NodeMenu>

    <!-- What is under the pointer or the keyboard focus. -->
    <div
      v-if="card"
      class="bg-popover text-popover-foreground border-border pointer-events-none absolute z-10 rounded-md border p-2.5 shadow-lg"
      :style="{ left: `${card.left}px`, top: `${card.top}px`, width: `${card.width}px` }"
      data-testid="sunburst-card"
      aria-hidden="true"
    >
      <NodeFacts
        v-if="card.arc.node"
        :node="card.arc.node"
        :state="card.arc.state"
        :path="cardPath"
        :kinds="catalog.kindByName"
        :channel-names="catalog.channelNames"
        :now="now"
        :suppressed-by="cardSuppressedBy"
      />
      <div v-else class="flex flex-col gap-1">
        <div class="font-label">Folded</div>
        <div class="font-semibold">{{ names.get(card.arc.id) }}</div>
        <div class="text-muted-foreground text-[0.85rem]">
          Too many to draw one by one at this size. Click to list them, double-click to zoom in.
        </div>
      </div>
    </div>
  </div>
</template>

<style>
.sb-arc,
.sb-seg {
  stroke: var(--background);
  stroke-width: 1;
  outline: none;
  transition: opacity 0.2s;
}
.sb-arc {
  cursor: pointer;
  /* A double tap drills down; it must not zoom the page. */
  touch-action: manipulation;
}
/* The tween sets the opacity itself on every frame; a CSS transition restarted on hundreds of
 * arcs per frame costs more than the drawing does. The transition is for dimming only. */
.sb-moving .sb-arc,
.sb-moving .sb-seg {
  transition: none;
}
/* On the light background some status colours are too pale to stand out on their own; a
 * darker edge of the same hue keeps every arc's outline at 3:1 or more. */
:root:not(.dark) .sb-arc,
:root:not(.dark) .sb-seg {
  stroke: color-mix(in oklch, var(--sb-colour), var(--foreground) 45%);
}
/* A container's state segments are one node: they get no edges of their own, which would read as
 * borders between separate nodes. The container's arc, drawn over them with no fill, outlines the
 * node as a whole; on the light background in a neutral ink, since it spans several states. */
.sb-seg,
:root:not(.dark) .sb-seg {
  stroke: none;
}
:root:not(.dark) .sb-arc.sb-stacked {
  stroke: color-mix(in oklch, var(--muted-foreground), var(--foreground) 45%);
}
.sb-arc[data-state='empty'] {
  stroke: var(--muted-foreground);
  stroke-dasharray: 3 2;
}
/* Suppressed by a dependency: the same state and pattern, faint, so the failure that explains
 * them stands out. */
.sb-quiet {
  fill-opacity: 0.4;
}
.sb-arc.sb-dim,
.sb-seg.sb-dim,
.sb-label.sb-dim {
  opacity: 0.22 !important;
}
.sb-mark {
  stroke: var(--background);
  stroke-opacity: 0.55;
  fill: none;
}
.sb-mark-fill {
  fill: var(--background);
  fill-opacity: 0.55;
  stroke: none;
}
/* Label ink is chosen for the fill beneath it (docs/overview.md, contrast). Where the ink reads
 * on the plain fill, the halo is the fill's own colour: it only hides the pattern round the
 * letters and is not seen. Where the label crosses segments of different states, a thin halo of
 * the page colour carries the contrast. */
.sb-label {
  --sb-ink: var(--foreground);
  --sb-halo: var(--background);
  fill: var(--sb-ink);
  stroke: var(--sb-halo);
  stroke-width: 2px;
  stroke-linejoin: round;
  paint-order: stroke;
  font-size: 11px;
  font-weight: 500;
}
:root:not(.dark)
  .sb-label:is([data-on='up'], [data-on='warning'], [data-on='paused'], [data-on='empty']) {
  --sb-halo: var(--sb-colour);
}
:root:not(.dark)
  .sb-label:is([data-on='unknown'], [data-on='down'], [data-on='failure'], [data-on='anomaly']) {
  --sb-ink: var(--background);
  --sb-halo: var(--sb-colour);
}
.dark .sb-label:not([data-on='mixed']) {
  --sb-ink: var(--background);
  --sb-halo: var(--sb-colour);
}
.dark .sb-label[data-on='empty'] {
  --sb-ink: var(--foreground);
}
.sb-more {
  fill: var(--muted-foreground);
}
.sb-selection {
  fill: none;
  stroke: var(--primary);
  stroke-width: 2.5;
}
.sb-focus-halo {
  fill: none;
  stroke: var(--background);
  stroke-width: 6;
}
.sb-focus {
  fill: none;
  stroke: var(--ring);
  stroke-width: 3;
}
.sb-pulse {
  animation: sb-pulse 1.2s ease-out 1;
}
@keyframes sb-pulse {
  0% {
    filter: brightness(1.5) saturate(1.3);
  }
  100% {
    filter: none;
  }
}
@media (prefers-reduced-motion: reduce) {
  .sb-pulse {
    animation: none;
  }
}
</style>
