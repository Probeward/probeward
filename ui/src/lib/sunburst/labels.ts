/**
 * Whether and how a name fits on an arc. Pure: the caller passes a function that measures text
 * in the font it draws with.
 *
 * A label runs along the arc (curved) or across the ring (radial), whichever holds the whole
 * name; failing both, it is shortened with an ellipsis in the roomier direction, and dropped
 * when fewer than `MIN_CHARS` characters would remain. A label never runs past its arc.
 *
 * A name loses its end ("Storage and…"), except a host name: one word with digits, dots,
 * dashes or underscores. Host names in one place tend to share their start and differ at the
 * end (sw-ho-acc-03, sw-ho-acc-04), so a host name loses its middle instead ("sw-h…-03").
 */
import type { ArcState, Segment } from './layout'

export type LabelMode = 'curved' | 'radial' | 'none'

export interface LabelFit {
  mode: LabelMode
  text: string
}

export interface ArcBox {
  a0: number
  a1: number
  r0: number
  r1: number
}

export type Measure = (text: string) => number

/** Characters of the name that must remain before the ellipsis for a label to be worth it. */
export const MIN_CHARS = 3
const ELLIPSIS = '…'

/** At most this many characters are kept from the end of a host name. */
const TAIL_CHARS = 4

/** `text` with only `kept` of its characters and an ellipsis, as `shorten` cuts it. */
function cut(text: string, kept: number, middle: boolean): string {
  // With only a few characters left, the start says more than a start and an end.
  if (!middle || kept < 6) return text.slice(0, kept).trimEnd() + ELLIPSIS
  const tail = Math.min(TAIL_CHARS, Math.floor(kept / 2))
  return text.slice(0, kept - tail) + ELLIPSIS + text.slice(text.length - tail)
}

/** The longest shortening of `text` that fits in `width`, or null when too little would remain. */
export function shorten(text: string, width: number, measure: Measure): string | null {
  if (measure(text) <= width) return text
  // A host name: one word with digits or separators in it.
  const middle = !/\s/.test(text) && /[\d._-]/.test(text)
  let lo = 0
  let hi = text.length - 1
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2)
    if (measure(cut(text, mid, middle)) <= width) lo = mid
    else hi = mid - 1
  }
  if (lo < MIN_CHARS) return null
  const out = cut(text, lo, middle)
  return out.replace(ELLIPSIS, '').trim().length >= MIN_CHARS ? out : null
}

export function fitLabel(
  text: string,
  box: ArcBox,
  measure: Measure,
  fontPx: number,
  pad = 4,
): LabelFit {
  const none: LabelFit = { mode: 'none', text: '' }
  if (!text) return none
  const span = box.a1 - box.a0
  const thickness = box.r1 - box.r0
  const mid = (box.r0 + box.r1) / 2
  const line = fontPx * 1.25
  // Along the arc: the ring must be one line thick; the length is the arc at its middle.
  const along = thickness >= line + pad ? Math.min(span, Math.PI * 1.5) * mid - 2 * pad : 0
  // Across the ring: the arc's inner edge must be one line wide.
  const across = span * (box.r0 + pad) >= line ? thickness - 2 * pad : 0
  const width = measure(text)
  if (width <= along) return { mode: 'curved', text }
  if (width <= across) return { mode: 'radial', text }
  const mode: LabelMode = along >= across ? 'curved' : 'radial'
  const room = Math.max(along, across)
  if (room <= 0) return none
  const short = shorten(text, room, measure)
  return short ? { mode, text: short } : none
}

const TAU = Math.PI * 2

/** Normalises an angle into [0, 2π). */
function norm(a: number): number {
  return ((a % TAU) + TAU) % TAU
}

/**
 * The baseline of a curved label: an arc at the ring's middle, run anticlockwise on the lower
 * half so the text is never upside down. Returns an SVG path for `<textPath>`.
 */
export function curvedBaseline(box: ArcBox): string {
  const span = Math.min(box.a1 - box.a0, Math.PI * 1.5)
  const centre = (box.a0 + box.a1) / 2
  const a0 = centre - span / 2
  const a1 = centre + span / 2
  const m = norm(centre)
  const lower = m > Math.PI / 2 && m < (3 * Math.PI) / 2
  // The text is drawn with a central baseline, so the path runs along the ring's middle.
  const r = (box.r0 + box.r1) / 2
  const f = (n: number) => (Math.round(n * 100) / 100).toString()
  const pt = (a: number) => `${f(r * Math.sin(a))} ${f(-r * Math.cos(a))}`
  const large = span > Math.PI ? 1 : 0
  return lower
    ? `M${pt(a1)}A${f(r)} ${f(r)} 0 ${large} 0 ${pt(a0)}`
    : `M${pt(a0)}A${f(r)} ${f(r)} 0 ${large} 1 ${pt(a1)}`
}

/** Where a radial label sits and how it turns, reading outwards on the right, inwards on the left. */
export function radialPlacement(box: ArcBox): { x: number; y: number; rotate: number } {
  const a = (box.a0 + box.a1) / 2
  const r = (box.r0 + box.r1) / 2
  const deg = (norm(a) * 180) / Math.PI
  return {
    x: r * Math.sin(a),
    y: -r * Math.cos(a),
    rotate: deg <= 180 ? deg - 90 : deg + 90,
  }
}

/** What lies under a label: one state, or several on a stacked arc. */
export type LabelGround = ArcState | 'mixed'

/**
 * The fill under a label, so the ink can be chosen for it. A label sits round the middle of
 * its arc and covers `extent` radians; on a stacked arc it may cross segments of different
 * states, and the ground is then `mixed`.
 */
export function labelGround(
  arc: ArcBox & { state: ArcState; segments: readonly Segment[] },
  extent: number,
): LabelGround {
  // A faint (quiet) fill is mostly page: the ink with a page-coloured halo reads on it.
  const ground = (s: Segment): LabelGround => (s.quiet ? 'mixed' : s.state)
  if (arc.segments.length <= 1) return arc.segments[0] ? ground(arc.segments[0]) : arc.state
  const span = arc.a1 - arc.a0
  if (span <= 0) return arc.state
  const half = Math.min(0.5, extent / span / 2)
  const under = new Set<LabelGround>()
  for (const s of arc.segments) if (s.f1 > 0.5 - half && s.f0 < 0.5 + half) under.add(ground(s))
  return under.size === 1 ? [...under][0]! : 'mixed'
}

/** The angle a label covers: its length along the arc, or one line's height across the ring. */
export function labelExtent(
  fit: LabelFit,
  box: ArcBox,
  measure: Measure,
  fontPx: number,
  pad = 4,
): number {
  if (fit.mode === 'curved') return measure(fit.text) / ((box.r0 + box.r1) / 2)
  if (fit.mode === 'radial') return (fontPx * 1.25) / (box.r0 + pad)
  return 0
}
