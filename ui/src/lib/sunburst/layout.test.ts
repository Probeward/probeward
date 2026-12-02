import { describe, expect, it } from 'vitest'
import { generateTree, sampleTree, status, treeFrom, ups, type Spec } from '@/lib/testData'
import { applyStatus, buildTree, nodeKey } from '@/lib/treeModel'
import {
  allocate,
  arcPath,
  arcStateOf,
  FOLD_PX,
  heightOf,
  layoutSunburst,
  MAX_RINGS,
  PROBLEM_MIN_PX,
  segmentsOf,
  type Arc,
  type Layout,
} from './layout'

const TAU = Math.PI * 2
const OPTS = { radius: 300, hubRadius: 60 }

function arcOf(l: Layout, id: string): Arc {
  const a = l.byId.get(id)
  if (!a) throw new Error(`no arc ${id}`)
  return a
}
const span = (a: Arc) => a.a1 - a.a0
/** Arc length at the middle of the arc's ring, in pixels. */
const length = (a: Arc) => span(a) * ((a.r0 + a.r1) / 2)

function layout(specs: Spec[], opts: Partial<Parameters<typeof layoutSunburst>[2]> = {}) {
  const t = buildTree(treeFrom(specs))
  return { tree: t, l: layoutSunburst(t.roots, null, { ...OPTS, ...opts }) }
}

describe('allocate', () => {
  it('splits by weight when no minimum applies', () => {
    expect(allocate(10, [1, 3], [0, 0])).toEqual([2.5, 7.5])
  })

  it('lifts a small item to its minimum and shares the rest by weight', () => {
    const s = allocate(10, [1, 99, 100], [2, 0, 0])
    expect(s[0]).toBeCloseTo(2)
    expect(s[1]! / s[2]!).toBeCloseTo(0.99)
    expect(s.reduce((a, b) => a + b)).toBeCloseTo(10)
  })

  it('falls back to weights when the minimums cannot all fit', () => {
    expect(allocate(3, [1, 1, 1, 1], [1, 1, 1, 1])).toEqual([0.75, 0.75, 0.75, 0.75])
  })
})

describe('the sunburst layout', () => {
  it('puts probes, groups, devices and sensors on rings one to four', () => {
    const t = buildTree(sampleTree())
    const l = layoutSunburst(t.roots, null, OPTS)
    expect(l.rings).toBe(4)
    expect(arcOf(l, nodeKey('probe', 'p')).ring).toBe(1)
    expect(arcOf(l, nodeKey('group', 'g1')).ring).toBe(2)
    expect(arcOf(l, nodeKey('device', 'd1')).ring).toBe(3)
    expect(arcOf(l, nodeKey('sensor', 's1')).ring).toBe(4)
    expect(l.radii[0]).toBeGreaterThanOrEqual(OPTS.hubRadius)
    expect(l.radii[4]).toBeCloseTo(OPTS.radius)
  })

  it('sizes arcs by the number of sensors below', () => {
    const { l } = layout([
      { name: 'A', children: [{ name: 'a1', sensors: ups(30) }] },
      { name: 'B', children: [{ name: 'b1', sensors: ups(10) }] },
    ])
    expect(span(arcOf(l, 'group:A')) / span(arcOf(l, 'group:B'))).toBeCloseTo(3)
    expect(span(arcOf(l, 'probe:p'))).toBeCloseTo(TAU)
    // Children fill their parent exactly.
    const a = arcOf(l, 'group:A')
    const d = arcOf(l, 'device:a1')
    expect([d.a0, d.a1]).toEqual([a.a0, a.a1])
  })

  it('gives a small broken branch a minimum visible angle', () => {
    const { l } = layout([
      { name: 'Big', sensors: ups(5000) },
      { name: 'Small', sensors: [status({ health: 'down' })] },
    ])
    const small = arcOf(l, 'device:Small')
    expect(small.state).toBe('down')
    expect(length(small)).toBeGreaterThanOrEqual(PROBLEM_MIN_PX - 1e-9)
    // Proportionally it would be 1/5001 of the circle, far below a pixel.
    expect(span(small)).toBeGreaterThan((TAU / 5001) * 10)
  })

  it('folds sensors too thin to see into one arc per state, sized by count', () => {
    const warn = (n: number) => Array.from({ length: n }, () => status({ health: 'warning' }))
    // 3,000 healthy sensors on a ring of about 1,600 pixels: each is under the threshold. The
    // 40 warnings get their minimum width and stay one arc each.
    const few = layout([{ name: 'huge', sensors: [...ups(3000), ...warn(40)] }]).l
    const ring = few.arcs.filter((a) => a.ring === 3)
    expect(ring.filter((a) => a.state === 'warning' && !a.folded)).toHaveLength(40)
    const up = ring.filter((a) => a.state === 'up')
    expect(up).toHaveLength(1)
    expect(up[0]!.folded!.members).toHaveLength(3000)
    expect(up[0]!.folded!.kind).toBe('sensor')

    // When the warnings cannot all have their minimum, they fold too, sized by count.
    const many = layout([{ name: 'huge', sensors: [...ups(3000), ...warn(1000)] }]).l
    const folded = many.arcs.filter((a) => a.ring === 3)
    expect(folded.map((a) => [a.state, a.folded?.members.length])).toEqual([
      ['warning', 1000],
      ['up', 3000],
    ])
    expect(span(folded[1]!) / span(folded[0]!)).toBeCloseTo(3)
  })

  it('decides folding in pixels of arc length, so zooming in or a larger chart unfolds', () => {
    const specs: Spec[] = [{ name: 'dev', sensors: ups(400) }]
    const small = layout(specs, { radius: 200, hubRadius: 40 }).l
    const large = layout(specs, { radius: 900, hubRadius: 40 }).l
    const sensorArcs = (l: Layout) => l.arcs.filter((a) => a.ring === 3)
    expect(sensorArcs(small).every((a) => a.folded)).toBe(true)
    expect(sensorArcs(large).some((a) => a.folded)).toBe(false)
    for (const a of sensorArcs(large)) expect(length(a)).toBeGreaterThanOrEqual(FOLD_PX)
  })

  it('zooming to a device gives its sensors the whole circle', () => {
    const tree = buildTree(
      treeFrom([{ name: 'G', children: [{ name: 'dev', sensors: ups(200) }] }]),
    )
    const zoom = tree.byKey.get('device:dev')!
    const l = layoutSunburst(tree.roots, zoom, { radius: 300, hubRadius: 60 })
    expect(l.rootKey).toBe('device:dev')
    expect(l.rings).toBe(1)
    const ring = l.arcs.filter((a) => a.ring === 1)
    expect(ring).toHaveLength(200)
    expect(ring[0]!.a0).toBe(0)
    expect(ring.at(-1)!.a1).toBeCloseTo(TAU)
  })

  it('draws a bounded number of rings and marks what lies deeper', () => {
    let deep: Spec = { name: 'leaf', sensors: ups(2) }
    for (let i = 7; i >= 1; i--) deep = { name: `level-${i}`, children: [deep] }
    const { tree, l } = layout([deep])
    expect(l.rings).toBe(MAX_RINGS)
    const outer = l.arcs.filter((a) => a.ring === MAX_RINGS)
    expect(outer).toHaveLength(1)
    expect(outer[0]!.more).toBe(true)
    expect(outer[0]!.open).toBe(false)
    expect(heightOf(tree.roots[0]!)).toBe(9)
  })

  it('shows an empty group, a device with no sensors and an all-paused branch', () => {
    const { l } = layout([
      { name: 'Empty', children: [] },
      { name: 'Bare', sensors: [] },
      { name: 'Quiet', paused: true, children: [{ name: 'q1', paused: true, sensors: ups(3) }] },
      { name: 'Busy', sensors: ups(3) },
    ])
    const empty = arcOf(l, 'group:Empty')
    const bare = arcOf(l, 'device:Bare')
    expect(empty.state).toBe('empty')
    expect(bare.state).toBe('empty')
    // A node with no sensors counts as one, so it is as wide as a one-sensor branch.
    expect(span(empty)).toBeCloseTo(TAU / 8)
    expect(span(bare)).toBeCloseTo(TAU / 8)
    expect(arcOf(l, 'group:Quiet').state).toBe('paused')
    expect(arcOf(l, 'device:q1').state).toBe('paused')
    expect(arcOf(l, 'device:q1/s0'.replace('device:', 'sensor:')).state).toBe('paused')
  })

  it('keeps branches in tree order and in place when a status changes', () => {
    const t = buildTree(generateTree(2000))
    const before = layoutSunburst(t.roots, null, OPTS)
    // A sensor deep in a large branch goes down: only its own branch changes size, if at all.
    const victim = [...t.byKey.values()].find((n) => n.kind === 'sensor' && arcStateOf(n) === 'up')!
    applyStatus(t, victim.id, status({ health: 'down' }))
    const after = layoutSunburst(t.roots, null, OPTS)
    // Sensors sort by state within their device, so only branches are expected to keep order.
    const ids = (l: Layout) =>
      l.arcs.filter((a) => a.node && a.node.kind !== 'sensor').map((a) => a.id)
    const common = ids(before).filter((id) => after.byId.has(id))
    expect(ids(after).filter((id) => before.byId.has(id))).toEqual(common)
    // The sites, which hold the same number of sensors as before, have not moved.
    for (const a of before.arcs.filter((x) => x.ring === 2))
      expect(arcOf(after, a.id).a0).toBeCloseTo(a.a0, 2)
  })

  it('with problems only, healthy branches shrink and stop at their own ring', () => {
    const specs: Spec[] = [
      { name: 'Fine', children: [{ name: 'f1', sensors: ups(200) }] },
      {
        name: 'Broken',
        children: [{ name: 'b1', sensors: [status({ health: 'down' }), ...ups(9)] }],
      },
    ]
    const normal = layout(specs).l
    const problems = layout(specs, { problemsOnly: true }).l
    expect(span(arcOf(normal, 'group:Fine'))).toBeGreaterThan(span(arcOf(normal, 'group:Broken')))
    expect(span(arcOf(problems, 'group:Broken'))).toBeGreaterThan(
      span(arcOf(problems, 'group:Fine')),
    )
    expect(arcOf(problems, 'group:Fine').collapsed).toBe(true)
    expect(problems.byId.has('device:f1')).toBe(false)
    expect(problems.byId.has('device:b1')).toBe(true)
  })

  it('keeps the number of arcs bounded on a large estate', () => {
    const t = buildTree(generateTree(50_000))
    const l = layoutSunburst(t.roots, null, OPTS)
    // A ring of radius 300 has under 1,900 pixels; folding keeps arcs to what can be seen.
    expect(l.arcs.length).toBeLessThan(2500)
    const sensors = l.arcs
      .filter((a) => a.node?.kind === 'sensor' || a.folded?.kind === 'sensor')
      .reduce((n, a) => n + (a.folded ? a.folded.sensors : 1), 0)
    const drawnDevices = l.arcs.filter((a) => a.node?.kind === 'device')
    expect(sensors).toBe(drawnDevices.reduce((n, a) => n + a.node!.counts.total, 0))
  })

  it('numbers siblings for assistive technology', () => {
    const t = buildTree(sampleTree())
    const l = layoutSunburst(t.roots, null, OPTS)
    const g1 = arcOf(l, 'group:g1')
    const g2 = arcOf(l, 'group:g2')
    expect([g1.pos, g1.setSize, g2.pos, g2.setSize]).toEqual([1, 2, 2, 2])
    expect(g1.parentId).toBe('probe:p')
  })
})

describe('stacked arcs', () => {
  const down = () => status({ health: 'down' })
  const warn = () => status({ health: 'warning' })
  const fails = () => status({ freshness: 'collection_failure' })
  const segs = (a: Arc) => a.segments.map((s) => s.state)
  /** A segment's length in pixels along the middle of its arc's ring. */
  const segLength = (a: Arc, i: number) =>
    (a.segments[i]!.f1 - a.segments[i]!.f0) * span(a) * ((a.r0 + a.r1) / 2)

  function contiguous(a: Arc) {
    expect(a.segments[0]!.f0).toBe(0)
    expect(a.segments.at(-1)!.f1).toBe(1)
    for (let i = 1; i < a.segments.length; i++)
      expect(a.segments[i]!.f0).toBeCloseTo(a.segments[i - 1]!.f1, 10)
  }

  it('gives anomalies their own segment, after warnings and before the healthy', () => {
    const anomalous = () =>
      status({ anomalies: [{ channel: 'in_bps', breach: 'below', since: '2026-12-01T10:00:00Z' }] })
    const { l } = layout(
      [
        {
          name: 'G',
          children: [
            { name: 'a', sensors: [...ups(30), warn(), anomalous(), anomalous()] },
            { name: 'b', sensors: [...ups(30), anomalous()] },
          ],
        },
      ],
      { maxRings: 2 },
    )
    const g = arcOf(l, 'group:G')
    expect(arcStateOf(g.node!)).toBe('warning')
    expect(segs(g)).toEqual(['warning', 'anomaly', 'up'])
    contiguous(g)
  })

  it('splits a container by state, sized by sensors, summing to its span', () => {
    // Two rings, so the devices are not drawn and the group's segments come from its counts.
    const { l } = layout(
      [
        {
          name: 'G',
          children: [
            { name: 'a', sensors: [...ups(40), down()] },
            { name: 'b', sensors: [...ups(40), ...Array.from({ length: 19 }, warn)] },
          ],
        },
      ],
      { maxRings: 2 },
    )
    const g = arcOf(l, 'group:G')
    expect(segs(g)).toEqual(['down', 'warning', 'up'])
    contiguous(g)
    // Proportional where no minimum binds: 80 up to 19 warning.
    const share = (i: number) => g.segments[i]!.f1 - g.segments[i]!.f0
    expect(share(2) / share(1)).toBeCloseTo(80 / 19, 1)
    // The one down sensor is far under a pixel by share, but keeps the problem minimum.
    expect(segLength(g, 0)).toBeGreaterThanOrEqual(PROBLEM_MIN_PX - 1e-6)
    // The probe ring holds the same shares.
    expect(segs(arcOf(l, 'probe:p'))).toEqual(['down', 'warning', 'up'])
  })

  it('puts the worst state first when the children are not drawn, whatever the tree order', () => {
    const a = layout(
      [
        { name: 'x', sensors: ups(5) },
        { name: 'y', sensors: [warn(), fails(), down()] },
      ],
      { maxRings: 1 },
    ).l
    const b = layout(
      [
        { name: 'y', sensors: [down(), fails(), warn()] },
        { name: 'x', sensors: ups(5) },
      ],
      { maxRings: 1 },
    ).l
    for (const l of [a, b])
      expect(segs(arcOf(l, 'probe:p'))).toEqual(['down', 'failure', 'warning', 'up'])
  })

  it("lines a group's segments up with its children when they are drawn", () => {
    // A healthy site before a broken one: the red belongs under the broken one, not at the start.
    const { l } = layout([
      {
        name: 'Websites',
        children: [
          { name: 'fine', sensors: ups(1) },
          { name: 'broken', sensors: [down()] },
        ],
      },
      { name: 'Local', children: [{ name: 'srv', sensors: ups(6) }] },
    ])
    const g = arcOf(l, 'group:Websites')
    expect(segs(g)).toEqual(['up', 'down'])
    contiguous(g)
    const at = (a: Arc, f: number) => a.a0 + f * span(a)
    const broken = arcOf(l, 'device:broken')
    expect(at(g, g.segments[1]!.f0)).toBeCloseTo(broken.a0, 10)
    expect(at(g, g.segments[1]!.f1)).toBeCloseTo(broken.a1, 10)
    // The probe ring follows the same way, through the group.
    const p = arcOf(l, 'probe:p')
    const down0 = p.segments.find((s) => s.state === 'down')!
    expect(at(p, down0.f0)).toBeCloseTo(broken.a0, 10)
    expect(at(p, down0.f1)).toBeCloseTo(broken.a1, 10)
  })

  it('counts a paused device above it under its last states', () => {
    const { l } = layout([
      {
        name: 'G',
        children: [
          { name: 'on', sensors: ups(4) },
          { name: 'off', paused: true, sensors: [down(), ...ups(3)] },
        ],
      },
    ])
    expect(arcOf(l, 'device:off').segments).toEqual([{ state: 'paused', f0: 0, f1: 1 }])
    expect(segs(arcOf(l, 'group:G'))).toEqual(['up', 'down', 'up'])
  })

  it('keeps the worst state visible when the problems cannot all have their minimum', () => {
    const segsOf = segmentsOf(
      buildTree(
        treeFrom([{ name: 'd', sensors: [down(), warn(), fails(), ...ups(500)] }]),
      ).byKey.get('device:d')!,
      0.1,
      0.06,
    )
    expect(segsOf[0]!.state).toBe('down')
    expect(segsOf[0]!.f1 - segsOf[0]!.f0).toBeCloseTo(0.5)
    expect(segsOf.at(-1)!.f1).toBe(1)
  })

  it('draws a healthy container and a paused one as a single segment', () => {
    const { l } = layout([
      { name: 'Fine', sensors: ups(4) },
      { name: 'Quiet', paused: true, sensors: [down(), ...ups(3)] },
      { name: 'Empty', sensors: [] },
    ])
    expect(arcOf(l, 'device:Fine').segments).toEqual([{ state: 'up', f0: 0, f1: 1 }])
    expect(arcOf(l, 'device:Quiet').segments).toEqual([{ state: 'paused', f0: 0, f1: 1 }])
    expect(arcOf(l, 'device:Empty').segments).toEqual([{ state: 'empty', f0: 0, f1: 1 }])
    expect(arcOf(l, 'sensor:Fine/s0').segments).toEqual([{ state: 'up', f0: 0, f1: 1 }])
  })

  it('counts a paused sensor under its last state, as the roll-up and the legend do', () => {
    const tr = treeFrom([{ name: 'd', sensors: [down(), ...ups(3)] }])
    tr.sensors[0]!.paused = true
    const l = layoutSunburst(buildTree(tr).roots, null, OPTS)
    expect(arcOf(l, 'sensor:d/s0').state).toBe('paused')
    expect(segs(arcOf(l, 'device:d'))).toEqual(['down', 'up'])
  })

  it('draws the sensors of a device worst first, lined up with its segments', () => {
    const { l } = layout([
      { name: 'G', children: [{ name: 'd', sensors: [...ups(3), warn(), down(), ...ups(2)] }] },
      { name: 'H', sensors: ups(4) },
    ])
    const d = arcOf(l, 'device:d')
    const sensors = l.arcs.filter((a) => a.parentId === 'device:d')
    // Worst first; within a state, still in tree order.
    expect(sensors.map((a) => a.id)).toEqual([
      'sensor:d/s4',
      'sensor:d/s3',
      'sensor:d/s0',
      'sensor:d/s1',
      'sensor:d/s2',
      'sensor:d/s5',
      'sensor:d/s6',
    ])
    expect(segs(d)).toEqual(['down', 'warning', 'up'])
    const at = (f: number) => d.a0 + f * span(d)
    expect(at(d.segments[0]!.f1)).toBeCloseTo(sensors[0]!.a1, 10)
    expect(at(d.segments[1]!.f1)).toBeCloseTo(sensors[1]!.a1, 10)
    contiguous(d)
  })
})

describe('arc paths', () => {
  it('draws a sector and a full ring', () => {
    expect(arcPath(0, Math.PI / 2, 10, 20)).toBe('M0 -20A20 20 0 0 1 20 0L10 0A10 10 0 0 0 0 -10Z')
    const ring = arcPath(0, TAU, 10, 20)
    expect(ring.match(/M/g)).toHaveLength(2)
    expect(arcPath(1, 1, 10, 20)).toBe('')
  })
})

describe('suppressed sensors', () => {
  const sup = () => status({ freshness: 'collection_failure', suppressed: true })
  const down = () => status({ health: 'down' })
  const specs: Spec[] = [
    {
      name: 'Branch',
      children: [
        { name: 'router', sensors: [down(), ...ups(9)] },
        { name: 'sw', sensors: [sup(), sup(), sup(), ...ups(2)] },
        { name: 'pc', sensors: [sup(), sup()] },
      ],
    },
    { name: 'Office', children: [{ name: 'srv', sensors: ups(30) }] },
  ]

  it('are quiet: drawn after the real problems and with no minimum of their own', () => {
    const { l } = layout(specs)
    const g = arcOf(l, 'group:Branch')
    // The segments follow the devices: router, then the dead switch, then the pc behind it.
    expect(g.segments.map((s) => [s.state, Boolean(s.quiet)])).toEqual([
      ['down', false],
      ['up', false],
      ['failure', true],
      ['up', false],
      ['failure', true],
    ])
    expect(g.quiet).toBe(false)
    // The device behind the dead switch is all suppressed, so its arc is quiet too.
    expect(arcOf(l, 'device:pc').quiet).toBe(true)
    expect(arcOf(l, 'device:router').quiet).toBe(false)
    // In a ring, the device with the real problem comes before the suppressed ones.
    const devices = ['device:router', 'device:sw', 'device:pc'].map((k) => arcOf(l, k).a0)
    expect(devices[0]).toBeLessThan(Math.min(devices[1]!, devices[2]!))
  })

  it('count as healthy when only problems are shown', () => {
    const { l } = layout(specs, { problemsOnly: true })
    expect(arcOf(l, 'device:router').collapsed).toBe(false)
    // The suppressed devices shrink like healthy ones: nearly all of the branch is the router.
    expect(span(arcOf(l, 'device:router'))).toBeGreaterThan(span(arcOf(l, 'group:Branch')) * 0.9)
    const pc = l.byId.get('device:pc')
    if (pc) expect(pc.collapsed).toBe(true)
  })
})
