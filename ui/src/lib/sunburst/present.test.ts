import { describe, expect, it } from 'vitest'
import { sampleTree, status, treeFrom, ups } from '@/lib/testData'
import { buildTree, nodeKey } from '@/lib/treeModel'
import { layoutSunburst } from './layout'
import { accessibleName, countsPhrase, needsAttention, pathOf, subtreeFacts } from './present'

const OPTS = { radius: 300, hubRadius: 60 }

describe('accessible names', () => {
  it('names a group by its counts, worst first', () => {
    const t = buildTree(
      treeFrom([
        {
          name: 'Servers',
          children: [
            {
              name: 'web',
              sensors: [
                status({ health: 'down' }),
                status({ health: 'down' }),
                status({ health: 'warning' }),
                ...ups(40),
              ],
            },
          ],
        },
      ]),
    )
    const l = layoutSunburst(t.roots, null, OPTS)
    expect(accessibleName(l.byId.get('group:Servers')!)).toBe(
      'Group Servers: 2 down, 1 warning, 40 up',
    )
  })

  it('names a sensor by its state and handling', () => {
    const t = buildTree(
      treeFrom([
        {
          name: 'web',
          sensors: [status({ health: 'down', acknowledged: true, suppressed: true })],
        },
      ]),
    )
    const l = layoutSunburst(t.roots, null, OPTS)
    expect(accessibleName(l.byId.get('sensor:web/s0')!)).toBe(
      'Sensor s0: down, suppressed by a dependency, acknowledged',
    )
  })

  it('names empty and paused nodes, folded arcs and arcs with more below', () => {
    const t = buildTree(
      treeFrom([
        { name: 'Bare', sensors: [] },
        { name: 'Quiet', paused: true, sensors: ups(2) },
      ]),
    )
    const l = layoutSunburst(t.roots, null, OPTS)
    expect(accessibleName(l.byId.get('device:Bare')!)).toBe('Device Bare: no sensors')
    expect(accessibleName(l.byId.get('sensor:Quiet/s0')!)).toBe('Sensor s0: paused')
    const lots = buildTree(treeFrom([{ name: 'Lots', sensors: ups(3000) }]))
    const folded = layoutSunburst(lots.roots, null, OPTS).arcs.find((a) => a.folded)!
    expect(accessibleName(folded, 'Lots')).toBe(
      '3000 more sensors in Lots, all up; zoom in to see them one by one',
    )
    const shallow = layoutSunburst(t.roots, null, { ...OPTS, maxRings: 1 })
    expect(accessibleName(shallow.byId.get('probe:p')!)).toMatch(/; more levels below$/)
  })

  it('says no sensors rather than nothing', () => {
    const t = buildTree(treeFrom([{ name: 'Bare', sensors: [] }]))
    expect(countsPhrase(t.byKey.get('device:Bare')!.counts)).toBe('no sensors')
  })
})

describe('facts for the card', () => {
  it('gives the path and the open incidents below a node', () => {
    const tr = sampleTree()
    tr.sensors[2]!.status = status({ health: 'down', open_incident_id: 'i1' })
    const t = buildTree(tr)
    const db = t.byKey.get(nodeKey('device', 'd2'))!
    expect(pathOf(t.byKey, db)).toEqual(['Local probe', 'Servers'])
    expect(subtreeFacts(t.byKey.get(nodeKey('group', 'g1'))!).openIncidents).toBe(1)
    expect(subtreeFacts(t.byKey.get(nodeKey('group', 'g2'))!).openIncidents).toBe(0)
  })
})

describe('needs attention', () => {
  it('lists the real problems worst first, leaving out the suppressed and the paused', () => {
    const t = buildTree(
      treeFrom([
        {
          name: 'G',
          children: [
            {
              name: 'a',
              sensors: [
                status({ health: 'warning' }),
                status({ freshness: 'collection_failure', acknowledged: true }),
                status({ freshness: 'collection_failure' }),
                ...ups(3),
              ],
            },
            {
              name: 'b',
              sensors: [
                status({ freshness: 'collection_failure', suppressed: true }),
                status({ health: 'down' }),
                status({ health: 'down', paused: true }),
              ],
            },
          ],
        },
      ]),
    )
    const found = needsAttention(t.roots)
    expect(found.total).toBe(4)
    const describe = (k: string) => {
      const s = t.byKey.get(k)!
      return s.kind === 'sensor' ? [s.data.status?.health, s.data.status?.acknowledged] : []
    }
    expect(found.sensors.map((s) => describe(s.key))).toEqual([
      ['down', false],
      ['up', false],
      ['up', true],
      ['warning', false],
    ])
    expect(needsAttention(t.roots, 2).sensors).toHaveLength(2)
    expect(needsAttention(t.roots, 2).total).toBe(4)
  })
})
