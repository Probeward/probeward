import { describe, expect, it } from 'vitest'
import { demoChanges, demoEstate } from './demoEstate'
import { sensorLevel } from './status'

const NOW = new Date('2026-11-24T10:42:00Z')

describe('the demo estate', () => {
  const e = demoEstate(NOW)
  const { tree } = e
  const levels = (pred: (l: string) => boolean) =>
    tree.sensors.filter((s) => pred(sensorLevel(s.status)))

  it('is the same every time for the same moment', () => {
    expect(JSON.stringify(demoEstate(NOW))).toBe(JSON.stringify(e))
  })

  it('is the size of a small company', () => {
    expect(tree.devices.length).toBeGreaterThanOrEqual(120)
    expect(tree.devices.length).toBeLessThanOrEqual(180)
    expect(tree.sensors.length).toBeGreaterThanOrEqual(900)
    expect(tree.sensors.length).toBeLessThanOrEqual(1500)
  })

  it('uses only documentation addresses and the reserved domain', () => {
    for (const d of tree.devices)
      expect(d.address).toMatch(/^(192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}$/)
    const text = JSON.stringify(e)
    for (const m of text.matchAll(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g))
      expect(m[0]).toMatch(/^(192\.0\.2|198\.51\.100|203\.0\.113)\./)
    for (const m of text.matchAll(/\b[\w-]+(\.[\w-]+)*\.(com|net|org|io|co\.uk)\b/g))
      expect.fail(`a real-looking domain: ${m[0]}`)
  })

  it('refers only to sensors and devices it has', () => {
    const sensorIds = new Set(tree.sensors.map((s) => s.id))
    const deviceIds = new Set(tree.devices.map((d) => d.id))
    for (const s of tree.sensors) expect(deviceIds.has(s.device_id)).toBe(true)
    for (const d of tree.dependencies) {
      expect(sensorIds.has(d.health_check)).toBe(true)
      expect(deviceIds.has(d.dependent.id)).toBe(true)
    }
    for (const i of e.incidents) expect(sensorIds.has(i.sensor_id!)).toBe(true)
  })

  it('has one dead branch switch with the devices behind it suppressed', () => {
    const failing = levels((l) => l === 'failure')
    const unsuppressed = failing.filter((s) => !s.status!.suppressed)
    expect(unsuppressed).toHaveLength(1)
    expect(unsuppressed[0]!.status!.acknowledged).toBe(true)
    expect(failing.length).toBeGreaterThan(20)
    expect(tree.dependencies.length).toBeGreaterThanOrEqual(4)
  })

  it('has the other problems of an ordinary morning', () => {
    const names = (pred: (l: string) => boolean) =>
      levels(pred).map((s) => `${tree.devices.find((d) => d.id === s.device_id)!.name} ${s.name}`)
    expect(names((l) => l === 'down')).toEqual(['fw-ml-01 LAN 2 (access switch)'])
    expect(names((l) => l === 'warning').sort()).toEqual([
      'Certificates Certificate intranet.hollin-pryce.example',
      'fs-01 Disk E: (Projects)',
      'prn-ho-02 Finance Toner black',
    ])
    expect(names((l) => l === 'unknown')).toEqual(['Backup jobs Nightly sql-01 transaction logs'])
    expect(names((l) => l === 'anomaly').sort()).toEqual([
      'fw-ho-01 DMZ',
      'sw-hb-core Port 3',
      'sw-hb-core Port 4',
    ])
    expect(tree.sensors.filter((s) => s.paused).length).toBeGreaterThanOrEqual(2)
    expect(tree.sensors.filter((s) => s.status?.maintenance).length).toBeGreaterThan(5)
    expect(e.incidents.filter((i) => i.acknowledged_at)).toHaveLength(1)
    expect(e.windows).toHaveLength(1)
  })

  it('plays changes that go there and back', () => {
    const live = demoEstate(NOW)
    const before = JSON.stringify(live.tree.sensors.map((s) => sensorLevel(s.status)))
    const next = demoChanges(live, () => NOW)
    const first = next()
    expect(sensorLevel(first.status)).not.toBe('up')
    next()
    expect(JSON.stringify(live.tree.sensors.map((s) => sensorLevel(s.status)))).toBe(before)
    for (let i = 0; i < 20; i++)
      expect(live.tree.sensors.map((s) => s.id)).toContain(next().sensorId)
  })
})
