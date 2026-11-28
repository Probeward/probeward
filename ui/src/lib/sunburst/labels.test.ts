import { describe, expect, it } from 'vitest'
import {
  curvedBaseline,
  fitLabel,
  labelExtent,
  labelGround,
  MIN_CHARS,
  radialPlacement,
  shorten,
} from './labels'

// Every character 6 pixels wide keeps the arithmetic visible.
const mono = (s: string) => s.length * 6
const FONT = 11

describe('label fitting', () => {
  it('runs a name along a long, thick arc', () => {
    // A quarter circle at radius 150 is about 235 px long and the ring 40 px thick.
    const fit = fitLabel('Servers', { a0: 0, a1: Math.PI / 2, r0: 130, r1: 170 }, mono, FONT)
    expect(fit).toEqual({ mode: 'curved', text: 'Servers' })
  })

  it('turns a name across a narrow but deep arc', () => {
    // 0.2 rad at radius 200: about 40 px along, 80 px across.
    const fit = fitLabel('web-01', { a0: 0, a1: 0.2, r0: 160, r1: 240 }, mono, FONT)
    expect(fit).toEqual({ mode: 'radial', text: 'web-01' })
  })

  it('shortens a host name in the roomier direction, keeping its start and its end', () => {
    const fit = fitLabel(
      'a-very-long-device-name',
      { a0: 0, a1: 0.2, r0: 160, r1: 240 },
      mono,
      FONT,
    )
    expect(fit.mode).toBe('radial')
    expect(mono(fit.text)).toBeLessThanOrEqual(80 - 8)
    const [head, tail] = fit.text.split('…')
    expect(head!.length).toBeGreaterThan(tail!.length)
    expect('a-very-long-device-name'.startsWith(head!)).toBe(true)
    expect(tail).toBe('name')
  })

  it('tells host names that differ only at the end apart', () => {
    const a = shorten('sw-ho-acc-03', 6 * 8, mono)
    const b = shorten('sw-ho-acc-04', 6 * 8, mono)
    expect(a).toMatch(/…/)
    expect(a).not.toBe(b)
  })

  it('cuts a name with spaces at its end, never mid-word without an ellipsis', () => {
    const text = shorten('Storage and backup', 6 * 10, mono)!
    expect(text.endsWith('…')).toBe(true)
    expect('Storage and backup'.startsWith(text.slice(0, -1))).toBe(true)
  })

  it('leaves a label off when too little of the name would remain', () => {
    const fit = fitLabel('database', { a0: 0, a1: 0.05, r0: 100, r1: 130 }, mono, FONT)
    expect(fit.mode).toBe('none')
    expect(shorten('database', 20, mono)).toBeNull()
    expect(shorten('database', 6 * (MIN_CHARS + 1), mono)).toBe('dat…')
  })

  it('needs a ring at least one line thick to run along it', () => {
    const fit = fitLabel('Ping', { a0: 0, a1: 1, r0: 200, r1: 208 }, mono, FONT)
    expect(fit.mode).toBe('none')
  })

  it('keeps text upright: the lower half runs anticlockwise, the left half reads inwards', () => {
    const top = curvedBaseline({ a0: -0.5, a1: 0.5, r0: 90, r1: 110 })
    const bottom = curvedBaseline({ a0: Math.PI - 0.5, a1: Math.PI + 0.5, r0: 90, r1: 110 })
    expect(top).toMatch(/A100 100 0 0 1 /)
    expect(bottom).toMatch(/A100 100 0 0 0 /)
    expect(radialPlacement({ a0: 1, a1: 1.2, r0: 90, r1: 110 }).rotate).toBeCloseTo(
      (1.1 * 180) / Math.PI - 90,
    )
    expect(radialPlacement({ a0: 4, a1: 4.2, r0: 90, r1: 110 }).rotate).toBeCloseTo(
      (4.1 * 180) / Math.PI + 90,
    )
  })
})

describe('the ground under a label', () => {
  const box = { a0: 0, a1: 1, r0: 100, r1: 140 }
  const stacked = {
    ...box,
    state: 'down' as const,
    segments: [
      { state: 'down' as const, f0: 0, f1: 0.1 },
      { state: 'up' as const, f0: 0.1, f1: 1 },
    ],
  }

  it('is the state of a plain arc', () => {
    const plain = { ...box, state: 'warning' as const, segments: [] }
    expect(labelGround(plain, 0.5)).toBe('warning')
  })

  it('is the one segment the label lies on, or mixed when it crosses several', () => {
    expect(labelGround(stacked, 0.2)).toBe('up')
    expect(labelGround(stacked, 0.9)).toBe('mixed')
  })

  it('covers the text along the arc, or one line across it', () => {
    expect(labelExtent({ mode: 'curved', text: 'abcdefghij' }, box, mono, 11)).toBeCloseTo(60 / 120)
    expect(labelExtent({ mode: 'radial', text: 'abc' }, box, mono, 11)).toBeCloseTo(13.75 / 104)
    expect(labelExtent({ mode: 'none', text: '' }, box, mono, 11)).toBe(0)
  })
})
