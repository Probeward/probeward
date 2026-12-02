import { mount } from '@vue/test-utils'
import { describe, expect, it, vi } from 'vitest'
import type { BandResponse } from '@/api/types'
import ChannelChart from './ChannelChart.vue'

const base = {
  name: 'Traffic in',
  unit: 'bit/s',
  points: [
    { bucket_start: '2026-12-01T10:00:00Z', min: 1, avg: 2, max: 3 },
    { bucket_start: '2026-12-01T10:05:00Z', min: 1, avg: 2, max: 3 },
  ],
  bucketSecs: 300,
  from: Date.parse('2026-12-01T10:00:00Z'),
  to: Date.parse('2026-12-01T11:00:00Z'),
  limits: null,
  failures: [],
}

interface Option {
  series: { name: string; data: [number, number | null][]; areaStyle?: unknown }[]
}

// The chart itself needs a canvas; the option it is given is what matters here.
vi.mock('vue-echarts', () => ({
  default: { name: 'VChart', props: ['option'], template: '<div data-testid="vchart" />' },
}))
const mountChart = (band: BandResponse | null) => mount(ChannelChart, { props: { ...base, band } })

describe('ChannelChart usual range', () => {
  it('says how much a learning channel has learnt, and draws no band', () => {
    const w = mountChart({ channel: 'in_bps', mode: 'learning', learned_days: 3, points: [] })
    expect(w.get('[data-testid="learning-note"]').text()).toContain('learning, 3 of 7 days')
    expect(w.find('[data-testid="band-legend"]').exists()).toBe(false)
  })

  it('shades the band behind the values when there is one', () => {
    const w = mountChart({
      channel: 'in_bps',
      mode: 'weekly',
      learned_days: 30,
      points: [
        { t: '2026-12-01T10:00:00Z', lower: 0, usual: 5, upper: 10 },
        { t: '2026-12-01T10:05:00Z', lower: 1, usual: 5, upper: 12 },
      ],
    })
    expect(w.find('[data-testid="learning-note"]').exists()).toBe(false)
    expect(w.get('[data-testid="band-legend"]').text()).toContain('weekly')
    const option = w.getComponent({ name: 'VChart' }).props('option') as Option
    const range = option.series.find((s) => s.name === 'usual range')
    expect(range?.areaStyle).toBeTruthy()
    expect(range?.data.map((p) => p[1])).toEqual([10, 11])
    const lower = option.series.find((s) => s.name === 'usual lower')
    expect(lower?.data.map((p) => p[1])).toEqual([0, 1])
  })

  it('shows nothing extra for a channel that is not watched', () => {
    const w = mountChart(null)
    expect(w.find('[data-testid="learning-note"]').exists()).toBe(false)
    expect(w.find('[data-testid="band-legend"]').exists()).toBe(false)
  })
})
