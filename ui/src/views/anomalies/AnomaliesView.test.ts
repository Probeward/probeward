import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter } from 'vue-router'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '@/api/client'
import type { AnomaliesResponse } from '@/api/types'
import AnomaliesView from './AnomaliesView.vue'

const line = (sensor: string, channel: string, breach: 'above' | 'below' = 'above') => ({
  sensor_id: `id-${sensor.replace(/\W/g, '')}`,
  sensor_name: sensor,
  channel,
  channel_name: channel === 'in_bps' ? 'Traffic in' : 'Traffic out',
  unit: 'bit/s',
  breach,
  since: new Date(Date.now() - 2 * 3600_000).toISOString(),
  value: 4e8,
  lower: 3e7,
  usual: 5e7,
  upper: 7e7,
})

const answer: AnomaliesResponse = {
  devices: [
    {
      device_id: 'd1',
      device_name: 'core-sw',
      group_path: ['Site A', 'Network'],
      anomalies: [line('Gi1/0/1', 'in_bps'), line('Gi1/0/1', 'out_bps', 'below')],
    },
    { device_id: 'd2', device_name: 'web-01', group_path: [], anomalies: [line('eth0', 'in_bps')] },
  ],
}

async function mountPage(response: AnomaliesResponse) {
  const pinia = createPinia()
  setActivePinia(pinia)
  vi.spyOn(api, 'get').mockResolvedValue(response as never)
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/sensors/:id', name: 'sensor', component: { template: '<div />' } },
      { path: '/:p(.*)*', name: 'any', component: { template: '<div />' } },
    ],
  })
  await router.push('/anomalies')
  const w = mount(AnomaliesView, { global: { plugins: [pinia, router] } })
  await flushPromises()
  return w
}

describe('AnomaliesView', () => {
  beforeEach(() => vi.restoreAllMocks())

  it('groups by device and folds each to "N channels on <device>"', async () => {
    const w = await mountPage(answer)
    const folds = w.findAll('[data-testid="anomaly-fold"]')
    expect(folds.map((f) => f.text())).toEqual([
      expect.stringContaining('2 channels on core-sw'),
      expect.stringContaining('1 channel on web-01'),
    ])
    expect(folds[0]?.text()).toContain('Site A / Network')
    expect(w.text()).toContain('Active (3)')
    expect(w.findAll('[data-testid="anomaly-line"]')).toHaveLength(0)
    expect(folds[0]?.attributes('aria-expanded')).toBe('false')
  })

  it('lists the channels of a device when it is expanded, with value, range and link', async () => {
    const w = await mountPage(answer)
    await w.findAll('[data-testid="anomaly-fold"]')[0]!.trigger('click')
    const lines = w.findAll('[data-testid="anomaly-line"]')
    expect(lines).toHaveLength(2)
    const first = lines[0]!
    expect(first.text()).toContain('Gi1/0/1')
    expect(first.text()).toContain('Traffic in')
    expect(first.text()).toContain('above')
    expect(first.text()).toContain('the usual')
    expect(first.text()).toContain('bit/s')
    expect(first.text()).toContain('since')
    expect(first.text()).toContain('2 h ago')
    expect(first.get('a').attributes('href')).toBe('/sensors/id-Gi101')
    expect(lines[1]!.text()).toContain('below')
    expect(w.findAll('[data-testid="anomaly-fold"]')[0]?.attributes('aria-expanded')).toBe('true')

    await w.findAll('[data-testid="anomaly-fold"]')[0]!.trigger('click')
    expect(w.findAll('[data-testid="anomaly-line"]')).toHaveLength(0)
  })

  it('says so when there are no anomalies', async () => {
    const w = await mountPage({ devices: [] })
    expect(w.get('[data-testid="no-anomalies"]').text()).toContain('No anomalies')
    expect(w.text()).toContain('Active (0)')
  })
})
