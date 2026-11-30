import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import FlowEventDetail from './FlowEventDetail.vue'

const detail = {
  bytes: 2_100_000,
  seconds: 120,
  flows: 20,
  active_sources: 2,
  approximate: false,
  sampling: 100,
  sources: [
    { host: '10.0.0.1', bytes: 1_800_000, packets: 18000, share_pct: 85.7 },
    { host: '<b>10.0.0.3</b>', bytes: 300_000, packets: 3000, share_pct: 14.3 },
  ],
  destinations: [{ host: '10.0.0.2', bytes: 2_100_000, packets: 21000, share_pct: 100 }],
  conversations: [
    {
      source: '10.0.0.1',
      destination: '10.0.0.2',
      service: 'tcp/443 (https)',
      bytes: 1_800_000,
      share_pct: 85.7,
    },
  ],
  services: [],
  protocols: [
    { protocol: 'tcp', bytes: 1_800_000 },
    { protocol: 'udp', bytes: 300_000 },
    { protocol: 'icmp', bytes: 0 },
  ],
}

describe('FlowEventDetail', () => {
  it('lists the tables with sizes and shares, and the protocols that carried traffic', () => {
    const w = mount(FlowEventDetail, { props: { detail } })
    const sources = w.get('[data-testid="flow-sources"]')
    expect(sources.text()).toContain('10.0.0.1')
    expect(sources.text()).toContain('1.7 MiB')
    expect(sources.text()).toContain('85.7 %')
    expect(w.get('[data-testid="flow-conversations"]').text()).toContain(
      '10.0.0.1 to 10.0.0.2, tcp/443 (https)',
    )
    expect(w.get('[data-testid="flow-services"]').text()).toContain('None')
    expect(w.get('[data-testid="flow-mix"]').text()).toContain('tcp')
    expect(w.get('[data-testid="flow-mix"]').text()).not.toContain('icmp')
    expect(w.get('[data-testid="flow-summary"]').text()).toBe(
      '2 MiB in 120 s, 20 flows, 2 active sources, sampled 1 in 100',
    )
  })

  it('leaves out the flow count when the sensor sent none, and says when the lists are a minimum', () => {
    const w = mount(FlowEventDetail, {
      props: { detail: { ...detail, flows: undefined, sampling: null, approximate: true } },
    })
    const text = w.get('[data-testid="flow-summary"]').text()
    expect(text).not.toContain('flows')
    expect(text).toContain('a minimum')
  })

  it('shows what the network sent as text, never as markup', () => {
    const w = mount(FlowEventDetail, { props: { detail } })
    expect(w.get('[data-testid="flow-sources"]').text()).toContain('<b>10.0.0.3</b>')
    expect(w.find('b').exists()).toBe(false)
  })

  it('copes with a detail that is not what was expected', () => {
    for (const bad of [null, {}, { sources: 'x', protocols: 7 }, 'text']) {
      const w = mount(FlowEventDetail, { props: { detail: bad } })
      expect(w.find('[data-testid="flow-detail"]').exists()).toBe(true)
    }
  })
})
