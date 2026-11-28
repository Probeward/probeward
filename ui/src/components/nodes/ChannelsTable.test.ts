import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import type { ChannelDetail } from '@/api/types'
import ChannelsTable from './ChannelsTable.vue'

const channels: ChannelDetail[] = [
  {
    key: 'svc',
    name: '<b>Service</b>',
    unit: '',
    value_map: [{ value: 1, label: 'Running', health: 'up' }],
    last_value: 1,
  },
  {
    key: 'free',
    name: 'Free space',
    unit: 'B',
    value_map: [],
    last_value: 2048,
    effective_limits: { warn_min: 1024 },
  },
]

describe('ChannelsTable', () => {
  it('shows names as text, a labelled state by its label and limits with the unit', () => {
    const w = mount(ChannelsTable, {
      props: { channels, values: new Map(), canEdit: false, busy: false, error: null },
    })
    const svc = w.get('[data-testid="channel-svc"]')
    expect(svc.text()).toContain('<b>Service</b>')
    expect(svc.find('b').exists()).toBe(false)
    expect(svc.text()).toContain('Running (1)')
    const free = w.get('[data-testid="channel-free"]')
    expect(free.text()).toContain('2 KiB')
    expect(free.text()).toContain('warn < 1 KiB')
    // A live value newer than the detail's replaces it, labelled the same way.
    const live = mount(ChannelsTable, {
      props: { channels, values: new Map([['svc', 0]]), canEdit: false, busy: false, error: null },
    })
    expect(live.get('[data-testid="channel-svc"]').text()).toContain('0')
    expect(live.get('[data-testid="channel-svc"]').text()).not.toContain('Running')
  })
})
