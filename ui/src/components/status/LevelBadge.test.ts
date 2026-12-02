import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import LevelBadge from './LevelBadge.vue'

describe('LevelBadge anomaly rule', () => {
  it('draws a warning that is only an anomaly in orange with the marker', () => {
    const w = mount(LevelBadge, { props: { level: 'warning', anomaly: 'orange' } })
    expect(w.text()).toContain('Warning')
    expect(w.get('[data-testid="anomaly-mark"]').text()).toBe('anomaly')
    expect(w.attributes('style')).toContain('--status-anomaly')
    expect(w.attributes('style')).not.toContain('--status-warning')
  })

  it('keeps the yellow of a limit warning and adds the marker', () => {
    const w = mount(LevelBadge, { props: { level: 'warning', anomaly: 'marker' } })
    expect(w.text()).toContain('Warning')
    expect(w.attributes('style')).toContain('--status-warning')
    expect(w.attributes('style')).not.toContain('--status-anomaly')
    expect(w.find('[data-testid="anomaly-mark"]').exists()).toBe(true)
  })

  it('keeps the red of Down with the marker, and has no marker without anomalies', () => {
    const down = mount(LevelBadge, { props: { level: 'down', anomaly: 'marker' } })
    expect(down.attributes('style')).toContain('--status-down')
    expect(down.find('[data-testid="anomaly-mark"]').exists()).toBe(true)
    const plain = mount(LevelBadge, { props: { level: 'warning' } })
    expect(plain.attributes('style')).toContain('--status-warning')
    expect(plain.find('[data-testid="anomaly-mark"]').exists()).toBe(false)
  })
})
