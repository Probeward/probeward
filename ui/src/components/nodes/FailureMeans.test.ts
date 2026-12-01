import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import FailureMeans from './FailureMeans.vue'

const props = { failureMeans: 'The host did not answer.', description: 'Pings the host.' }

describe('FailureMeans', () => {
  it('starts closed, showing only its title', () => {
    const w = mount(FailureMeans, { props })
    const toggle = w.get('[data-testid="failure-means-toggle"]')
    expect(toggle.text()).toContain('What a failure means')
    expect(toggle.attributes('aria-expanded')).toBe('false')
    expect(w.text()).not.toContain('The host did not answer.')
  })

  it('opens and closes on its title', async () => {
    const w = mount(FailureMeans, { props })
    const toggle = w.get('[data-testid="failure-means-toggle"]')
    await toggle.trigger('click')
    expect(toggle.attributes('aria-expanded')).toBe('true')
    expect(w.text()).toContain('The host did not answer.')
    expect(w.text()).toContain('Pings the host.')
    await toggle.trigger('click')
    expect(toggle.attributes('aria-expanded')).toBe('false')
    expect(w.text()).not.toContain('The host did not answer.')
  })
})
