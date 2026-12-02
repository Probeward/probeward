import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import type { AnomalySettings } from '@/api/types'
import AnomalyForm from './AnomalyForm.vue'

const settings: AnomalySettings = {
  direction: 'both',
  sensitivity: 'medium',
  min_deviation: 1_000_000,
  persist_n: 3,
  persist_m: 5,
}

const mountForm = (source: 'default' | 'override') =>
  mount(AnomalyForm, {
    props: { settings, source, unit: 'bit/s', busy: false, error: null },
  })

describe('AnomalyForm', () => {
  it('says whether the value is the default or an override', () => {
    expect(mountForm('default').get('[data-testid="anomaly-source"]').text()).toContain(
      'Default of the sensor kind',
    )
    expect(mountForm('override').get('[data-testid="anomaly-source"]').text()).toContain(
      'Overridden on this sensor',
    )
  })

  it('offers a reset only for an override, and asks for it', async () => {
    expect(mountForm('default').find('[data-testid="anomaly-reset"]').exists()).toBe(false)
    const w = mountForm('override')
    await w.get('[data-testid="anomaly-reset"]').trigger('click')
    expect(w.emitted('reset')).toHaveLength(1)
  })

  it('shows the channel unit beside the minimum deviation', () => {
    expect(mountForm('default').text()).toContain('Minimum deviation (bit/s)')
  })

  it('saves valid settings', async () => {
    const w = mountForm('default')
    await w.get('[data-testid="anomaly-persist-n"]').setValue('2')
    await w.get('[data-testid="anomaly-persist-m"]').setValue('4')
    await w.get('[data-testid="anomaly-min-deviation"]').setValue('500')
    await w.get('form').trigger('submit')
    expect(w.emitted('save')).toEqual([
      [{ ...settings, min_deviation: 500, persist_n: 2, persist_m: 4 }],
    ])
  })

  it('does not save and says why when n is above m, the window is too long or the deviation is negative', async () => {
    const w = mountForm('default')
    await w.get('[data-testid="anomaly-persist-n"]').setValue('6')
    await w.get('form').trigger('submit')
    expect(w.emitted('save')).toBeUndefined()
    expect(w.text()).toContain('no more than the window')

    await w.get('[data-testid="anomaly-persist-n"]').setValue('3')
    await w.get('[data-testid="anomaly-persist-m"]').setValue('21')
    await w.get('form').trigger('submit')
    expect(w.emitted('save')).toBeUndefined()
    expect(w.text()).toContain('between 1 and 20')

    await w.get('[data-testid="anomaly-persist-m"]').setValue('5')
    await w.get('[data-testid="anomaly-min-deviation"]').setValue('-1')
    await w.get('form').trigger('submit')
    expect(w.emitted('save')).toBeUndefined()
    expect(w.text()).toContain('zero or more')
  })

  it('shows the server message, such as a 422 naming the channel', () => {
    const w = mount(AnomalyForm, {
      props: { settings, source: 'override', unit: '', busy: false, error: 'in_bps: invalid' },
    })
    expect(w.text()).toContain('in_bps: invalid')
  })
})
