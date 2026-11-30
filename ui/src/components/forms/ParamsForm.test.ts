import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import ParamsForm from './ParamsForm.vue'

describe('ParamsForm', () => {
  it('shows a default as the placeholder, and nothing for an optional field without one', () => {
    setActivePinia(createPinia())
    const schema = {
      type: 'object',
      properties: {
        port: { type: 'integer', default: 443 },
        // An optional field reads as `"default": null` in the schema a kind publishes.
        tls_fingerprint: { type: ['string', 'null'], default: null },
      },
    }
    const w = mount(ParamsForm, { props: { schema, modelValue: {} } })
    const placeholders = w.findAll('input').map((i) => i.attributes('placeholder') ?? '')
    expect(placeholders).toContain('443')
    expect(placeholders).not.toContain('null')
  })
})
