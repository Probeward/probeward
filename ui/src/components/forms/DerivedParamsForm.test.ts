import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import DerivedParamsForm from './DerivedParamsForm.vue'
import { buildTree } from '@/lib/treeModel'
import { sampleTree } from '@/lib/testData'
import { useTreeStore } from '@/stores/tree'

afterEach(() => {
  vi.unstubAllGlobals()
  document.body.innerHTML = ''
})

function setup(kind: string, params?: Record<string, unknown>, selfId?: string) {
  setActivePinia(createPinia())
  useTreeStore().built = buildTree(sampleTree())
  vi.stubGlobal(
    'fetch',
    vi.fn(
      async () =>
        new Response(
          JSON.stringify({
            channels: [
              { key: 'rtt_ms', name: 'Round trip', unit: 'ms' },
              { key: 'loss_pct', name: 'Loss', unit: '%' },
            ],
          }),
          { status: 200 },
        ),
    ),
  )
  return mount(DerivedParamsForm, {
    props: { kind, params, selfId },
    attachTo: document.body,
  })
}

type Built = { params: Record<string, unknown>; errors: Record<string, string> }
const build = (w: ReturnType<typeof setup>) => (w.vm as unknown as { build: () => Built }).build()

describe('the business process form', () => {
  it('picks sources from the tree by search, never by id, and builds the parameters', async () => {
    const w = setup('business_process')
    expect(build(w).errors.sources).toBeTruthy()
    const search = w.get('#process-source-search')
    await search.setValue('db-01')
    const options = w.findAll('[data-testid^="pick-"]')
    expect(options.map((o) => o.text())).toEqual([expect.stringContaining('db-01 / Ping')])
    await options[0]!.trigger('click')
    // The chosen source is listed by its names and is no longer offered.
    expect(w.get('[data-testid="sources"]').text()).toContain('db-01 / Ping')
    await search.setValue('db-01')
    expect(w.text()).toContain('No matching sensors.')
    const built = build(w)
    expect(built.errors).toEqual({})
    expect(built.params.sources).toEqual(['s3'])
    expect(built.params.down_when).toEqual({ states: ['down'], at_least: 1 })
  })

  it('does not offer the sensor being edited as a source', async () => {
    const w = setup('business_process', { sources: ['s1'] }, 's2')
    await w.get('#process-source-search').setValue('Disk')
    expect(w.text()).toContain('No matching sensors.')
  })

  it('shows a source that was deleted as such', () => {
    const w = setup('business_process', { sources: ['gone'] })
    expect(w.get('[data-testid="sources"]').text()).toContain('no longer exists')
  })

  it('refuses a rule that asks for more sources than there are', async () => {
    const w = setup('business_process', {
      sources: ['s1', 's2'],
      down_when: { states: ['down'], at_least: 3 },
    })
    expect(build(w).errors.down_when).toMatch(/only 2 sources/)
  })
})

describe('the combined form', () => {
  it('chooses an input sensor and then one of its channels', async () => {
    const w = setup('combined')
    await w.get('[data-testid="channel-0"] input[type="text"]').setValue('Total loss')
    await w.get('#input-search-0').setValue('web-01')
    await w.get('[data-testid="pick-s1"]').trigger('click')
    await flushPromises()
    const select = w.get('[data-testid="input-0-0"] select')
    expect(select.findAll('option').map((o) => o.text())).toEqual(['Round trip (ms)', 'Loss (%)'])
    await select.setValue('loss_pct')
    const built = build(w)
    expect(built.errors).toEqual({})
    expect(built.params.channels).toEqual([
      {
        key: 'total_loss',
        name: 'Total loss',
        function: 'sum',
        inputs: [{ sensor: 's1', channel: 'loss_pct' }],
      },
    ])
  })

  it('does not offer the sensor being edited as an input', async () => {
    const w = setup('combined', undefined, 's2')
    await w.get('#input-search-0').setValue('Disk')
    expect(w.text()).toContain('No matching sensors.')
  })

  it('asks for a name and inputs before it builds anything', () => {
    const w = setup('combined')
    const errors = build(w).errors
    expect(errors['channels[0].name']).toBeTruthy()
    expect(errors['channels[0].inputs']).toBeTruthy()
  })
})
