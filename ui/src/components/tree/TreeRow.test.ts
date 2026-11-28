import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter } from 'vue-router'
import { sampleTree, status } from '@/lib/testData'
import { applyStatus, buildTree, flatten, nodeKey, type Row } from '@/lib/treeModel'
import TreeRow from './TreeRow.vue'

describe('TreeRow', () => {
  it('redraws a sensor whose status was pushed', async () => {
    setActivePinia(createPinia())
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [{ path: '/:p(.*)*', name: 'sensor', component: { template: '<div />' } }],
    })
    const tree = buildTree(sampleTree())
    const all = new Set([...tree.byKey.keys()])
    const rowOf = (): Row =>
      flatten(tree.roots, all).find((r) => r.key === nodeKey('sensor', 's1'))!
    const w = mount(TreeRow, {
      props: { row: rowOf(), kinds: new Map(), now: Date.now(), focused: false },
      global: { plugins: [router] },
    })
    expect(w.text()).toContain('Up')

    applyStatus(tree, 's1', status({ health: 'down' }))
    await w.setProps({ row: rowOf() })
    expect(w.text()).toContain('Down')
  })

  it('shows a remote probe that is not reporting, and nothing on the local one', () => {
    setActivePinia(createPinia())
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [{ path: '/:p(.*)*', name: 'probe', component: { template: '<div />' } }],
    })
    const t = sampleTree()
    const tree = buildTree(t)
    const all = new Set([...tree.byKey.keys()])
    const local = flatten(tree.roots, all).find((r) => r.key === nodeKey('probe', 'p'))!
    const w = mount(TreeRow, {
      props: { row: local, kinds: new Map(), now: Date.now(), focused: false },
      global: { plugins: [router] },
    })
    expect(w.find('[data-testid="probe-connection"]').exists()).toBe(false)

    t.probes[0] = { ...t.probes[0]!, is_local: false, connection: 'disconnected' }
    const remote = buildTree(t)
    const row = flatten(remote.roots, all).find((r) => r.key === nodeKey('probe', 'p'))!
    const r = mount(TreeRow, {
      props: { row, kinds: new Map(), now: Date.now(), focused: false },
      global: { plugins: [router] },
    })
    expect(r.find('[data-testid="probe-connection"]').text()).toContain('Not reporting')
  })
})
