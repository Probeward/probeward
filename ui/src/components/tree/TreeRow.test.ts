import { flushPromises, mount } from '@vue/test-utils'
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

  it('selects on a click; a double click opens a branch, or the page of a leaf', async () => {
    setActivePinia(createPinia())
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/sensors-page/:id', name: 'sensor', component: { template: '<div />' } },
        { path: '/groups-page/:id', name: 'group', component: { template: '<div />' } },
        { path: '/:p(.*)*', name: 'any', component: { template: '<div />' } },
      ],
    })
    await router.push('/')
    const tree = buildTree(sampleTree())
    const rows = flatten(tree.roots, new Set(tree.byKey.keys()))
    const mountRow = (key: string) =>
      mount(TreeRow, {
        props: {
          row: rows.find((r) => r.key === key)!,
          kinds: new Map(),
          now: Date.now(),
          focused: false,
        },
        global: { plugins: [router] },
      })

    const group = mountRow(nodeKey('group', 'g1'))
    const row = group.get('[role="treeitem"]')
    await group.get('a').trigger('click')
    await flushPromises()
    expect(group.emitted('focus')).toEqual([[nodeKey('group', 'g1')]])
    expect(group.emitted('toggle')).toBeUndefined()
    expect(router.currentRoute.value.path).toBe('/')
    await row.trigger('dblclick')
    expect(group.emitted('toggle')).toEqual([[nodeKey('group', 'g1')]])
    // The chevron is clicked twice without counting as a double click on the row.
    await group.get('[data-testid="expand"]').trigger('dblclick')
    expect(group.emitted('toggle')).toHaveLength(1)

    await mountRow(nodeKey('sensor', 's1')).get('[role="treeitem"]').trigger('dblclick')
    await flushPromises()
    expect(router.currentRoute.value.path).toBe('/sensors-page/s1')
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
